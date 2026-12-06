"""Orchestrateur de scan multi-interfaces (thread dédié + boucle asyncio, annulable)."""
from __future__ import annotations

import asyncio
import concurrent.futures
import ipaddress
import platform
import shutil
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .collectors.bluetooth import collect_ble, collect_bt_classic
from .collectors.discovery import collect_mdns, collect_mndp, collect_netbios, collect_ssdp, collect_ubnt, collect_wsd, lldpd_neighbors, llmnr_reverse, mdns_unicast, passive_l2_listen
from .collectors.probes import arp_presence, deep_alive,http_fingerprint, ping_once, probe_port, reverse_dns, tcp_alive, traceroute
from .collectors.networks import (candidates_from_context, candidates_from_snmp, common_candidates, first_hop_for,
                                  parse_local_routes, sentinel, trace_private)
from .collectors.snmp import snmp_probe
from .collectors.system import active_arp_scan, collect_interfaces, collect_routes, collect_wifi_info, detect_privileges, dhcp_discover, primary_ip, read_arp_table, read_dhcp_leases, read_ndp_table, scan_wifi_neighbors, scannable_networks
from .deps import HAS_BLEAK, HAS_SCAPY, IS_ANDROID, OS
from .inference import ENGINE
from .models import Config, Device, KIND_LABELS, Topology
from .oui import OUI
from .utils import IP4_RE, in_net, is_rfc1918, is_useful_mac, norm_mac

# --------------------------------------------------------------------------------------
# Orchestrateur de scan multi-interfaces (thread dédié + boucle asyncio, annulable)
# --------------------------------------------------------------------------------------
WEB_PORTS = (80, 81, 443, 5000, 5001, 7547, 8080, 8443, 8880)


class ScanManager:
    def __init__(self, topo: Topology, cfg: Config) -> None:
        self.topo, self.cfg = topo, cfg
        self.loop = asyncio.new_event_loop()
        self.future: Optional[concurrent.futures.Future] = None
        self.pool = concurrent.futures.ThreadPoolExecutor(48, thread_name_prefix="scan-io")
        self.targets: List[Dict[str, Any]] = []
        self.local_ips: Set[str] = set()
        self.after_scan: Optional[Any] = None  # rappel exécuté après un scan réussi (ex. analyse IA)
        threading.Thread(target=self._loop_thread, daemon=True, name="scan-loop").start()

    def _loop_thread(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def start(self, cidr: Optional[str] = None) -> Dict[str, Any]:
        if cidr:
            try:
                net = ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                return {"ok": False, "error": f"CIDR invalide : {cidr}"}
            if net.version != 4:
                return {"ok": False, "error": "Seuls les sous-réseaux IPv4 sont balayés"}
            if net.num_addresses > self.cfg.max_hosts:
                return {"ok": False, "error": f"{net.num_addresses} adresses > limite --max-hosts ({self.cfg.max_hosts})"}
            cidr = str(net)
        self.cancel()
        self.future = asyncio.run_coroutine_threadsafe(self._guarded(cidr), self.loop)
        return {"ok": True}

    def cancel(self) -> Dict[str, Any]:
        if self.future and not self.future.done():
            self.future.cancel()
            return {"ok": True}
        return {"ok": False, "error": "Aucun scan en cours"}

    async def _guarded(self, cidr: Optional[str]) -> None:
        t = self.topo
        t.set_scan(running=True, progress=0.0, phase="Démarrage", started=time.time(), finished=None, error=None)
        ok = False
        try:
            await self._run(cidr)
            t.set_scan(running=False, progress=100.0, phase="Terminé", finished=time.time())
            t.add_log(f"Scan terminé : {len(t.devices)} nœuds, {len(t.links)} liaisons")
            ok = True
        except asyncio.CancelledError:
            t.set_scan(running=False, phase="Annulé", finished=time.time())
            t.add_log("Scan annulé par l'utilisateur")
        except Exception as e:  # erreur inattendue : on l'expose dans l'UI
            t.set_scan(running=False, phase="Erreur", error=str(e), finished=time.time())
            t.add_log(f"Erreur : {e!r}")
        finally:
            ENGINE.infer(t)
        if ok and self.after_scan:
            try:
                self.after_scan()
            except Exception as e:
                t.add_log(f"Post-traitement : {e!r}")

    def phase(self, name: str, progress: float) -> None:
        self.topo.set_scan(phase=name, progress=progress)
        self.topo.add_log(name)

    # ---- Outils ---------------------------------------------------------------------------
    async def _th(self, fn: Any, *args: Any) -> Any:
        """Exécute une fonction bloquante dans le pool dédié (évite de saturer l'exécuteur par défaut)."""
        return await asyncio.get_running_loop().run_in_executor(self.pool, lambda: fn(*args))

    async def _deep_sweep(self, t: Topology, hosts: List[Tuple[str, Dict[str, Any]]]) -> None:
        """Sans table ARP lisible (Android), un appareil qui ignore le ping est invisible. Trois étapes :
        1. sondes TCP (SYN-ACK ou RST) et NetBIOS sur chaque adresse muette (rapide, très parallèle) ;
        2. ping « ARP » (Linux/Android) : « Destination Host Unreachable » = adresse libre, silence = appareil
           présent qui filtre l'ICMP. Peu parallèle : sous forte charge, des messages d'erreur se perdent ;
        3. confirmation une par une de chaque silence, pour écarter ces faux positifs."""
        def silent() -> List[Tuple[str, Dict[str, Any]]]:
            with t.lock:
                return [(ip, n) for ip, n in hosts if not getattr(t.devices.get(f"ip:{ip}"), "alive", False)]

        def mark(ip: str, n: Dict[str, Any], proof: str) -> None:
            with t.lock:
                d = t.get_ip(ip)
                d.alive = True
                d.ifaces_seen.add(n["iface"])
                d.sources.add("tcp" if proof.startswith(("tcp", "udp")) else "arp-ping")
                d.raw["alive_proof"] = proof

        todo = silent()
        if not todo:
            return
        self.phase(f"Table ARP inaccessible : sondes TCP/NetBIOS sur {len(todo)} adresses muettes", 38)
        sem = asyncio.Semaphore(64)
        fast = 0

        async def tcp_one(ip: str, n: Dict[str, Any]) -> None:
            nonlocal fast
            async with sem:
                proof = await deep_alive(ip)
            if proof:
                fast += 1
                mark(ip, n, proof)
        await asyncio.gather(*(tcp_one(ip, n) for ip, n in todo))
        t.add_log(f"Sondes TCP/NetBIOS : {fast} appareil(s) muet(s) au ping détecté(s)")
        ENGINE.infer(t)

        if OS != "linux" or not shutil.which("ping"):
            return
        todo = silent()
        self.phase(f"Résolution ARP déduite du ping sur {len(todo)} adresses (appareils derrière un pare-feu)", 40)
        sem = asyncio.Semaphore(12)
        maybe: List[Tuple[str, Dict[str, Any]]] = []

        async def arp_one(ip: str, n: Dict[str, Any]) -> None:
            async with sem:
                if await arp_presence(ip, 4.0):
                    maybe.append((ip, n))
        await asyncio.gather(*(arp_one(ip, n) for ip, n in todo))
        confirmed = 0
        sem = asyncio.Semaphore(3)

        async def confirm(ip: str, n: Dict[str, Any]) -> None:
            nonlocal confirmed
            async with sem:
                if await arp_presence(ip, 5.0):
                    confirmed += 1
                    mark(ip, n, "présent : répond à l'ARP mais filtre tout le reste (pare-feu)")
        await asyncio.gather(*(confirm(ip, n) for ip, n in maybe))
        t.add_log(f"Résolution ARP déduite : {confirmed} appareil(s) derrière un pare-feu"
                  f" ({len(maybe) - confirmed} silence(s) non confirmé(s) écarté(s))")
        ENGINE.infer(t)

    def _target_of(self, ip: str) -> Optional[Dict[str, Any]]:
        for n in self.targets:
            if in_net(ip, n["network"]):
                return n
        return None

    def _dev(self, ip: str) -> Optional[Device]:
        """Appareil d'une IP appartenant à un réseau balayé (hors IP locales). À appeler sous verrou."""
        if not ip or ip in self.local_ips or self._target_of(ip) is None:
            return None
        return self.topo.get_ip(ip)

    @staticmethod
    def _merge_mdns(d: Device, info: Dict[str, Any]) -> None:
        info = {k: sorted(v) if isinstance(v, set) else v for k, v in info.items()}
        for k, v in info.items():
            cur = d.mdns.get(k)
            if isinstance(cur, dict) and isinstance(v, dict):
                cur.update(v)
            elif isinstance(cur, list) and isinstance(v, list):
                d.mdns[k] = sorted(set(cur) | set(v))
            else:
                d.mdns[k] = v
        d.services = sorted(set(d.services) | set(info.get("service_types", [])))
        host = (info.get("a") or {}).get(d.ip) or next(iter(info.get("hosts", [])), "")
        if host:
            d.names["mdns"] = host
        d.sources.add("mdns")

    # ---- Découverte des autres réseaux privés ---------------------------------------------
    async def _discover_networks(self, t: Topology, cfg: Config, routes: Dict[str, Any]) -> None:
        """Réseaux privés au-delà des sous-réseaux locaux. Sources : table de routage locale, DHCP option 121,
        SNMP des routeurs (interfaces + routes), puis traceroute TTL limité vers des cibles RFC 1918 uniquement."""
        with t.lock:
            ctx = t.context
            known = [ipaddress.ip_network(n["network"], strict=False) for n in (ctx.get("nets") or []) + self.targets]
            ctx_in = {"routes": list(ctx.get("routes") or []), "dhcp": ctx.get("dhcp") or {}}
            snmp_done = {d.ip: d.snmp for d in t.devices.values() if d.ip and d.snmp and is_rfc1918(d.ip)}
        gw_ip = routes.get("gateway") or ""
        local_routes = parse_local_routes(ctx_in["routes"])
        found: Dict[str, Dict[str, Any]] = {}

        def merge(cands: Dict[str, Dict[str, Any]]) -> int:
            new = 0
            for k, c in cands.items():
                cur = found.get(k)
                if cur is None:
                    found[k] = c
                    new += 1
                    continue
                cur["sources"] |= c["sources"]
                cur["speculative"] = cur.get("speculative", False) and c.get("speculative", False)
                for f in ("via", "router_ip", "next_hop"):
                    if c.get(f) and not cur.get(f):
                        cur[f] = c[f]
                if c.get("router_ip"):
                    cur["probe"] = c["router_ip"]
            return new

        merge(candidates_from_context(ctx_in, known))
        for ip, sn in snmp_done.items():
            merge(candidates_from_snmp(ip, sn, known))
        if found:
            t.add_log(f"Réseaux privés annoncés : {', '.join(sorted(found))}")

        remote_routers: Dict[str, Dict[str, Any]] = {}
        upstream: List[str] = []
        if not cfg.safe_mode:
            merge(common_candidates(known, set(found)))
            sem = asyncio.Semaphore(24)
            probed: Set[str] = set()
            sent = sentinel(known)
            for rnd in (1, 2):
                todo = [c for c in found.values() if c["network"] not in probed]
                if not todo and not (rnd == 1 and sent):
                    break
                t.add_log(f"Traceroute privé (tour {rnd}) vers {len(todo)} cible(s), {cfg.trace_hops} sauts max")
                jobs = [trace_private(c["probe"], cfg.trace_hops, 900, sem,
                                      first_hop=first_hop_for(c["probe"], local_routes, gw_ip)) for c in todo]
                if rnd == 1 and sent:
                    jobs.append(trace_private(sent, cfg.trace_hops, 900, sem, retry_unreached=True,
                                              first_hop=first_hop_for(sent, local_routes, gw_ip)))
                results = await asyncio.gather(*jobs, return_exceptions=True)
                if rnd == 1 and sent:
                    r = results.pop()
                    if isinstance(r, dict):
                        upstream = [h for h in r["path"] if h not in self.local_ips]
                for c, r in zip(todo, results):
                    probed.add(c["network"])
                    if isinstance(r, dict):
                        self._apply_trace(c, r, gw_ip, remote_routers, found, known, probed)
                if rnd == 2:
                    break
                # Tour 2 : interroger en SNMP les routeurs distants révélés (adresses privées uniquement)
                fresh = [ip for ip in remote_routers if ip not in snmp_done and is_rfc1918(ip)]
                if not fresh:
                    break
                infos = await asyncio.gather(*(self._th(snmp_probe, ip, cfg.snmp_communities, False) for ip in fresh),
                                             return_exceptions=True)
                added = 0
                for ip, info in zip(fresh, infos):
                    snmp_done[ip] = info if isinstance(info, dict) else {}
                    if isinstance(info, dict) and info:
                        remote_routers[ip]["snmp"] = info
                        added += merge(candidates_from_snmp(ip, info, known))
                        t.add_log(f"SNMP : routeur distant {ip} répond ({info.get('sysName') or info.get('sysDescr', '')[:40]})")
                if not added:
                    break

        # Hôtes des réseaux distants joignables (option --sweep-remote, réseaux /24 ou plus petits)
        sweep_hosts: Dict[str, str] = {}
        if cfg.sweep_remote and not cfg.safe_mode:
            nets = [ipaddress.ip_network(c["network"]) for c in found.values()
                    if c.get("reachable") and ipaddress.ip_network(c["network"]).prefixlen >= 24][:4]
            if nets:
                t.add_log(f"Balayage ICMP des réseaux distants : {', '.join(map(str, nets))}")
                psem = asyncio.Semaphore(64)

                async def ping_remote(ip: str, net: str) -> None:
                    if not is_rfc1918(ip) or ip in self.local_ips:
                        return
                    async with psem:
                        r = await ping_once(ip, cfg.ping_timeout_ms)
                    if r:
                        sweep_hosts[ip] = net
                        with t.lock:
                            d = t.get_ip(ip)
                            d.alive, d.ttl = True, d.ttl or r[1]
                            d.rtts.append(r[0])
                            d.sources.add("icmp-distant")
                await asyncio.gather(*(ping_remote(str(h), str(n)) for n in nets for h in n.hosts()))

        # Enregistrement dans le contexte + appareils (routeurs relais, hôtes distants)
        kept = [c for c in found.values() if c.get("reachable") or not c.get("speculative")]
        names = await asyncio.gather(*(self._th(reverse_dns, ip) for ip in remote_routers))
        with t.lock:
            for (ip, rr), name in zip(remote_routers.items(), names):
                if ip in self.local_ips:
                    continue
                d = t.get_ip(ip)
                d.alive = True
                d.sources.add("traceroute")
                d.raw["trace_router"] = {"hop": rr["hop"], "towards": sorted(rr["towards"])[:6]}
                if rr.get("snmp"):
                    d.snmp = rr["snmp"]
                    d.sources.add("snmp")
                    if rr["snmp"].get("sysName"):
                        d.names["snmp"] = rr["snmp"]["sysName"]
                if name:
                    d.names.setdefault("dns", name)
                    d.hostname = d.hostname or name
                if not any(ipaddress.ip_address(ip) in k for k in known):
                    owner = next((c["network"] for c in kept if ipaddress.ip_address(ip) in ipaddress.ip_network(c["network"])), "")
                    d.raw["remote_net"] = owner or "transit"
            for ip, net in sweep_hosts.items():
                if ip not in remote_routers:
                    t.devices[f"ip:{ip}"].raw["remote_net"] = net
            t.context["remote_networks"] = [{**c, "sources": sorted(c["sources"])} for c in
                                            sorted(kept, key=lambda c: ipaddress.ip_network(c["network"]))]
            if not cfg.trace_public and upstream:
                t.context["traceroute"] = upstream
        for c in kept:
            t.add_log(f"Réseau privé {c['network']} : {'joignable' if c.get('reachable') else 'annoncé, non joignable'}"
                      f"{' via ' + c['via'] if c.get('via') else ''}"
                      f"{' (chemin ' + ' → '.join(c.get('path') or []) + ')' if c.get('path') else ''}")
        if not kept:
            t.add_log("Aucun autre réseau privé détecté au-delà des sous-réseaux locaux")

    def _apply_trace(self, c: Dict[str, Any], r: Dict[str, Any], gw_ip: str, remote_routers: Dict[str, Dict[str, Any]],
                     found: Dict[str, Dict[str, Any]], known: List[Any], probed: Set[str]) -> None:
        path: List[str] = []
        for h in r.get("path") or []:
            if h in self.local_ips:  # « destination injoignable » émis par cette machine : pas de route
                break
            path.append(h)
        c["path"], c["reachable"], c["rtt"], c["hops"] = path, bool(r.get("reached")), r.get("rtt"), r.get("hops")
        if r.get("reached"):
            c["sources"].add(f"traceroute : {c['probe']} joignable en {r.get('hops')} saut(s)")
            k = r.get("hops") or 1
            before = path[k - 2] if k >= 2 and len(path) >= k - 1 and path[k - 2] != "*" else ""
            if not c.get("router_ip"):  # cible jointe : c'est une interface du routeur qui précède (ou de la passerelle)
                c["via"] = before or c.get("via") or gw_ip
        elif not c.get("via"):
            priv = [h for h in path if h != "*"]
            c["via"] = priv[-1] if priv else ""
        for i, h in enumerate(path):
            if h == "*" or not is_rfc1918(h):
                continue
            rr = remote_routers.setdefault(h, {"hop": i + 1, "towards": set()})
            rr["hop"] = min(rr["hop"], i + 1)
            rr["towards"].add(c["network"])
            hip = ipaddress.ip_address(h)
            if any(hip in k for k in known) or any(hip in ipaddress.ip_network(n) for n in found):
                continue
            # Saut privé hors des réseaux connus : réseau de transit d'un routeur intermédiaire (taille estimée)
            n = str(ipaddress.ip_network(f"{h}/24", strict=False))
            prev = next((p for p in reversed(path[:i]) if p != "*"), gw_ip)
            found[n] = {"network": n, "sources": {f"traceroute : routeur intermédiaire {h} (masque estimé /24)"},
                        "via": prev, "probe": h, "router_ip": h, "reachable": True, "path": path[:i], "hops": i + 1,
                        "estimated": True}
            probed.add(n)

    # ---- Déroulé du scan réel ------------------------------------------------------------
    async def _run(self, cidr: Optional[str]) -> None:
        t, cfg = self.topo, self.cfg
        t.reset()
        priv = detect_privileges(cfg.safe_mode)
        admin = priv["admin"]

        # 1) Contexte local : toutes les interfaces, routes, Wi-Fi, baux DHCP
        self.phase("Contexte local : interfaces, routes, Wi-Fi, baux DHCP", 2)
        ifaces = await asyncio.to_thread(collect_interfaces)
        routes = await asyncio.to_thread(collect_routes)
        pip = primary_ip()
        main = next((i for i in ifaces if any(a["addr"] == pip for a in i.get("ipv4", []))), None)
        kind = main["kind"] if main else "ethernet"
        all_nets = scannable_networks(ifaces, pip)
        scan_virtual = bool(getattr(cfg, "scan_virtual", False))
        if cidr:
            net = ipaddress.ip_network(cidr, strict=False)
            owner = next((n for n in all_nets if ipaddress.ip_network(n["network"]).overlaps(net)), None)
            base = owner or {"iface": main["name"] if main else "", "kind": kind, "ip": pip,
                             "mac": (main or {}).get("mac", ""), "primary": True, "limited": False}
            targets = [{**base, "network": str(net)}]
        elif cfg.all_ifaces:
            targets = [n for n in all_nets if n["kind"] != "virtual" or scan_virtual]
        else:
            targets = [n for n in all_nets if n["primary"]] or all_nets[:1]
        if not targets:
            raise RuntimeError("Aucun sous-réseau IPv4 balayable : aucune interface active avec une adresse IPv4")
        for n in all_nets:
            if n not in targets and n["kind"] == "virtual" and not cidr:
                t.add_log(f"Réseau {n['network']} ({n['iface']}, virtuel/VPN) non balayé : option --scan-virtual pour l'inclure")
        for n in targets:
            if n.get("limited"):
                t.add_log(f"Sous-réseau de {n['iface']} très large : balayage limité à {n['network']}")
        self.targets = targets
        local_ips = sorted({a["addr"] for i in ifaces for a in i.get("ipv4", [])} | {pip})
        self.local_ips = set(local_ips)
        gw_ips = {g["gateway"] for g in routes.get("gateways", []) if g.get("gateway")}

        wifi_by_if: Dict[str, Dict[str, Any]] = {}
        neighbors: Dict[str, List[Dict[str, Any]]] = {}
        for itf in ifaces:
            if itf["kind"] == "wifi" and itf.get("up"):
                info = await asyncio.to_thread(collect_wifi_info, itf["name"])
                if info:
                    wifi_by_if[itf["name"]] = info
                    if info.get("bssid"):
                        t.add_log(f"Wi-Fi {itf['name']} : SSID « {info.get('ssid', '?')} », BSSID {info['bssid']} "
                                  f"({info.get('tool', '?')})")
                    elif info.get("note"):
                        t.add_log(f"Wi-Fi {itf['name']} : {info['note']}")
                if not cfg.safe_mode and (info.get("bssid") or info.get("ssid")):
                    nb = await asyncio.to_thread(scan_wifi_neighbors, itf["name"])
                    if nb:
                        neighbors[itf["name"]] = nb
        wifi = wifi_by_if.get(main["name"], {}) if main else {}
        leases = await asyncio.to_thread(read_dhcp_leases, ifaces)
        main_net = next((n for n in all_nets if n["primary"]), None)
        network = main_net["network"] if main_net else str(ipaddress.ip_network(f"{pip}/24", strict=False))

        with t.lock:
            t.context.update({
                "platform": f"{platform.system()} {platform.release()}", "privileges": priv, "interfaces": ifaces,
                "routes": routes["table"], "gateway": routes["gateway"], "gateway_iface": routes["gateway_iface"],
                "gateways": routes.get("gateways", []), "local_ip": pip, "local_ips": local_ips,
                "local_iface": main["name"] if main else "?", "local_kind": kind, "wifi": wifi,
                "wifi_by_iface": wifi_by_if, "wifi_neighbors": neighbors, "network": network,
                "target": ", ".join(n["network"] for n in targets), "nets": all_nets, "targets": targets,
                "dhcp": {"leases": leases, "discover": {}}, "l2_neighbors": [], "traceroute": [], "demo": False})
            me = t.get_ip(pip)
            me.is_local, me.alive, me.iface = True, True, main["name"] if main else ""
            me.mac = (main or {}).get("mac", "")
            me.names["dns"] = socket.gethostname()
            if IS_ANDROID:
                from .collectors import android as _a
                me.names["dns"] = _a.device_name()
                me.raw["device_type"] = "phone"
                t.context["platform"] = _a.android_version()
                if not _a.acquire_multicast():
                    t.add_log("MulticastLock refusé : mDNS/SSDP risquent de ne rien recevoir")
                note = _a.request_location_note()
                if note:
                    t.add_log(note)
            me.ipv6 = (main or {}).get("ipv6", [])
            me.sources.add("local")
            for itf in ifaces:
                if itf.get("up") and itf["kind"] not in ("loopback",) and itf.get("ipv4"):
                    me.ifaces_seen.add(itf["name"])
                if itf.get("mac") and itf["kind"] in ("ethernet", "wifi", "bluetooth") and itf["mac"] != me.mac:
                    me.extra_macs.add(itf["mac"])
            me.raw["local_ips"] = local_ips
            for g in routes.get("gateways", []):
                if not g.get("gateway") or g["gateway"] in self.local_ips:
                    continue
                d = t.get_ip(g["gateway"])
                d.sources.add("route")
                d.alive = True
                if g["gateway"] == routes["gateway"]:
                    d.is_gateway = True
            for ifn, lease in leases.items():
                sid = str(lease.get("server_id") or "")
                if IP4_RE.fullmatch(sid) and sid not in self.local_ips:
                    d = t.get_ip(sid)
                    d.alive = True
                    d.sources.add("dhcp")
                    d.dhcp.setdefault("lease_for", [])
                    if ifn not in d.dhcp["lease_for"]:
                        d.dhcp["lease_for"].append(ifn)
                    d.dhcp["lease"] = {k: v for k, v in lease.items() if k != "options"}
            if leases:
                t.add_log("Baux DHCP : " + ", ".join(f"{k} → serveur {v.get('server_id') or '?'}" for k, v in leases.items()))
        t.set_scan(cidr=", ".join(n["network"] for n in targets))
        ENGINE.infer(t)

        # Tâches de fond : traceroute, écoute LLDP/CDP/STP, lldpd
        bg: Dict[str, Any] = {}
        if cfg.traceroute and cfg.trace_public:
            bg["trace"] = asyncio.ensure_future(asyncio.to_thread(traceroute))
        if admin and HAS_SCAPY and not cfg.safe_mode and cfg.passive_l2 > 0:
            phys = [i["name"] for i in ifaces if i.get("up") and i["kind"] in ("ethernet", "wifi")]
            if phys:
                t.add_log(f"Écoute passive LLDP/CDP/STP ({cfg.passive_l2:.0f} s) sur {', '.join(phys)}")
                bg["l2"] = asyncio.ensure_future(asyncio.gather(
                    *(asyncio.to_thread(passive_l2_listen, n, cfg.passive_l2) for n in phys), return_exceptions=True))
        bg["lldpd"] = asyncio.ensure_future(asyncio.to_thread(lldpd_neighbors))
        try:
            await self._scan(t, cfg, priv, routes, targets, gw_ips, bg)
        finally:
            for task in bg.values():
                if not task.done():
                    task.cancel()

    async def _scan(self, t: Topology, cfg: Config, priv: Dict[str, Any], routes: Dict[str, Any],
                    targets: List[Dict[str, Any]], gw_ips: Set[str], bg: Dict[str, Any]) -> None:
        admin = priv["admin"]

        # 2) DHCPDISCOVER actif : détecte TOUS les serveurs DHCP (box, AP/répéteur, Pi-hole, routeur en cascade)
        if cfg.dhcp and admin and not cfg.safe_mode:
            self.phase("DHCP : DHCPDISCOVER sur chaque interface (aucune adresse n'est prise)", 5)
            disc: Dict[str, Any] = {}
            for n in targets:
                if n["kind"] not in ("ethernet", "wifi") or n["iface"] in disc:
                    continue
                res = await asyncio.to_thread(dhcp_discover, n["iface"], n.get("mac", ""), 4.0)
                disc[n["iface"]] = res
                offers = res.get("offers") or []
                if offers:
                    t.add_log(f"DHCP {n['iface']} : {len(offers)} offre(s) de "
                              f"{', '.join(sorted({str(o.get('server_id')) for o in offers}))}"
                              + (" : PLUSIEURS serveurs DHCP sur le segment" if len({o.get('server_id') for o in offers}) > 1 else ""))
                else:
                    t.add_log(f"DHCP {n['iface']} : {res.get('error')}")
            with t.lock:
                t.context.setdefault("dhcp", {})["discover"] = disc
                for ifn, res in disc.items():
                    for o in res.get("offers") or []:
                        sid = str(o.get("server_id") or o.get("src_ip") or "")
                        if not IP4_RE.fullmatch(sid) or sid in self.local_ips:
                            continue
                        d = t.get_ip(sid)
                        d.alive = True
                        d.sources.add("dhcp")
                        opts = o.get("options") or {}
                        d.dhcp.setdefault("offers", []).append({
                            "iface": ifn, "offered_ip": o.get("yiaddr"), "router": opts.get("router"),
                            "dns": opts.get("dns"), "lease_time": opts.get("lease_time"), "domain": opts.get("domain"),
                            "vendor_class": opts.get("vendor_class"), "relay": o.get("relay"),
                            "capwap_ac": opts.get("capwap_ac"), "sname": o.get("sname")})
            ENGINE.infer(t)
        elif cfg.dhcp and not cfg.safe_mode:
            t.add_log("DHCPDISCOVER actif ignoré : droits root/admin requis (les baux système sont utilisés)")

        def merge_arp(entries: List[Tuple[str, str, str]], src: str) -> int:
            n = 0
            with t.lock:
                for ip, mac, itf in entries:
                    if ip in self.local_ips or not is_useful_mac(mac):
                        continue
                    tn = self._target_of(ip)
                    if tn is None and ip not in gw_ips:
                        continue
                    d = t.get_ip(ip)
                    if not d.mac:
                        n += 1
                    d.mac, d.alive = mac, True
                    d.sources.add(src)
                    if tn or itf:
                        d.ifaces_seen.add(tn["iface"] if tn else itf)
            return n

        # 3) ARP : cache système puis ARP actif par interface
        self.phase("Lecture de la table ARP système", 8)
        merge_arp(await asyncio.to_thread(read_arp_table), "arp")
        ENGINE.infer(t)
        if priv["active_arp"]:
            self.phase("ARP actif niveau 2 (scapy) sur chaque interface", 10)
            for n in targets:
                if n["kind"] == "virtual":
                    continue
                try:
                    try:
                        res = await asyncio.to_thread(active_arp_scan, n["network"], n["iface"])
                    except Exception:
                        res = await asyncio.to_thread(active_arp_scan, n["network"], None) if n.get("primary") else []
                    added = merge_arp([(ip, mac, n["iface"]) for ip, mac in res], "arp-actif")
                    t.add_log(f"ARP actif {n['iface']} ({n['network']}) : {len(res)} réponses, {added} nouvelles MAC")
                except Exception as e:
                    t.add_log(f"ARP actif indisponible sur {n['iface']} ({e}) : repli sur ping + cache ARP")
            ENGINE.infer(t)

        # 4) Balayage ICMP de tous les réseaux ciblés
        hosts: List[Tuple[str, Dict[str, Any]]] = []
        for n in targets:
            net = ipaddress.ip_network(n["network"])
            hs = [str(h) for h in net.hosts()] if net.num_addresses > 2 else [str(net.network_address)]
            hosts += [(h, n) for h in hs if h not in self.local_ips]
        self.phase(f"Balayage ICMP de {len(hosts)} adresses sur {len(targets)} réseau(x) "
                   f"({', '.join(n['iface'] + ' ' + n['kind'] for n in targets)})", 12)
        has_ping = bool(shutil.which("ping"))
        sem = asyncio.Semaphore(32 if cfg.safe_mode else 96)
        done = 0

        async def sweep(ip: str, n: Dict[str, Any]) -> None:
            nonlocal done
            async with sem:
                r = await ping_once(ip, cfg.ping_timeout_ms) if has_ping else None
                alive = r is not None or (not has_ping and await tcp_alive(ip))
            done += 1
            if alive:
                with t.lock:
                    d = t.get_ip(ip)
                    d.alive = True
                    d.ifaces_seen.add(n["iface"])
                    d.sources.add("icmp" if r else "tcp")
                    if r:
                        d.rtts.append(r[0])
                        d.ttl = r[1]
            if done % 32 == 0:
                t.set_scan(progress=12 + 26 * done / max(1, len(hosts)))
                ENGINE.infer(t)

        await asyncio.gather(*(sweep(ip, n) for ip, n in hosts))
        arp_now = await asyncio.to_thread(read_arp_table)
        if not arp_now and not cfg.safe_mode:
            await self._deep_sweep(t, hosts)
        merge_arp(arp_now, "arp")
        with t.lock:
            for ip6, mac, is_router in await asyncio.to_thread(read_ndp_table):
                d = t.find_mac(mac)
                if d:
                    if ip6 not in d.ipv6:
                        d.ipv6.append(ip6)
                    if is_router:
                        d.raw["ndp_router"] = True
        ENGINE.infer(t)

        # 5) RTT / gigue
        with t.lock:
            alive = [d for d in t.devices.values() if d.alive and d.ip and not d.is_local and not d.synthetic
                     and self._target_of(d.ip)]
        self.phase(f"Mesure RTT/gigue sur {len(alive)} hôtes", 40)

        async def measure(d: Device) -> None:
            async with sem:
                for _ in range(cfg.rtt_samples):
                    r = await ping_once(d.ip, cfg.ping_timeout_ms) if has_ping else None
                    if r:
                        with t.lock:
                            d.rtts.append(r[0])
                            d.ttl = d.ttl or r[1]
                    await asyncio.sleep(0.05)
        await asyncio.gather(*(measure(d) for d in alive))
        ENGINE.infer(t)

        # 6) Noms : DNS inverse, LLMNR (Windows/systemd), NetBIOS
        self.phase("Résolution des noms : DNS inverse, LLMNR et NetBIOS", 48)
        nsem = asyncio.Semaphore(32)

        async def names(d: Device) -> None:
            async with nsem:
                try:
                    name = await asyncio.wait_for(self._th(reverse_dns, d.ip), 2.5)
                except asyncio.TimeoutError:
                    name = ""
                ll = await self._th(llmnr_reverse, d.ip, 0.8)
            with t.lock:
                if name and name != d.ip:
                    d.names["dns"] = name
                if ll:
                    d.llmnr = {"name": ll}
                    d.names["llmnr"] = ll
                    d.sources.add("llmnr")
        nb, _ = await asyncio.gather(asyncio.to_thread(collect_netbios, [d.ip for d in alive]),
                                     asyncio.gather(*(names(d) for d in alive)))
        with t.lock:
            for ip, info in nb.items():
                d = self._dev(ip)
                if d is None:
                    continue
                d.netbios = info
                if info.get("name"):
                    d.names["netbios"] = info["name"]
                if info.get("mac") and not d.mac and is_useful_mac(info["mac"]):
                    d.mac = info["mac"]
                d.sources.add("netbios")
        ENGINE.infer(t)

        # 7) Découverte multicast/broadcast sur chaque interface
        ips_if = sorted({n["ip"] for n in targets})
        self.phase("Découverte : mDNS, SSDP/UPnP, WS-Discovery, Ubiquiti, MikroTik MNDP", 56)
        mdns, ssdp, wsd, ubnt, mndp = await asyncio.gather(
            asyncio.to_thread(collect_mdns, 3.0, ips_if), asyncio.to_thread(collect_ssdp, 3.0, ips_if),
            asyncio.to_thread(collect_wsd, 3.0, ips_if), asyncio.to_thread(collect_ubnt, 3.0, ips_if),
            asyncio.to_thread(collect_mndp, 3.0, ips_if))
        with t.lock:
            for ip, info in mdns.items():
                d = self._dev(ip)
                if d is not None:
                    d.alive = True
                    self._merge_mdns(d, info)
            for ip, info in ssdp.items():
                d = self._dev(ip)
                if d is None:
                    continue
                d.alive = True
                d.sources.add("ssdp")
                d.ssdp = info
                if info.get("friendlyName"):
                    d.names["ssdp"] = info["friendlyName"]
            for ip, info in wsd.items():
                d = self._dev(ip)
                if d is None:
                    continue
                d.alive = True
                d.sources.add("wsd")
                d.wsd = info
            for proto, found in (("ubnt", ubnt), ("mndp", mndp)):
                for ip, info in found.items():
                    d = self._dev(ip)
                    if d is None:
                        continue
                    d.alive = True
                    d.sources.add(proto)
                    d.disco = info
                    if info.get("mac") and not d.mac:
                        d.mac = info["mac"]
                    t.add_log(f"{'Ubiquiti' if proto == 'ubnt' else 'MikroTik'} : {ip} "
                              f"{info.get('model') or info.get('platform') or ''} {info.get('hostname') or ''}".rstrip())
        n_found = sum(len(x) for x in (mdns, ssdp, wsd, ubnt, mndp))
        t.add_log(f"Découverte multicast : {len(mdns)} mDNS, {len(ssdp)} UPnP, {len(wsd)} WSD, "
                  f"{len(ubnt)} Ubiquiti, {len(mndp)} MikroTik ({n_found} réponses)")
        ENGINE.infer(t)

        # mDNS unicast direct (fonctionne malgré l'isolation multicast du Wi-Fi)
        if not cfg.safe_mode:
            with t.lock:
                todo = [d for d in t.devices.values() if d.alive and d.ip and not d.is_local and not d.synthetic
                        and not d.mdns and self._target_of(d.ip)]

            async def mdns_u(d: Device) -> None:
                async with nsem:
                    r = await self._th(mdns_unicast, d.ip, 1.0)
                if r:
                    with t.lock:
                        self._merge_mdns(d, r)
                        d.sources.add("mdns-unicast")
            await asyncio.gather(*(mdns_u(d) for d in todo))
            ENGINE.infer(t)

        # 8) Ports TCP, bannières puis empreinte HTTP/TLS
        with t.lock:
            alive = [d for d in t.devices.values() if d.alive and d.ip and not d.synthetic and not d.is_local
                     and self._target_of(d.ip)]
        ports = cfg.tcp_ports if not cfg.safe_mode else [22, 80, 443, 445, 631, 9100]
        self.phase(f"Ports TCP et bannières ({len(ports)} ports × {len(alive)} hôtes)", 64)
        psem = asyncio.Semaphore(64 if cfg.safe_mode else 256)

        async def scan_port(d: Device, port: int) -> None:
            async with psem:
                b = await probe_port(d.ip, port)
            if b is not None:
                with t.lock:
                    d.ports[port] = b
        await asyncio.gather(*(scan_port(d, p) for d in alive for p in ports))
        ENGINE.infer(t)

        self.phase("Empreinte des interfaces web (titre, serveur, certificat TLS)", 72)
        hsem = asyncio.Semaphore(16)

        async def fingerprint(d: Device) -> None:
            wp = [p for p in WEB_PORTS if p in d.ports][:4]
            if not wp:
                return
            async with hsem:
                try:
                    r = await asyncio.wait_for(http_fingerprint(d.ip, wp), 12)
                except asyncio.TimeoutError:
                    r = {}
            if r:
                with t.lock:
                    d.http = r
                    d.sources.add("http")
        await asyncio.gather(*(fingerprint(d) for d in alive))
        ENGINE.infer(t)

        # 9) SNMP v1/v2c + découverte v3 : MIB système, ENTITY, IF, BRIDGE, LLDP, CDP, 802.11...
        self.phase(f"SNMP sur {len(alive)} hôtes (communautés : {', '.join(cfg.snmp_communities)} + découverte v3)", 78)
        ssem = asyncio.Semaphore(24)

        async def snmp(d: Device) -> None:
            async with ssem:
                info = await self._th(snmp_probe, d.ip, cfg.snmp_communities, cfg.safe_mode)
            if not info:
                return
            with t.lock:
                d.snmp = info
                d.sources.add("snmp" if not info.get("v3_only") else "snmpv3")
                if info.get("sysName"):
                    d.names["snmp"] = info["sysName"]
            if info.get("v3_only"):
                v3 = info.get("v3") or {}
                t.add_log(f"SNMPv3 : {d.ip} ({v3.get('vendor', '?')}"
                          f"{', MAC ' + v3['engine_mac'] if v3.get('engine_mac') else ''})")
            else:
                extra = []
                if info.get("entity", {}).get("model"):
                    extra.append(info["entity"]["model"])
                if info.get("ssids"):
                    extra.append("SSID " + ", ".join(info["ssids"][:3]))
                if info.get("fdb"):
                    extra.append(f"FDB {len(info['fdb'])} MAC")
                if info.get("wifi_clients"):
                    extra.append(f"{len(info['wifi_clients'])} clients Wi-Fi")
                t.add_log(f"SNMP : {d.ip} répond ({info.get('sysName') or info.get('sysDescr', '')[:40]})"
                          + (f" : {' · '.join(extra)}" if extra else ""))
        await asyncio.gather(*(snmp(d) for d in alive))
        with t.lock:  # ARP des routeurs : hôtes supplémentaires
            for d in list(t.devices.values()):
                for ip, mac in (d.snmp.get("arp") or {}).items():
                    h = self._dev(ip)
                    if h is not None:
                        h.mac = h.mac or norm_mac(mac)
                        h.alive = True
                        h.sources.add(f"arp-snmp:{d.ip}")
        ENGINE.infer(t)

        # 10) Voisinage L2 (LLDP/CDP/STP reçus, lldpd) et traceroute
        self.phase("Voisinage niveau 2 (LLDP/CDP/STP) et traceroute", 86)
        l2: List[Dict[str, Any]] = []
        if "l2" in bg:
            try:
                res = await asyncio.wait_for(bg["l2"], cfg.passive_l2 + 10)
                for lst in res:
                    if isinstance(lst, list):
                        l2 += lst
            except (asyncio.TimeoutError, Exception):
                pass
        try:
            l2 += await asyncio.wait_for(bg["lldpd"], 8)
        except (asyncio.TimeoutError, Exception):
            pass
        hops: List[str] = []
        if "trace" in bg:
            try:
                hops = await asyncio.wait_for(bg["trace"], 40)
            except (asyncio.TimeoutError, Exception):
                hops = []
        with t.lock:
            t.context["l2_neighbors"] = l2
            t.context["traceroute"] = hops
        for n in l2:
            t.add_log(f"{n.get('protocol')} reçu sur {n.get('iface')} : {n.get('sys_name') or n.get('chassis_id') or n.get('src_mac')}"
                      f"{' (' + ', '.join(n.get('capabilities') or []) + ')' if n.get('capabilities') else ''}")
        if hops:
            t.add_log("Traceroute : " + " → ".join(hops))
        ENGINE.infer(t)

        # 10 bis) Autres réseaux privés : tables de routage (locale, SNMP, DHCP) + traceroute privé
        if cfg.net_discovery:
            self.phase("Découverte des autres réseaux privés (tables de routage, traceroute RFC 1918)", 87)
            try:
                await self._discover_networks(t, cfg, routes)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                t.add_log(f"Découverte des réseaux : erreur {e!r}")
            ENGINE.infer(t)

        # 11) Bluetooth classique (état système) et Bluetooth LE (annonces)
        if cfg.ble and not cfg.safe_mode:
            self.phase("Bluetooth : appareils classiques appairés/connectés et annonces BLE", 90)
            try:
                bt_list = await asyncio.to_thread(collect_bt_classic)
                with t.lock:
                    for b in bt_list:
                        addr = str(b.get("address", "")).upper()
                        if not addr:
                            continue
                        bid = f"bt:{addr}"
                        d = t.devices.get(bid) or Device(id=bid, mac=norm_mac(addr))
                        d.bt, d.alive = b, bool(b.get("connected"))
                        d.sources.add("bt")
                        if b.get("name"):
                            d.names["bt"] = b["name"]
                        if d.mac and not d.vendor:
                            d.vendor, d.vendor_cat = OUI.lookup(d.mac)
                        t.devices[bid] = d
                if bt_list:
                    t.add_log(f"Bluetooth classique : {len(bt_list)} appareil(s) appairé(s), "
                              f"{sum(1 for b in bt_list if b.get('connected'))} connecté(s)")
            except Exception as e:
                t.add_log(f"Bluetooth classique indisponible : {e}")
            if HAS_BLEAK:
                try:
                    found = await collect_ble(cfg.ble_timeout)
                    with t.lock:
                        for b in found:
                            addr = str(b["address"])
                            twin = t.devices.get(f"bt:{addr.upper()}")
                            if twin is not None:
                                twin.ble = b
                                twin.alive = True
                                continue
                            bid = f"ble:{addr}"
                            d = t.devices.get(bid) or Device(id=bid, mac=norm_mac(addr))
                            d.ble, d.alive = b, True
                            d.sources.add("ble")
                            if b.get("name"):
                                d.names["ble"] = b["name"]
                            if b.get("manufacturer"):
                                d.vendor = ", ".join(b["manufacturer"])
                            t.devices[bid] = d
                    t.add_log(f"Bluetooth LE : {len(found)} annonce(s)")
                except Exception as e:
                    t.add_log(f"BLE indisponible : {e}")

        # 12) Inférence finale + résumé du rattachement de cette machine
        self.phase("Inférence finale de la topologie", 97)
        ENGINE.infer(t)
        with t.lock:
            local = next((d for d in t.devices.values() if d.is_local), None)
            if local:
                for l in t.links.values():
                    if local.id in (l.a, l.b) and l.kind in ("wifi", "ethernet"):
                        other = t.devices.get(l.b if l.a == local.id else l.a)
                        t.add_log(f"Cette machine ({l.meta.get('iface') or '?'}) → {other.label() if other else '?'} : "
                                  f"{KIND_LABELS.get(l.kind)} {'confirmée' if l.status == 'confirmed' else 'déduite'} "
                                  f"({round(l.confidence * 100)} %)")
