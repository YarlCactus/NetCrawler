"""Moteur d'inférence explicable (rôles, équipements N2, liaisons)."""
from __future__ import annotations

import collections
import ipaddress
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import Device, Evidence, Link, Topology, _jsonable, noisy_or
from .oui import AP_VENDORS, OUI
from .utils import IP4_RE, bssid_relation, in_net, is_random_mac, is_useful_mac, norm_mac, normtext

# --------------------------------------------------------------------------------------
# Moteur d'inférence explicable
# --------------------------------------------------------------------------------------
# Clés de contexte utilisées (renseignées par l'orchestrateur de scan) :
#   interfaces, gateway, gateways [{gateway, iface}], local_ip, local_ips, local_iface, local_kind,
#   wifi (interface principale), wifi_by_iface {iface: info}, wifi_neighbors {iface: [..]},
#   nets (scannable_networks), network, dhcp {leases, discover}, l2_neighbors [..], traceroute [..]
INFRA_ROLES = {"gateway", "router", "switch", "switch_presumed", "ap"}
# Rôles qu'une analyse IA peut proposer (les rôles local / ble / internet / switch_presumed restent réservés aux règles)
AI_ROLES = ("gateway", "router", "switch", "ap", "host", "server", "nas", "printer", "phone", "media", "iot", "camera",
            "virtual")
SWITCH_KW = ("switch", "catalyst", "procurve", "edgeswitch", "usw", "gs108", "gs110", "gs3", "sg3", "sg2", "tl-sg",
             "cbs", "nexus", "smart managed", "crs3", "css3", "aruba 2930", "netgear gs")
AP_KW = ("access point", "point d'acces", "uap", "u6-", "u6 ", "u7", "wap", "airos", "eap2", "eap6", "eap", "aironet",
         "instant ap", "nanostation", "litebeam", "airmax", "cap ac", "wap ac", "deco", "orbi", "repeater", "repeteur",
         "répéteur", "range extender", "extender", "velop", "eero", "airport", "mesh", "wlan ap", "wireless ap")
ROUTER_KW = ("router", "routeur", "routeros", "edgeos", "edgerouter", "ios xe", "junos", "fritz", "livebox", "freebox",
             "bbox", "sfr box", "opnsense", "pfsense", "openwrt", "gateway", "udm", "usg", "asuswrt")
MESH_KW = ("deco", "orbi", "velop", "eero", "mesh", "satellite", "nest wifi", "google wifi", "airties", "plume", "repeater",
           "répéteur", "repeteur", "extender")
OS_PATTERNS = [(r"routeros|mikrotik", "MikroTik RouterOS"), (r"edgeos|edgerouter", "Ubiquiti EdgeOS"),
               (r"unifi", "UniFi OS"), (r"openwrt|luci", "OpenWrt"), (r"cisco ios|ios xe|nx-os|ios software", "Cisco IOS"),
               (r"junos", "Junos"), (r"fritz", "FRITZ!OS"), (r"windows|microsoft-iis|microsoft-httpapi", "Windows"),
               (r"synology|diskstation", "Synology DSM"), (r"qnap|qts", "QNAP QTS"), (r"ubuntu", "Ubuntu Linux"),
               (r"debian|raspbian", "Debian Linux"), (r"darwin|mac os|macos", "macOS"), (r"pfsense|opnsense|freebsd", "FreeBSD"),
               (r"linux", "Linux")]
RADIO_SOURCES = {"BSSID", "BSSID voisin", "SNMP IF-MIB", "SNMP 802.11", "SNMP clients Wi-Fi", "Ubiquiti Discovery",
                 "LLDP local", "UPnP"}


class InferenceEngine:
    """Déduit rôles, équipements N2, points d'accès et liaisons. Chaque conclusion porte ses preuves."""

    def infer(self, topo: Topology) -> None:
        with topo.lock:
            for k in [k for k, d in topo.devices.items() if d.synthetic]:
                del topo.devices[k]
            ctx = topo.context
            devs = list(topo.devices.values())
            for d in devs:
                self._enrich(d)
            aux = self._prepare(devs, ctx)
            for d in devs:
                self._role(d, ctx, aux)
            links: Dict[str, Link] = {}
            self._links(topo, devs, ctx, links, aux)
            topo.links = links
            topo.version += 1

    # ---- Outils -------------------------------------------------------------------------
    @staticmethod
    def _mac_rel(d: Device, bssid: str) -> Optional[Tuple[float, str]]:
        best = None
        for m in d.all_macs():
            r = bssid_relation(m, bssid)
            if r and (best is None or r[0] > best[0]):
                best = r
        return best

    @staticmethod
    def _match_neighbor(cands: List[Device], n: Dict[str, Any], exclude: Optional[Device] = None) -> Optional[Device]:
        """Retrouve l'appareil correspondant à un voisin LLDP/CDP (MAC de châssis, IP de gestion ou nom)."""
        macs = {norm_mac(str(n.get(k, ""))) for k in ("chassis_id", "src_mac", "port_id")} - {""}
        ip = str(n.get("mgmt_ip") or "")
        name = normtext(str(n.get("sys_name") or n.get("sysName") or n.get("deviceId") or "").split(".")[0])
        for d in cands:
            if d is exclude:
                continue
            if (macs & d.all_macs()) or (ip and d.ip == ip):
                return d
        if name:
            for d in cands:
                if d is exclude:
                    continue
                if any(normtext(str(v).split(".")[0]) == name for v in [d.hostname, *d.names.values()] if v):
                    return d
        return None

    @staticmethod
    def _baseline(gw: Optional[Device]) -> Optional[float]:
        if gw is None:
            return None
        return gw.rtt_stats()[1]

    # ---- Enrichissement & identité ------------------------------------------------------
    def _enrich(self, d: Device) -> None:
        if d.id.startswith(("ble:", "bt:")):
            for src in ("ble", "bt"):
                if d.names.get(src):
                    d.hostname = d.names[src]
            return
        sn, ds = d.snmp, d.disco
        v3 = sn.get("v3") or {}
        txt = d.mdns.get("txt") or {}
        ent = sn.get("entity") or {}
        cand_macs = list(sn.get("macs") or []) + list(sn.get("radio_macs") or []) + list(ds.get("macs") or [])
        for k in ("bridge_mac",):
            if sn.get(k):
                cand_macs.append(sn[k])
        if v3.get("engine_mac"):
            cand_macs.append(v3["engine_mac"])
        if ds.get("mac"):
            cand_macs.append(ds["mac"])
        for m in cand_macs:
            m = norm_mac(str(m))
            if is_useful_mac(m) and m != d.mac:
                d.extra_macs.add(m)
        if d.mac:
            d.random_mac = is_random_mac(d.mac)
            if not d.vendor or d.vendor.startswith("MAC privée") or d.raw.get("vendor_src", "oui") == "oui":
                d.vendor, d.vendor_cat = OUI.lookup(d.mac)
                d.raw["vendor_src"] = "oui"
        if (not d.vendor or d.vendor_cat == "random") and d.extra_macs:
            for m in sorted(d.extra_macs):
                v, cat = OUI.lookup(m)
                if v and cat != "random":
                    d.vendor, d.vendor_cat = v, cat
                    break
        better, bcat = "", ""
        if ds.get("protocol") == "ubnt":
            better, bcat = "Ubiquiti", "net"
        elif ds.get("protocol") == "mndp":
            better, bcat = "MikroTik", "net"
        elif ent.get("mfg"):
            better = ent["mfg"]
        elif d.ssdp.get("manufacturer"):
            better = d.ssdp["manufacturer"]
        elif sn.get("enterprise_name") and sn.get("enterprise_cat") not in ("server", ""):
            better, bcat = sn["enterprise_name"], sn.get("enterprise_cat", "")
        elif v3.get("vendor") and v3.get("cat") not in ("server", ""):
            better, bcat = v3["vendor"], v3.get("cat", "")
        elif txt.get("usb_mfg") or txt.get("mf"):
            better = txt.get("usb_mfg") or txt.get("mf")
        if better and (not d.vendor or d.vendor_cat in ("random", "")):
            d.vendor, d.vendor_cat = better[:50], bcat or d.vendor_cat
            d.raw["vendor_src"] = "protocole"
        elif better and bcat and normtext(better)[:5] not in normtext(d.vendor):
            d.raw["vendor_protocol"] = better
        ssdp_model = " ".join(x for x in (d.ssdp.get("modelName", ""), d.ssdp.get("modelNumber", ""))
                              if x and x not in d.ssdp.get("modelName", "")[:0] + "") .strip()
        if d.ssdp.get("modelNumber") and d.ssdp.get("modelNumber") in d.ssdp.get("modelName", ""):
            ssdp_model = d.ssdp.get("modelName", "")
        model = ent.get("model") or ds.get("model") or ds.get("platform") or ssdp_model or txt.get("md") or \
            txt.get("model") or txt.get("usb_mdl") or txt.get("rpmd") or txt.get("am") or d.wsd.get("onvif_hardware") or \
            d.model
        d.model = str(model or "")[:60]
        d.serial = str(ent.get("serial") or sn.get("prtSerial") or d.ssdp.get("serialNumber") or txt.get("serialnumber") or
                       d.serial or "")[:60]
        d.firmware = str(ent.get("sw_rev") or ent.get("fw_rev") or ds.get("firmware") or d.firmware or "")[:80]
        if ds.get("hostname"):
            d.names.setdefault("disco", ds["hostname"])
        if d.wsd.get("onvif_name"):
            d.names.setdefault("wsd", d.wsd["onvif_name"])
        if d.llmnr.get("name"):
            d.names.setdefault("llmnr", d.llmnr["name"])
        if sn.get("lldpLocSysName") and not d.names.get("snmp"):
            d.names["snmp"] = sn["lldpLocSysName"]
        for src in ("snmp", "disco", "lldp", "mdns", "netbios", "llmnr", "dns", "ssdp", "wsd", "dhcp", "ble", "bt"):
            if d.names.get(src):
                d.hostname = d.names[src]
                break
        hay = " ".join([sn.get("sysDescr", ""), " ".join(str(v) for v in d.ports.values()), d.ssdp.get("server", ""),
                        json.dumps(_jsonable(d.http))[:3000] if d.http else "", str(ds.get("platform", ""))]).lower()
        osg = ""
        for pat, name in OS_PATTERNS:
            if re.search(pat, hay):
                osg = name
                break
        if not osg and txt.get("osxvers"):
            osg = "macOS"
        if not osg and (62078 in d.ports or any("_apple-mobdev2" in s for s in d.services)):
            osg = "iOS / iPadOS"
        if not osg and (d.netbios.get("name") or 3389 in d.ports or "Computer" in " ".join(d.wsd.get("types", []))):
            osg = "Windows"
        if not osg and d.ttl:
            osg = "Windows (TTL 128)" if 64 < d.ttl <= 128 else ("Système embarqué / équipement réseau (TTL 255)"
                                                                if d.ttl > 128 else "Linux / Unix / macOS / mobile (TTL 64)")
        d.os_guess = osg

    # ---- Préparation : BSSID, DHCP, voisins L2, MAC partagées ---------------------------
    def _prepare(self, devs: List[Device], ctx: Dict[str, Any]) -> Dict[str, Any]:
        aux: Dict[str, Any] = {"bssids": [], "dhcp_servers": {}, "dhcp_relays": set(), "capwap": set(),
                               "dns_servers": set(), "l2_match": collections.defaultdict(list), "mac_nat": []}
        wb = ctx.get("wifi_by_iface") or ({ctx.get("local_iface", "?"): ctx["wifi"]} if ctx.get("wifi") else {})
        ssids: Set[str] = set()
        for ifn, w in wb.items():
            if w.get("bssid"):
                aux["bssids"].append({"bssid": w["bssid"], "ssid": w.get("ssid", ""), "iface": ifn, "connected": True})
            if w.get("ssid"):
                ssids.add(w["ssid"])
        seen = {b["bssid"] for b in aux["bssids"]}
        for ifn, lst in (ctx.get("wifi_neighbors") or {}).items():
            for n in lst or []:
                if n.get("bssid") and n["bssid"] not in seen and n.get("ssid") and n.get("ssid") in ssids:
                    seen.add(n["bssid"])
                    aux["bssids"].append({"bssid": n["bssid"], "ssid": n.get("ssid", ""), "iface": ifn, "connected": False,
                                          "signal": n.get("signal"), "channel": n.get("channel")})
        cands = [d for d in devs if not d.is_local and not d.synthetic and not d.id.startswith(("ble:", "bt:"))]
        for b in aux["bssids"]:
            best = None
            for d in cands:
                rel = self._mac_rel(d, b["bssid"])
                if rel and (best is None or rel[0] > best[1][0]):
                    best = (d, rel)
            b["match"] = best[0].id if best else None
            b["why"], b["w"] = (best[1][1], best[1][0]) if best else ("", 0.0)
        dh = ctx.get("dhcp") or {}
        for ifn, lease in (dh.get("leases") or {}).items():
            sid = str(lease.get("server_id") or "")
            if not IP4_RE.fullmatch(sid):
                continue
            s = aux["dhcp_servers"].setdefault(sid, {"routers": set(), "sources": set(), "offers": 0, "ifaces": set()})
            s["sources"].add("bail système")
            s["ifaces"].add(ifn)
            s["routers"].update(IP4_RE.findall(str(lease.get("router", ""))))
            aux["dns_servers"].update(IP4_RE.findall(str(lease.get("dns", ""))))
        for ifn, res in (dh.get("discover") or {}).items():
            for o in (res or {}).get("offers") or []:
                sid = str(o.get("server_id") or o.get("src_ip") or "")
                if not sid:
                    continue
                s = aux["dhcp_servers"].setdefault(sid, {"routers": set(), "sources": set(), "offers": 0, "ifaces": set()})
                s["offers"] += 1
                s["sources"].add("DHCPOFFER")
                s["ifaces"].add(ifn)
                opts = o.get("options") or {}
                s["routers"].update(x for x in (opts.get("router") or []) if isinstance(x, str))
                aux["dns_servers"].update(x for x in (opts.get("dns") or []) if isinstance(x, str))
                aux["capwap"].update(x for x in (opts.get("capwap_ac") or []) if isinstance(x, str))
                if opts.get("vendor_specific"):
                    s["opt43"] = True
                if o.get("relay"):
                    aux["dhcp_relays"].add(o["relay"])
                if o.get("src_ip") and o["src_ip"] != sid:
                    aux["dhcp_relays"].add(o["src_ip"])
        for n in ctx.get("l2_neighbors") or []:
            if n.get("protocol") == "STP":
                continue
            t = self._match_neighbor(cands, n)
            if t:
                aux["l2_match"][t.id].append(n)
        groups: Dict[str, List[Device]] = collections.defaultdict(list)
        for d in cands:
            d.raw.pop("mac_nat", None)
            if d.mac and d.ip:
                groups[d.mac].append(d)
        for mac, g in groups.items():
            if len(g) < 2 or any(x.is_gateway for x in g):
                continue  # proxy ARP de la passerelle : pas un répéteur

            def score(x: Device) -> int:
                return 3 * bool(x.snmp) + 3 * bool(x.disco) + 2 * bool(x.http) + bool(set(x.ports) & {80, 443, 22})
            ranked = sorted(g, key=score, reverse=True)
            owner = ranked[0] if score(ranked[0]) > 0 and (len(ranked) < 2 or score(ranked[0]) > score(ranked[1])) else None
            if owner is None and not (OUI.lookup(mac)[1] == "net" or len(g) >= 3):
                continue
            aux["mac_nat"].append((mac, g, owner))
            for x in g:
                if x is not owner:
                    x.raw["mac_nat"] = mac
        return aux

    # ---- Rôles -------------------------------------------------------------------------
    def _role(self, d: Device, ctx: Dict[str, Any], aux: Dict[str, Any]) -> None:
        if d.synthetic:
            return
        if d.id.startswith(("ble:", "bt:")):
            d.role, d.role_conf = "ble", 0.9
            if d.id.startswith("ble:"):
                d.role_evidence = [Evidence("BLE", f"Annonce Bluetooth LE reçue (RSSI {d.ble.get('rssi')} dBm)", 0.9)]
            else:
                d.role_evidence = [Evidence("Bluetooth", f"Appareil Bluetooth classique "
                                                         f"{'connecté' if d.bt.get('connected') else 'appairé'} "
                                                         f"({d.bt.get('source', '?')})", 0.9)]
            return
        if d.is_local:
            d.role, d.role_conf = "local", 1.0
            d.role_evidence = [Evidence("Local", "Machine exécutant NetCrawler (interfaces locales)", 1.0)]
            return
        S: Dict[str, List[Evidence]] = collections.defaultdict(list)

        def add(role: str, src: str, detail: str, w: float) -> None:
            S[role].append(Evidence(src, detail, w))

        rr = "gateway" if d.is_gateway else "router"
        apr = "gateway" if d.is_gateway else "ap"
        sn, ds, txt = d.snmp, d.disco, d.mdns.get("txt") or {}
        ent = sn.get("entity") or {}
        http_txt = " ".join(f"{h.get('title', '')} {h.get('server', '')} {' '.join(h.get('cert_names', []))}"
                            for h in (d.http or {}).values() if isinstance(h, dict))
        text = " ".join([d.hostname, d.model, sn.get("sysDescr", ""), ent.get("descr", ""), ent.get("model", ""),
                         d.ssdp.get("modelName", ""), d.ssdp.get("friendlyName", ""), d.ssdp.get("modelDescription", ""),
                         str(ds.get("platform", "")), str(ds.get("model", "")), " ".join(str(v) for v in txt.values()),
                         http_txt, " ".join(str(v) for v in d.ports.values())]).lower()
        svc = " ".join(d.services)
        ports = set(d.ports)

        # -- Routage / passerelle
        if d.is_gateway:
            add("gateway", "Routage", "Passerelle par défaut de la table de routage locale", 0.9)
        if d.raw.get("iface_gateway") and not d.is_gateway:
            add("router", "Routage", f"Passerelle de l'interface {d.raw['iface_gateway']}", 0.8)
        if d.raw.get("ndp_router"):
            add(rr, "NDP", "Annoncé comme routeur IPv6 (drapeau router NDP)", 0.5)
        tr = d.raw.get("trace_router")
        if tr:
            add(rr, "Traceroute", f"Relaie les paquets vers {', '.join(tr.get('towards') or []) or 'un autre réseau'} "
                                  f"(saut {tr.get('hop')}, « TTL expiré ») : routeur entre réseaux privés", 0.8)
        lr = [r for r in (d.snmp.get("routes") or []) if r.get("network") != "0.0.0.0/0"]
        if len(d.snmp.get("ip_addrs") or []) >= 2 and (lr or d.snmp.get("ipForwarding") == 1):
            add(rr, "SNMP IP-MIB", f"{len(d.snmp['ip_addrs'])} réseaux IP connectés"
                                   f"{f', {len(lr)} routes' if lr else ''} : routage entre sous-réseaux", 0.6)

        # -- BSSID : preuve décisive qu'un appareil est le point d'accès auquel on est associé
        for b in aux["bssids"]:
            if b.get("match") == d.id:
                if b["connected"]:
                    add(apr, "BSSID", f"{b['why']} : cette machine est associée à ce point d'accès "
                                      f"(SSID {b.get('ssid') or '?'}, interface {b.get('iface')})", b["w"])
                else:
                    add(apr, "BSSID voisin", f"{b['why']} : émet aussi le SSID « {b.get('ssid')} »", b["w"] * 0.85)
                break

        # -- DHCP : serveur, relais, contrôleur, DNS
        srv = aux["dhcp_servers"].get(d.ip)
        if srv:
            routers = sorted(srv["routers"])
            how = ", ".join(sorted(srv["sources"]))
            if d.is_gateway:
                add("gateway", "DHCP", f"Serveur DHCP du réseau ({how}) et passerelle : box/routeur principal", 0.35)
            elif d.ip in routers:
                add("router", "DHCP", f"Serveur DHCP ({how}) qui s'annonce lui-même comme routeur (option 3) : "
                                      f"routeur en cascade / second NAT", 0.6)
            elif d.vendor_cat == "net" or any(k in text for k in AP_KW):
                add("ap", "DHCP", f"Équipement réseau distribuant des baux ({how}) en annonçant la passerelle "
                                  f"{', '.join(routers) or '?'} : AP/répéteur avec serveur DHCP actif", 0.4)
                add("router", "DHCP", "Serveur DHCP sur un équipement réseau", 0.25)
            else:
                add("server", "DHCP", f"Serveur DHCP dédié ({how}) annonçant la passerelle {', '.join(routers) or '?'} "
                                      f"(Pi-hole, NAS, serveur Windows/Linux)", 0.55)
            if srv.get("opt43"):
                add("server" if not d.is_gateway else "gateway", "DHCP option 43",
                    "Distribue des options constructeur (43) : provisionnement d'AP/téléphones", 0.2)
        if d.ip in aux["dhcp_relays"] and not d.is_gateway:
            add("router", "DHCP relais", "Relaie les requêtes DHCP (giaddr) : routeur entre deux sous-réseaux", 0.55)
        if d.ip in aux["capwap"]:
            add("server", "DHCP option 138", "Annoncé comme contrôleur Wi-Fi (CAPWAP AC) par le DHCP", 0.6)
        if d.ip in aux["dns_servers"] and not d.is_gateway:
            add("server", "DHCP option 6", "Serveur DNS distribué par le DHCP (Pi-hole, AdGuard, contrôleur AD)", 0.4)

        # -- Voisinage L2 reçu directement par cette machine (LLDP/CDP)
        for n in aux["l2_match"].get(d.id, []):
            caps = n.get("capabilities") or []
            if "wlan-ap" in caps:
                add(apr, "LLDP local", f"{n['protocol']} : capacité point d'accès annoncée", 0.8)
            if "bridge" in caps or "switch" in caps:
                add("switch", "LLDP local", f"{n['protocol']} : capacité pont/commutateur annoncée", 0.6)
            if "router" in caps:
                add(rr, "LLDP local", f"{n['protocol']} : capacité routeur annoncée", 0.5)

        # -- SNMP
        if sn:
            if sn.get("ipForwarding") == 1:
                add(rr, "SNMP", "ipForwarding = 1 : l'équipement route des paquets", 0.45)
            if sn.get("bridgePorts"):
                add("switch", "SNMP BRIDGE-MIB", f"dot1dBaseNumPorts = {sn['bridgePorts']} : pont/commutateur", 0.45)
            fdb = sn.get("fdb") or {}
            if len(fdb) >= 3:
                add("switch", "SNMP FDB", f"Table CAM/FDB de {len(fdb)} MAC réparties sur {len(set(fdb.values()))} ports", 0.4)
            if sn.get("lldp") or sn.get("cdp"):
                add("switch", "LLDP/CDP", f"{len(sn.get('lldp', [])) + len(sn.get('cdp', []))} voisin(s) LLDP/CDP", 0.2)
            if len(sn.get("arp") or {}) >= 5:
                add(rr, "SNMP ARP", f"Table ARP de {len(sn['arp'])} entrées (ipNetToMedia)", 0.3)
            svcs = sn.get("sysServices")
            if isinstance(svcs, int):
                if svcs & 2 and not svcs & 4:
                    add("switch", "SNMP sysServices", "Couche 2 annoncée sans couche 3 : pont/commutateur", 0.3)
                if svcs & 4:
                    add(rr, "SNMP sysServices", "Couche 3 annoncée : fonction de routage", 0.25)
            if sn.get("radio_ifaces"):
                add(apr, "SNMP IF-MIB", f"Interface(s) radio 802.11 : {', '.join(sn['radio_ifaces'][:4])}", 0.55)
            if sn.get("ssids"):
                add(apr, "SNMP 802.11", f"SSID diffusé(s) : {', '.join(sn['ssids'][:4])}", 0.65)
            if sn.get("wifi_clients") or sn.get("wifi_station_count"):
                n_cl = len(sn.get("wifi_clients") or []) or sn.get("wifi_station_count")
                add(apr, "SNMP clients Wi-Fi", f"{n_cl} client(s) Wi-Fi associé(s) dans la table de l'agent", 0.7)
            cat = sn.get("enterprise_cat") or (sn.get("v3") or {}).get("cat")
            if cat == "printer":
                add("printer", "SNMP", f"Agent SNMP {sn.get('enterprise_name') or (sn.get('v3') or {}).get('vendor')}", 0.4)
            if cat == "nas":
                add("nas", "SNMP", "Agent SNMP de NAS", 0.45)
            if sn.get("prtSerial"):
                add("printer", "SNMP Printer-MIB", f"Printer-MIB présente (n° de série {sn['prtSerial']})", 0.5)

        # -- Protocoles de découverte constructeurs
        if ds.get("protocol") == "ubnt":
            plat = f"{ds.get('platform', '')} {ds.get('model', '')}".lower()
            mdl = ds.get("model") or ds.get("platform") or "?"
            if re.search(r"udm|ugw|usg|uxg|ucg|udr|er-|edgerouter|ux\b", plat):
                add(rr, "Ubiquiti Discovery", f"Passerelle/routeur Ubiquiti ({mdl})", 0.75)
            elif re.search(r"usw|us-\d|switch|es-\d|usf", plat):
                add("switch", "Ubiquiti Discovery", f"Switch Ubiquiti ({mdl})", 0.75)
            elif ds.get("essid") or re.search(r"uap|u6|u7|nanostation|litebeam|nanobeam|powerbeam|airmax|uk-|ual|uwb|nanohd|flexhd|iw", plat):
                add(apr, "Ubiquiti Discovery", f"Point d'accès Ubiquiti ({mdl})" +
                    (f", SSID {ds['essid']}" if ds.get("essid") else ""), 0.8)
            else:
                add("ap", "Ubiquiti Discovery", f"Équipement Ubiquiti ({mdl})", 0.4)
        elif ds.get("protocol") == "mndp":
            board = f"{ds.get('platform', '')} {ds.get('model', '')} {ds.get('hostname', '')}".lower()
            mdl = ds.get("model") or ds.get("platform") or "?"
            if re.search(r"\b(cap|wap|wapr|mantbox|sxt|lhg|disc|groove|audience)", board):
                add(apr, "MikroTik MNDP", f"Point d'accès MikroTik ({mdl})", 0.7)
            elif re.search(r"\b(crs|css|netpower)", board):
                add("switch", "MikroTik MNDP", f"Switch MikroTik ({mdl})", 0.7)
            else:
                add(rr, "MikroTik MNDP", f"Routeur MikroTik RouterOS ({mdl})", 0.6)

        # -- Mots-clés (nom, descriptions SNMP/UPnP/HTTP, modèle)
        for kw in SWITCH_KW:
            if kw in text:
                add("switch", "Nom/description", f"Mot-clé « {kw} » dans le nom, le modèle ou la description", 0.35)
                break
        for kw in AP_KW:
            if kw in text:
                add(apr, "Nom/description", f"Mot-clé « {kw} » dans le nom, le modèle ou la description", 0.4)
                break
        hn = d.hostname.lower()
        if re.search(r"(^|[^a-z])(ap|wap|uap|repeteur|repeater|extender|mesh|satellite|borne)([^a-z]|$)", hn):
            add(apr, "Nom d'hôte", f"Nom « {d.hostname} » de type point d'accès / répéteur", 0.4)
        if re.search(r"(^|[^a-z])sw([^a-z]|$)|switch", hn):
            add("switch", "Nom d'hôte", f"Nom « {d.hostname} » de type switch", 0.35)
        if re.search(r"(^|[^a-z])(rt|gw|router|routeur)([^a-z]|$)", hn) and not d.is_gateway:
            add("router", "Nom d'hôte", f"Nom « {d.hostname} » de type routeur", 0.3)
        for kw in ROUTER_KW:
            if kw in text and not d.is_gateway:
                add("router", "Nom/description", f"Mot-clé « {kw} »", 0.3)
                break

        # -- Empreinte HTTP/TLS
        seen_roles: Set[str] = set()
        for port, h in (d.http or {}).items():
            if not isinstance(h, dict):
                continue
            for hint in (h.get("hints") or [])[:2]:
                r = hint.get("role", "")
                if r == "gateway" and not d.is_gateway:
                    r = "router"
                if r == "ap" and d.is_gateway:
                    r = "gateway"
                if not r or r in seen_roles:
                    continue
                seen_roles.add(r)
                label = h.get("title") or h.get("server") or ", ".join(h.get("cert_names", [])[:1]) or hint.get("vendor")
                add(r, "HTTP", f"Interface web (port {port}) « {label} » : {hint.get('vendor') or r}", 0.4)

        # -- Constructeur (OUI)
        if d.vendor_cat == "net":
            vlow = d.vendor.lower()
            ap_vendor = any(v in vlow for v in AP_VENDORS)
            add("ap", "OUI", f"Constructeur {d.vendor} : fabricant d'équipements réseau"
                             f"{' (gamme Wi-Fi/maillage répandue)' if ap_vendor else ''}", 0.22 if ap_vendor else 0.15)
            add("switch", "OUI", f"Constructeur {d.vendor} : fabricant d'équipements réseau", 0.15)
            add("router", "OUI", f"Constructeur {d.vendor} : fabricant d'équipements réseau", 0.15)
        if d.ttl is not None and d.ttl > 128:
            add("router", "TTL", f"TTL {d.ttl} (initial 255) typique d'un équipement réseau embarqué", 0.12)
            add("switch", "TTL", f"TTL {d.ttl} (initial 255) typique d'un équipement réseau embarqué", 0.12)

        # -- Ports d'administration spécifiques
        if ports & {8291, 8728}:
            add(rr, "Ports", "Winbox/API MikroTik (8291/8728) ouverts", 0.45)
        if 7547 in ports:
            add(rr, "Ports", "TR-069/CWMP (7547) : box opérateur gérée à distance", 0.35)

        # -- UPnP / SSDP
        st = " ".join(d.ssdp.get("st", [])) + " " + d.ssdp.get("deviceType", "") + " " + " ".join(d.ssdp.get("embedded", []))
        if "InternetGatewayDevice" in st or "WANConnectionDevice" in st or "WANDevice" in st:
            add(rr, "UPnP", "Annonce InternetGatewayDevice/WANDevice (SSDP)", 0.45)
        if "WLANAccessPoint" in st:
            add(apr, "UPnP", "Annonce WLANAccessPointDevice (SSDP)", 0.5)
        if "WFADevice" in st:
            add(apr, "UPnP", "Annonce WFADevice (WPS Wi-Fi Alliance) : routeur ou point d'accès", 0.35)
        if "MediaRenderer" in st or "MediaServer" in st:
            add("media", "UPnP", "Service UPnP multimédia", 0.35)

        # -- WS-Discovery
        types = " ".join(d.wsd.get("types", []))
        if "NetworkVideoTransmitter" in types or d.wsd.get("onvif_hardware"):
            add("camera", "WS-Discovery", f"Caméra ONVIF {d.wsd.get('onvif_hardware', '')}".strip(), 0.65)
        if re.search(r"Print", types):
            add("printer", "WS-Discovery", "Service d'impression WSD", 0.5)
        elif re.search(r"Scan", types):
            add("printer", "WS-Discovery", "Service de numérisation WSD", 0.3)
        elif re.search(r"Computer", types):
            add("host", "WS-Discovery", "Découverte réseau Windows (pub:Computer)", 0.45)

        # -- Services applicatifs
        if any(s in svc for s in ("_ipp.", "_ipps.", "_printer.", "_pdl-datastream.")) or ports & {9100, 631}:
            add("printer", "mDNS/ports", "Services d'impression (IPP/LPD/9100)", 0.55)
        if d.vendor_cat == "printer":
            add("printer", "OUI", f"Constructeur {d.vendor}", 0.25)
        if "_airport." in svc:
            add(apr, "mDNS", "Service _airport : borne Apple AirPort", 0.65)
        if any(s in svc for s in ("_airplay.", "_raop.", "_googlecast.", "_spotify-connect.", "_sonos.", "_amzn-wplay.",
                                  "_androidtvremote2.")) or ports & {8008, 8009, 1400}:
            add("media", "mDNS/ports", "Services de diffusion (AirPlay/Cast/Spotify/Sonos)", 0.5)
        if d.vendor_cat == "media":
            add("media", "OUI", f"Constructeur {d.vendor}", 0.2)
        if d.vendor_cat == "console":
            add("media", "OUI", f"Console de jeu ({d.vendor})", 0.45)
        if 62078 in ports or "_apple-mobdev2" in svc or ("_companion-link" in svc and d.random_mac):
            add("phone", "Port/mDNS", "Service de synchronisation iOS (62078 / companion-link)", 0.55)
        if d.random_mac and d.vendor_cat in ("random", "apple", "mobile", "") and not d.raw.get("mac_nat"):
            add("phone", "MAC", "Adresse MAC privée aléatoire : smartphone/tablette probable", 0.3)
        if d.vendor_cat == "mobile":
            add("phone", "OUI", f"Constructeur {d.vendor}", 0.2)
        if d.vendor_cat == "iot" or "_hap." in svc or "_matter" in svc or "_esphomelib." in svc or "_hue." in svc or \
                1883 in ports:
            add("iot", "OUI/mDNS", f"Objet connecté ({d.vendor or 'HomeKit/Matter/MQTT'})", 0.5)
        if d.vendor_cat == "camera" or (554 in ports and not (ports & {8008, 1400})):
            add("camera", "OUI/ports", "RTSP (554) ou constructeur de caméras", 0.45)
        if d.vendor_cat == "nas" or ("_smb." in svc and ports & {5000, 5001}) or "_adisk." in svc:
            add("nas", "OUI/ports", "Partage SMB/Time Machine + interface d'administration de NAS", 0.55)
        if 22 in ports and ports & {80, 443, 53} and d.vendor_cat in ("sbc", "pc", "virtual", ""):
            add("server", "Ports", "SSH + services web/DNS : serveur", 0.4)
        if "_home-assistant." in svc:
            add("server", "mDNS", "Home Assistant", 0.6)
        if d.vendor_cat == "virtual":
            add("server", "OUI", f"Interface virtuelle ({d.vendor}) : machine virtuelle", 0.35)
        if (d.ttl is not None and 64 < d.ttl <= 128) or ports & {3389, 445} or d.netbios.get("name"):
            add("host", "TTL/NetBIOS", "Pile Windows (TTL 128, SMB/RDP ou NetBIOS)", 0.35)
        if d.netbios.get("domain_controller"):
            add("server", "NetBIOS", "Contrôleur de domaine (suffixe 1C)", 0.6)

        # -- Analyse IA : verdict d'un LLM, combiné aux autres preuves (ne remplace pas les règles)
        ai = d.ai or {}
        if ai.get("role") in AI_ROLES:
            r = ai["role"]
            if d.is_gateway and r in ("router", "ap"):
                r = "gateway"
            conf = max(0.0, min(1.0, float(ai.get("confidence") or 0.5)))
            add(r, f"IA ({ai.get('llm') or 'LLM'})", ai.get("reason") or "Classification par analyse IA",
                round(0.15 + 0.6 * conf, 2))

        if not S:
            d.role, d.role_conf = "host", 0.35
            d.role_evidence = [Evidence("Défaut", "Aucun indice d'infrastructure : hôte terminal par défaut", 0.35)]
            d.raw.pop("role_alternatives", None)
            return
        best = max(S.items(), key=lambda kv: noisy_or(kv[1]))
        d.role, d.role_conf = best[0], min(0.99, noisy_or(best[1]))
        d.role_evidence = sorted(best[1], key=lambda e: -e.weight)
        alts = sorted(((r, noisy_or(e)) for r, e in S.items() if r != best[0]), key=lambda x: -x[1])[:3]
        d.raw["role_alternatives"] = {r: round(p, 2) for r, p in alts}
        if d.is_gateway:
            d.raw["wifi_radio"] = any(e.source in RADIO_SOURCES for e in S.get("gateway", []))

    # ---- Médium (Wi-Fi vs Ethernet) -----------------------------------------------------
    def _medium(self, d: Device, ctx: Dict[str, Any], baseline: Optional[float]) -> Tuple[str, float, List[Evidence]]:
        w: List[Evidence] = []
        e: List[Evidence] = []
        avg, jit = d.rtt_stats()
        local_wifi = ctx.get("local_kind") == "wifi"
        if avg is not None and jit is not None:
            if local_wifi and baseline is not None:
                if jit > baseline * 2 + 2:
                    w.append(Evidence("RTT/gigue", f"Gigue {jit:.1f} ms bien supérieure à celle de la passerelle "
                                                   f"({baseline:.1f} ms) : saut sans fil supplémentaire probable", 0.35))
                elif jit <= baseline * 1.5 + 0.5:
                    e.append(Evidence("RTT/gigue", f"Gigue {jit:.1f} ms comparable à la passerelle ({baseline:.1f} ms) : "
                                                   f"aucun saut sans fil supplémentaire visible", 0.25))
            else:
                if jit >= 3 or avg >= 5:
                    w.append(Evidence("RTT/gigue", f"Latence {avg:.1f} ms, gigue {jit:.1f} ms : variabilité typique du Wi-Fi", 0.35))
                elif jit < 0.6 and avg < 1.5:
                    e.append(Evidence("RTT/gigue", f"Latence {avg:.2f} ms, gigue {jit:.2f} ms : très stable, typique du filaire", 0.35))
        if d.raw.get("mac_nat"):
            w.append(Evidence("MAC-NAT", "Répond avec la MAC d'un autre appareil : derrière un répéteur Wi-Fi", 0.6))
        if d.random_mac and not d.raw.get("mac_nat"):
            w.append(Evidence("MAC", "MAC privée aléatoire (fonction des OS mobiles en Wi-Fi)", 0.35))
        if d.vendor_cat in ("mobile", "iot", "random") or d.role in ("phone", "iot"):
            w.append(Evidence("OUI/rôle", f"{d.vendor or d.role} : appareils majoritairement sans fil", 0.3))
        if d.os_guess.startswith("iOS"):
            w.append(Evidence("OS", "iPhone/iPad : toujours en Wi-Fi sur le réseau local", 0.4))
        if d.role == "media" and d.vendor_cat != "media":
            w.append(Evidence("Rôle", "Appareil de diffusion souvent connecté en Wi-Fi", 0.15))
        if d.ble or d.bt:
            w.append(Evidence("Bluetooth", "Le même appareil émet en Bluetooth : radio sans fil présente", 0.15))
        if d.role in ("printer", "nas", "server", "switch", "router", "gateway"):
            e.append(Evidence("Rôle", f"Rôle {d.role} : généralement câblé", 0.3))
        if d.vendor_cat in ("nas", "virtual"):
            e.append(Evidence("OUI", f"{d.vendor} : interface typiquement filaire", 0.25))
        ai = d.ai or {}
        if ai.get("medium") in ("wifi", "ethernet"):
            conf = max(0.0, min(1.0, float(ai.get("confidence") or 0.5)))
            wifi = ai["medium"] == "wifi"
            (w if wifi else e).append(Evidence(
                f"IA ({ai.get('llm') or 'LLM'})",
                f"Analyse IA : {'Wi-Fi' if wifi else 'liaison filaire'} probable pour ce type d'appareil",
                round(0.1 + 0.35 * conf, 2)))
        pw, pe = noisy_or(w), noisy_or(e)
        if pw >= 0.3 and pw > pe:
            return "wifi", min(0.9, pw - pe * 0.3), w + e
        if pe >= 0.3 and pe >= pw:
            return "ethernet", min(0.9, pe - pw * 0.3), e + w
        return "unknown", max(0.25, min(0.4, max(pw, pe))), (w + e) or [
            Evidence("Défaut", "Indices insuffisants pour distinguer Wi-Fi et Ethernet", 0.25)]

    # ---- Liaisons ----------------------------------------------------------------------
    def _links(self, topo: Topology, devs: List[Device], ctx: Dict[str, Any], links: Dict[str, Link],
               aux: Dict[str, Any]) -> None:
        def put(l: Link) -> None:
            old = links.get(l.id)
            if old is None or l.confidence > old.confidence:
                if old:
                    l.evidence += [e for e in old.evidence if e.detail not in {x.detail for x in l.evidence}]
                links[l.id] = l

        def synth(did: str, role: str, label: str, conf: float, evs: List[Evidence], **kw: Any) -> Device:
            if did in topo.devices and topo.devices[did].synthetic:
                return topo.devices[did]
            d = Device(id=did, role=role, role_conf=conf, role_evidence=evs, synthetic=True, hostname=label, alive=True, **kw)
            topo.devices[did] = d
            return d

        def drop_wifi(did: str, keep_iface: Optional[str] = None) -> None:
            for lid in [lid for lid, l in links.items() if did in (l.a, l.b) and l.kind == "wifi"
                        and (keep_iface is None or l.meta.get("iface") != keep_iface)]:
                del links[lid]

        real = [d for d in devs if not d.synthetic and not d.id.startswith(("ble:", "bt:"))]
        by_mac: Dict[str, Device] = {}
        for d in real:
            for m in d.all_macs():
                by_mac.setdefault(m, d)
        local = next((d for d in devs if d.is_local), None)
        gw = next((d for d in devs if d.is_gateway), None)
        aps = sorted([d for d in devs if d.role == "ap"], key=lambda x: -x.role_conf)
        assigned: Set[str] = set()
        net = ctx.get("network")
        baseline = self._baseline(gw)
        gw_has_wifi = bool(gw and gw.raw.get("wifi_radio"))
        synth_aps: List[Device] = []
        local_aps: List[Device] = []

        gw_by_if: Dict[str, Device] = {}
        for g in ctx.get("gateways") or []:
            dv = topo.devices.get(f"ip:{g.get('gateway')}")
            if dv:
                gw_by_if.setdefault(str(g.get("iface")), dv)
                if dv is not gw:
                    dv.raw["iface_gateway"] = g.get("iface")

        def iface_gw(itf: Dict[str, Any]) -> Optional[Device]:
            for key in [itf.get("name", "")] + [a["addr"] for a in itf.get("ipv4", [])]:
                if key in gw_by_if:
                    return gw_by_if[key]
            return gw if (itf.get("name") == ctx.get("local_iface") or not gw_by_if) else None

        # 0) Internet, double NAT / CGNAT (traceroute) et passerelles secondaires
        if gw:
            synth("internet", "internet", "Internet", 1.0, [Evidence("Routage", "Destination de la route par défaut", 1)])
            gw.alive = True
            hops = [h for h in (ctx.get("traceroute") or []) if h and h != "*"]
            chain: List[str] = []
            for h in hops:
                try:
                    a = ipaddress.ip_address(h)
                except ValueError:
                    break
                if a.is_private or a in ipaddress.ip_network("100.64.0.0/10"):
                    chain.append(h)
                else:
                    break
            extra = [h for h in chain if h != gw.ip]
            prev = gw
            if chain and chain[0] == gw.ip and extra:
                for i, h in enumerate(extra[:3]):
                    cg = ipaddress.ip_address(h) in ipaddress.ip_network("100.64.0.0/10")
                    node = topo.devices.get(f"ip:{h}") or synth(
                        f"hop:{h}", "router", f"{'CGNAT opérateur' if cg else 'Routeur amont'} ({h})", 0.7,
                        [Evidence("Traceroute", f"Saut {i + 2} privé ({h}) : " + (
                            "NAT de l'opérateur (CGNAT, 100.64.0.0/10)" if cg else
                            "double NAT, la passerelle est elle-même derrière un autre routeur"), 0.7)], ip=h)
                    put(Link(prev.id, node.id, "routed", "deduced", 0.75,
                             [Evidence("Traceroute", f"{prev.ip or prev.label()} → {h} (saut {i + 2})", 0.75)]))
                    prev = node
            put(Link(prev.id, "internet", "routed", "confirmed" if prev is gw else "deduced", 0.9,
                     [Evidence("Routage", f"Route par défaut via {gw.ip}" + (f", puis {', '.join(extra)}" if prev is not gw else ""), 0.9)]))
            for g2 in {id(v): v for v in gw_by_if.values()}.values():
                if g2 is not gw:
                    put(Link(g2.id, "internet", "routed", "deduced", 0.6,
                             [Evidence("Routage", f"Route par défaut secondaire via {g2.ip} ({g2.raw.get('iface_gateway')})", 0.6)]))

        # 1) Tables FDB des switches managés (preuves directes niveau 2)
        managed = False
        for sw in [d for d in real if (d.snmp.get("fdb") or {})]:
            managed = True
            ports: Dict[int, List[str]] = collections.defaultdict(list)
            for mac, p in sw.snmp["fdb"].items():
                if mac not in sw.all_macs():
                    ports[p].append(mac)
            bp, ifd = sw.snmp.get("bridge_port_ifindex") or {}, sw.snmp.get("ifDescr") or {}
            uplink = next((p for p, ms in ports.items() if gw and set(ms) & gw.all_macs()), None) if gw is not sw else None
            for p, macs in ports.items():
                known: List[Device] = []
                for m in macs:
                    k = by_mac.get(m)
                    if k is not None and k is not sw and all(k is not x for x in known):
                        known.append(k)
                pname = ifd.get(str(bp.get(str(p), p)), f"port {p}")
                if p == uplink and gw:
                    put(Link(sw.id, gw.id, "ethernet", "confirmed", 0.88,
                             [Evidence("FDB", f"MAC de la passerelle apprise sur {pname} de {sw.label()} (uplink, "
                                              f"{len(macs)} MAC agrégées)", 0.88)], {"port": pname}))
                    continue
                ap_here = [k for k in known if k.role == "ap"]
                if ap_here:
                    ap = ap_here[0]
                    put(Link(sw.id, ap.id, "ethernet", "confirmed", 0.9,
                             [Evidence("FDB", f"MAC de l'AP {ap.label()} apprise sur {pname} de {sw.label()}", 0.9)],
                             {"port": pname}))
                    assigned.add(ap.id)
                    for k in known:
                        if k is ap:
                            continue
                        kind, conf, evs = self._medium(k, ctx, baseline)
                        ev = Evidence("FDB", f"MAC apprise sur {pname} de {sw.label()}, le même port que l'AP "
                                             f"{ap.label()} : client derrière l'AP", 0.7)
                        put(Link(k.id, ap.id, "wifi", "deduced", min(0.95, noisy_or([ev] + [x for x in evs if kind == "wifi"])),
                                 [ev] + evs, {"port": pname}))
                        assigned.add(k.id)
                elif len(macs) == 1 and known:
                    k = known[0]
                    put(Link(sw.id, k.id, "ethernet", "confirmed", 0.92,
                             [Evidence("FDB", f"Seule MAC apprise sur {pname} de {sw.label()} : connexion directe", 0.92)],
                             {"port": pname}))
                    assigned.add(k.id)
                elif len(macs) >= 2:
                    pid = f"psw:{sw.id}:{p}"
                    synth(pid, "switch_presumed", f"Switch non managé ({pname})", 0.6,
                          [Evidence("FDB", f"{len(macs)} MAC agrégées sur {pname} de {sw.label()} sans AP connu : "
                                           f"commutateur non managé (ou AP non identifié) en cascade", 0.6)])
                    put(Link(sw.id, pid, "ethernet", "deduced", 0.7,
                             [Evidence("FDB", f"Plusieurs MAC derrière {pname}", 0.7)], {"port": pname}))
                    for k in known:
                        put(Link(pid, k.id, "ethernet", "deduced", 0.6,
                                 [Evidence("FDB", f"MAC apprise sur {pname} de {sw.label()}, port partagé par "
                                                  f"{len(macs)} MAC", 0.6)]))
                        assigned.add(k.id)
            assigned.add(sw.id)
            if gw and uplink is None and sw is not gw:
                put(Link(sw.id, gw.id, "ethernet", "deduced", 0.55,
                         [Evidence("Topologie", "Uplink supposé vers la passerelle (MAC de la passerelle absente de la FDB)", 0.55)]))

        # 1b) Tables de clients Wi-Fi des AP (SNMP MikroTik / Ubiquiti) : preuve directe
        for ap in [d for d in real if d.snmp.get("wifi_clients")]:
            for m in ap.snmp["wifi_clients"]:
                k = by_mac.get(m)
                if k is not None and k is not ap:
                    drop_wifi(k.id)
                    put(Link(k.id, ap.id, "wifi", "confirmed", 0.94,
                             [Evidence("SNMP AP", f"MAC {m} présente dans la table des clients Wi-Fi de {ap.label()}", 0.94)]))
                    assigned.add(k.id)
                    if k.is_local:
                        local_aps.append(ap)

        # 2) LLDP / CDP collectés par SNMP sur les équipements
        for sw in [d for d in real if d.snmp.get("lldp") or d.snmp.get("cdp")]:
            ifd = sw.snmp.get("ifDescr") or {}
            neigh = [(n, ifd.get(str(n.get("local_port")), f"port {n.get('local_port')}"), "LLDP") for n in sw.snmp.get("lldp", [])] + \
                    [(n, ifd.get(str(n.get("ifIndex")), f"ifIndex {n.get('ifIndex')}"), "CDP") for n in sw.snmp.get("cdp", [])]
            for n, port, proto in neigh:
                d = self._match_neighbor(real, n, exclude=sw)
                name = n.get("sysName") or n.get("deviceId") or n.get("chassis_id") or "?"
                if d is None:
                    caps = n.get("caps") or []
                    if not ({"bridge", "wlan-ap", "router"} & set(caps)) and proto == "LLDP":
                        continue
                    role = "ap" if "wlan-ap" in caps else "router" if "router" in caps and "bridge" not in caps else "switch"
                    d = synth(f"l2:{normtext(str(name))}", role, str(name), 0.75,
                              [Evidence(proto, f"Voisin {proto} déclaré par {sw.label()} ({', '.join(caps) or 'capacités inconnues'})", 0.75)],
                              ip=str(n.get("mgmt_ip") or ""), mac=norm_mac(str(n.get("chassis_id", ""))))
                    d.model = str(n.get("platform") or "")
                    if role == "ap":
                        synth_aps.append(d)
                put(Link(sw.id, d.id, "ethernet", "confirmed", 0.95,
                         [Evidence(proto, f"{sw.label()} annonce le voisin {name} sur {port}", 0.95)], {"port": port}))
                assigned.add(d.id)

        # 3) Rattachement de CETTE machine, interface par interface
        wifi_by_if = ctx.get("wifi_by_iface") or ({ctx.get("local_iface", "?"): ctx["wifi"]}
                                                  if ctx.get("wifi") and ctx.get("local_kind") == "wifi" else {})
        l2_by_if: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
        for n in ctx.get("l2_neighbors") or []:
            l2_by_if[str(n.get("iface", ""))].append(n)
        local_eth_pending: Optional[str] = None
        if local:
            for itf in ctx.get("interfaces", []):
                if not itf.get("up") or itf.get("kind") not in ("wifi", "ethernet", "bluetooth") or not itf.get("ipv4"):
                    continue
                name, kind = itf["name"], itf["kind"]
                ig = iface_gw(itf)
                # (a) LLDP/CDP reçus sur l'interface : voisin direct prouvé
                done = False
                for n in l2_by_if.get(name, []):
                    if n.get("protocol") == "STP":
                        continue
                    caps = n.get("capabilities") or []
                    tgt = self._match_neighbor(real, n, exclude=local)
                    if tgt is None:
                        role = "ap" if "wlan-ap" in caps else "router" if ("router" in caps and "bridge" not in caps) else "switch"
                        tgt = synth(f"l2:{n.get('chassis_id') or n.get('src_mac') or normtext(str(n.get('sys_name')))}", role,
                                    str(n.get("sys_name") or f"Voisin {n.get('protocol')}"), 0.85,
                                    [Evidence(n.get("protocol", "L2"), f"Trame {n.get('protocol')} reçue sur {name} : "
                                                                       f"{n.get('sys_name') or n.get('chassis_id')} "
                                                                       f"({', '.join(caps) or 'capacités inconnues'})", 0.85)],
                                    mac=norm_mac(str(n.get("src_mac", ""))), ip=str(n.get("mgmt_ip") or ""))
                        tgt.model = str(n.get("platform") or n.get("sys_descr") or "")[:60]
                        tgt.raw["l2"] = n
                        if role == "ap":
                            synth_aps.append(tgt)
                        if ig and ig is not tgt:
                            put(Link(tgt.id, ig.id, "ethernet", "deduced", 0.55,
                                     [Evidence("Topologie", "Uplink supposé vers la passerelle", 0.55)]))
                    lk = "wifi" if kind == "wifi" else "ethernet"
                    if lk == "wifi":
                        drop_wifi(local.id)
                    put(Link(local.id, tgt.id, lk, "confirmed", 0.96,
                             [Evidence(n.get("protocol", "L2"), f"{tgt.label()} s'annonce directement sur {name} "
                                                                f"(port {n.get('port_descr') or n.get('port_id') or '?'})", 0.96)],
                             {"iface": name, "port": n.get("port_id")}))
                    assigned.add(local.id)
                    if kind == "wifi":
                        local_aps.append(tgt)
                    done = True
                    break
                if done:
                    continue
                if kind == "bluetooth":
                    if ig:
                        put(Link(local.id, ig.id, "bluetooth", "confirmed", 0.9,
                                 [Evidence("Interface locale", f"Interface {name} Bluetooth PAN (partage de connexion) "
                                                f"via {ig.ip}", 0.9)], {"iface": name}))
                    continue
                if kind == "ethernet":
                    if not any(local.id in (l.a, l.b) and l.kind == "ethernet" for l in links.values()):
                        local_eth_pending = name
                    continue
                # (b) Wi-Fi : rapprochement BSSID <-> MAC
                w = wifi_by_if.get(name) or {}
                bssid = w.get("bssid", "")
                evs = [Evidence("Interface locale", f"Interface {name} sans fil"
                                                    f"{' (SSID ' + w['ssid'] + ')' if w.get('ssid') else ''}", 0.95)]
                if w.get("signal"):
                    evs.append(Evidence("Radio", f"Signal {w['signal']}" + (f", canal {w['channel']}" if w.get("channel") else ""), 0.3))
                if local.id in assigned and any(local.id in (l.a, l.b) and l.kind == "wifi" and l.status == "confirmed"
                                                for l in links.values()):
                    continue  # déjà prouvé par la table de clients d'un AP
                target: Optional[Device] = None
                status, conf = "confirmed", 0.95
                b = next((x for x in aux["bssids"] if x["connected"] and x["bssid"] == bssid), None) if bssid else None
                if b and b.get("match"):
                    target = topo.devices.get(b["match"])
                    evs.append(Evidence("BSSID", f"{b['why']} ({target.label() if target else '?'})", b["w"]))
                    if target is not None and target.is_gateway:
                        evs.append(Evidence("Topologie", "Le BSSID appartient à la passerelle : Wi-Fi intégré à la box", 0.6))
                elif bssid:
                    bvend, _ = OUI.lookup(bssid)
                    gwv = OUI.lookup(gw.mac)[0] if gw and gw.mac else ""
                    claimed = {x.get("match") for x in aux["bssids"] if x.get("match")}
                    free_aps = [a for a in aps if not a.is_gateway and a.id not in claimed]
                    same_oui_gw = bool(gw and gw.mac and (bssid[:8] == gw.mac[:8] or
                                                          (bvend and gwv and normtext(bvend)[:6] == normtext(gwv)[:6])))
                    if len(free_aps) == 1:
                        target, status, conf = free_aps[0], "deduced", 0.7
                        evs.append(Evidence("BSSID", f"BSSID {bssid} non rapproché d'une MAC connue, mais {target.label()} "
                                                     f"est le seul point d'accès identifié", 0.6))
                    elif same_oui_gw and not free_aps:
                        target, status, conf = gw, "deduced", 0.55
                        evs.append(Evidence("BSSID", f"BSSID {bssid} du même constructeur que la passerelle ({gwv}) : Wi-Fi "
                                                     f"de la box probable (ou répéteur du même constructeur)", 0.45))
                    else:
                        target = synth(f"ap:{bssid}", "ap", f"Point d'accès {bvend.replace(' (adresse dérivée)', '')} ({bssid})"
                                       .replace("accès  (", "accès ("), 0.85,
                                       [Evidence("BSSID", f"Cette machine est associée au BSSID {bssid}, qui ne correspond ni à la "
                                                f"passerelle ni à un appareil répondant en IP : point d'accès distinct "
                                                          f"(mode pont, IP de gestion hors plage ou filtrée)", 0.85)],
                                       mac=bssid, vendor=bvend, vendor_cat="net")
                        target.raw["bssid"] = bssid
                        target.names["wifi"] = w.get("ssid", "")
                        synth_aps.append(target)
                        evs.append(Evidence("BSSID", f"BSSID {bssid} ≠ MAC de la passerelle ({gw.mac if gw else '?'}) : "
                                                     f"point d'accès séparé", 0.85))
                        if ig:
                            put(Link(target.id, ig.id, "ethernet", "deduced", 0.55,
                                     [Evidence("Topologie", "Uplink supposé du point d'accès vers la passerelle "
                                                            "(câble ou backhaul maillé)", 0.55)]))
                else:
                    evs.append(Evidence("BSSID", w.get("note") or "BSSID inconnu : rattachement estimé", 0.2))
                    non_gw = [a for a in aps if not a.is_gateway]
                    target = non_gw[0] if non_gw else ig
                    status, conf = "deduced", (0.6 if non_gw else 0.5)
                    if non_gw:
                        evs.append(Evidence("Topologie", f"{len(non_gw)} point(s) d'accès distinct(s) de la box détecté(s) : "
                                                         f"{target.label()} retenu", 0.4))
                if target is not None:
                    drop_wifi(local.id)
                    put(Link(local.id, target.id, "wifi", status, conf, evs,
                             {"bssid": bssid, "iface": name, "ssid": w.get("ssid", "")}))
                    assigned.add(local.id)
                    local_aps.append(target)

        # 3b) Autres BSSID du même SSID : AP supplémentaires / satellites maillés
        for b in aux["bssids"]:
            if b["connected"] or b.get("match"):
                continue
            related = [a for a in synth_aps if a.mac and bssid_relation(a.mac, b["bssid"])]
            if gw and gw.mac and bssid_relation(gw.mac, b["bssid"]):
                continue
            if related:
                related[0].extra_macs.add(b["bssid"])
                continue
            v, _ = OUI.lookup(b["bssid"])
            node = synth(f"ap:{b['bssid']}", "ap", f"AP même SSID ({b['bssid']})", 0.5,
                         [Evidence("BSSID voisin", f"BSSID {b['bssid']} diffuse le même SSID « {b['ssid']} » "
                                                   f"({b.get('signal') or '?'}) : autre point d'accès, satellite maillé "
                                                   f"ou radio supplémentaire", 0.5)], mac=b["bssid"], vendor=v, vendor_cat="net")
            synth_aps.append(node)
            if gw:
                put(Link(node.id, gw.id, "unknown", "deduced", 0.4,
                         [Evidence("Topologie", "Raccordement inconnu (câble ou maillage sans fil)", 0.4)]))

        # 3c) Répéteurs en mode MAC-NAT (plusieurs IP derrière une même MAC)
        for mac, group, owner in aux["mac_nat"]:
            if owner is None:
                owner = synth(f"rep:{mac}", "ap", f"Répéteur Wi-Fi ({mac})", 0.6,
                              [Evidence("MAC-NAT", f"{len(group)} adresses IP répondent avec la MAC {mac} : répéteur/pont "
                                                   f"Wi-Fi réécrivant les adresses de ses clients", 0.6)], mac=mac)
                synth_aps.append(owner)
            else:
                owner.role_evidence = owner.role_evidence + [Evidence("MAC-NAT", f"Sa MAC est partagée par {len(group) - 1} "
                                                                                 f"autre(s) IP : répéteur en mode MAC-NAT", 0.6)]
                if owner.role not in INFRA_ROLES:
                    owner.role, owner.role_conf = "ap", max(owner.role_conf, 0.6)
                    aps.append(owner)
            if gw and owner.id not in assigned:
                put(Link(owner.id, gw.id, "wifi", "deduced", 0.5,
                         [Evidence("MAC-NAT", "Répéteur : liaison montante sans fil probable vers le réseau principal", 0.5)]))
                assigned.add(owner.id)
            for k in group:
                if k is owner or k.is_local:
                    continue
                put(Link(k.id, owner.id, "wifi", "deduced", 0.72,
                         [Evidence("MAC-NAT", f"{k.ip} répond avec la MAC {mac} de {owner.label()} : client derrière un "
                                              f"répéteur/pont Wi-Fi", 0.72)]))
                assigned.add(k.id)

        # 4) Interfaces virtuelles (VPN, tunnels, ponts de VM)
        if local:
            for itf in ctx.get("interfaces", []):
                if itf.get("kind") == "virtual" and itf.get("up") and itf.get("ipv4"):
                    vid = f"vif:{itf['name']}"
                    synth(vid, "virtual", f"{itf['name']} ({itf['ipv4'][0]['addr']})", 0.9,
                          [Evidence("Interface", f"Interface virtuelle {itf['name']} active", 0.9)], ip=itf["ipv4"][0]["addr"])
                    put(Link(local.id, vid, "virtual", "confirmed", 0.95,
                             [Evidence("Interface locale", f"Nom {itf['name']} : tunnel/VPN ou pont virtuel", 0.95)]))

        # 5) Hôtes non rattachés : heuristiques
        wifi_parents: List[Device] = []
        seen_ids: Set[str] = set()
        for a in local_aps + [a for a in aps if not a.is_gateway] + synth_aps:
            if a.id not in seen_ids and not a.is_local:
                seen_ids.add(a.id)
                wifi_parents.append(a)
        nets = ctx.get("nets") or []
        wired: List[Tuple[Device, float, List[Evidence]]] = []
        for d in real:
            if d.id in assigned or d.is_gateway or d.is_local or d.raw.get("remote_net"):
                continue  # les appareils des réseaux distants sont rattachés à l'étape 7
            if net and d.ip and not in_net(d.ip, net):
                n2 = next((n for n in nets if in_net(d.ip, n["network"])), None)
                if n2:
                    itf = next((i for i in ctx.get("interfaces", []) if i.get("name") == n2["iface"]), {"name": n2["iface"]})
                    parent = iface_gw(itf) if iface_gw(itf) and in_net(iface_gw(itf).ip, n2["network"]) else None
                    if parent is None and n2.get("kind") == "virtual" and f"vif:{n2['iface']}" in topo.devices:
                        parent = topo.devices[f"vif:{n2['iface']}"]
                    parent = parent or local
                    if parent is not None and parent is not d:
                        put(Link(d.id, parent.id, "virtual" if n2.get("kind") == "virtual" else "unknown", "deduced", 0.5,
                                 [Evidence("Sous-réseau", f"{d.ip} appartient à {n2['network']}, joint par l'interface "
                                                          f"{n2['iface']} ({n2.get('kind')})", 0.5)]))
                        if parent is not local and local and parent.id not in assigned:
                            lk = n2.get("kind") if n2.get("kind") in ("wifi", "ethernet", "bluetooth") else "unknown"
                            put(Link(local.id, parent.id, lk, "deduced", 0.65,
                                     [Evidence("Interface locale", f"Passerelle du réseau {n2['network']} sur {n2['iface']}", 0.65)],
                                     {"iface": n2["iface"]}))
                elif gw:
                    put(Link(d.id, gw.id, "routed", "deduced", 0.7,
                             [Evidence("Sous-réseau", f"{d.ip} hors de {net} : joignable via la passerelle", 0.7)]))
                continue
            if d.role in ("ap", "switch", "router") and gw:
                text = f"{d.hostname} {d.model} {d.vendor}".lower()
                if d.role == "ap" and any(k in text for k in MESH_KW):
                    put(Link(d.id, gw.id, "wifi", "deduced", 0.45,
                             [Evidence("Topologie", "Satellite maillé / répéteur : liaison montante sans fil probable "
                                                    "(ou câble)", 0.45)]))
                else:
                    put(Link(d.id, gw.id, "ethernet", "deduced", 0.6,
                             [Evidence("Topologie", f"Équipement d'infrastructure ({d.role}) : uplink câblé usuel vers la passerelle", 0.6)]))
                continue
            kind, conf, evs = self._medium(d, ctx, baseline)
            if kind == "wifi":
                if wifi_parents:
                    parent = wifi_parents[0]
                    n_ap = len(wifi_parents) + (1 if gw_has_wifi and not parent.is_gateway else 0)
                    if n_ap > 1:
                        conf *= 0.75
                        evs = evs + [Evidence("Topologie", f"{n_ap} points d'accès possibles : rattaché au plus probable "
                                                           f"({parent.label()}, celui de cette machine), sans preuve directe", 0.2)]
                    else:
                        evs = evs + [Evidence("Topologie", f"Seul point d'accès identifié : {parent.label()}", 0.3)]
                elif gw:
                    parent = gw
                    evs = evs + [Evidence("Topologie", "Aucun AP distinct : rattaché au Wi-Fi intégré de la passerelle", 0.3)]
                else:
                    continue
                put(Link(d.id, parent.id, "wifi", "deduced", conf, evs))
            elif kind == "ethernet":
                wired.append((d, conf, evs))
            elif gw:
                put(Link(d.id, gw.id, "unknown", "deduced", conf, evs))

        if local and local_eth_pending:
            wired.append((local, 0.9, [Evidence("Interface locale", f"Interface {local_eth_pending} filaire", 0.9)]))
        if wired and gw:
            if not managed and len(wired) >= 2:
                seg = synth("psw:segment", "switch_presumed", "Switch présumé (segment L2)", 0.45,
                            [Evidence("Agrégation", f"{len(wired)} hôtes classés filaires sans table FDB/LLDP : "
                                                    f"un commutateur non managé (ou les ports de la box) les relie", 0.45)])
                put(Link(seg.id, gw.id, "ethernet", "deduced", 0.5,
                         [Evidence("Topologie", "Uplink présumé du segment filaire vers la passerelle", 0.5)]))
                for d, conf, evs in wired:
                    put(Link(d.id, seg.id, "ethernet", "confirmed" if d.is_local else "deduced", conf, evs,
                             {"iface": local_eth_pending} if d.is_local else {}))
            else:
                for d, conf, evs in wired:
                    extra = [Evidence("Topologie", "Position exacte inconnue (absent des FDB) : rattaché à la passerelle", 0.2)] if managed else []
                    put(Link(d.id, gw.id, "ethernet", "confirmed" if d.is_local else "deduced", conf, evs + extra,
                             {"iface": local_eth_pending} if d.is_local else {}))

        # 6) Bluetooth (LE et classique) : lien radio local + corrélation avec les hôtes IP
        for b in [d for d in devs if d.id.startswith(("ble:", "bt:"))]:
            if local:
                if b.id.startswith("ble:"):
                    put(Link(local.id, b.id, "bluetooth", "confirmed", 0.85,
                             [Evidence("BLE", f"Publicité BLE captée localement, RSSI {b.ble.get('rssi')} dBm", 0.85)]))
                else:
                    on = bool(b.bt.get("connected"))
                    put(Link(local.id, b.id, "bluetooth", "confirmed" if on else "deduced", 0.92 if on else 0.5,
                             [Evidence("Bluetooth", "Appareil connecté à cette machine" if on else
                                       "Appareil appairé (pas forcément connecté en ce moment)", 0.92 if on else 0.5)]))
            bn = normtext(b.names.get("ble") or b.names.get("bt") or "")
            if len(bn) >= 4:
                for d in real:
                    if d.is_local or not d.hostname:
                        continue
                    hn = normtext(d.hostname.split(".")[0])
                    if len(hn) >= 4 and (bn in normtext(d.hostname) or hn in bn):
                        d.ble = {"correlated": b.names.get("ble") or b.names.get("bt"), "address": b.mac,
                                 "rssi": b.ble.get("rssi")}
                        put(Link(d.id, b.id, "bluetooth", "deduced", 0.4,
                                 [Evidence("Corrélation", f"Nom Bluetooth « {b.label()} » proche du nom d'hôte « {d.hostname} »", 0.4)]))

        # 7) Autres réseaux privés (tables de routage, SNMP, traceroute RFC 1918)
        self._remote_networks(topo, ctx, real, local, gw, put, synth)

    def _remote_networks(self, topo: Topology, ctx: Dict[str, Any], real: List[Device], local: Optional[Device],
                         gw: Optional[Device], put: Any, synth: Any) -> None:
        def dev(ip: str) -> Optional[Device]:
            return topo.devices.get(f"ip:{ip}") if ip else None

        chained: Set[Tuple[str, str]] = set()
        for rn in ctx.get("remote_networks") or []:
            srcs = rn.get("sources") or []
            reach = bool(rn.get("reachable"))
            snmp_src = any(s.startswith("SNMP") for s in srcs)
            evs = [Evidence(s.split(" :")[0] if " :" in s else "Routage", s[:1].upper() + s[1:],
                            0.8 if s.startswith(("SNMP", "traceroute")) else 0.6) for s in srcs]
            if not reach:
                evs.append(Evidence("Traceroute", "Annoncé mais aucune réponse de " + str(rn.get("probe")) +
                                    " (filtrage ou réseau inactif)", 0.2))
            conf = min(0.97, noisy_or(evs)) if reach or snmp_src else min(0.6, noisy_or(evs))
            node = synth(f"rnet:{rn['network']}", "network", f"Réseau {rn['network']}", conf, evs)
            node.raw["remote"] = rn
            # Chaîne de routeurs révélée par le traceroute. Le 1er saut est un voisin direct de cette machine
            # (passerelle ou routeur du LAN, déjà placé sur la carte) : la chaîne commence à lui.
            prev: Optional[Device] = None
            for h in [h for h in (rn.get("path") or []) if h != "*"]:
                hd = dev(h)
                if hd is None or hd is prev:
                    continue
                if prev is not None and (prev.id, hd.id) not in chained:
                    chained.add((prev.id, hd.id))
                    put(Link(prev.id, hd.id, "routed", "confirmed", 0.85,
                             [Evidence("Traceroute", f"{prev.ip or prev.label()} → {h} : saut suivant vers {rn['network']}", 0.85)]))
                prev = hd
            if not (rn.get("path") or []) and (rn.get("hops") or 0) >= 2 and gw is not None:
                prev = gw
            via = dev(rn.get("via", "")) or prev or gw or local
            owner = dev(rn.get("router_ip", ""))
            if owner is not None and via is not None and owner is not via:
                put(Link(via.id, owner.id, "routed", "confirmed" if reach else "deduced", 0.8,
                         [Evidence("Traceroute", f"{owner.ip} joint via {via.ip or via.label()}", 0.8)]))
                via = owner
            if via is not None:
                put(Link(via.id, node.id, "routed", "confirmed" if (reach or snmp_src) else "deduced", conf, evs,
                         {"network": rn["network"]}))
            for d in real:
                if d.raw.get("remote_net") == rn["network"] and d is not via and not d.raw.get("trace_router"):
                    put(Link(d.id, node.id, "unknown", "deduced", 0.6,
                             [Evidence("Sous-réseau", f"{d.ip} répond dans {rn['network']} (réseau distant)", 0.6)]))
        # Routeurs relais hors de tout réseau retenu : rattachés à la passerelle
        for d in real:
            if d.raw.get("remote_net") == "transit" and gw is not None and not any(d.id in p for p in chained):
                put(Link(gw.id, d.id, "routed", "deduced", 0.6,
                         [Evidence("Traceroute", f"Routeur {d.ip} révélé par traceroute au-delà de la passerelle", 0.6)]))


ENGINE = InferenceEngine()
