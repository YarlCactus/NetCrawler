"""Découverte des autres réseaux privés : tables de routage (locale, SNMP, DHCP option 121) et traceroute.

Règle absolue : seules des adresses RFC 1918 (10/8, 172.16/12, 192.168/16) sont sondées. Toute cible
publique est refusée (ValueError) et un traceroute s'arrête dès qu'un saut sort de l'espace privé.

Le traceroute utilise le binaire `ping` avec un TTL limité (aucun droit admin requis) : chaque TTL est
envoyé en parallèle, le routeur qui décrémente le TTL à 0 répond « TTL expiré » et révèle son adresse.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set

from ..deps import IS_WIN, OS
from ..utils import is_rfc1918

IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
UNREACH_RE = re.compile(r"unreachable|injoignable|impossible de joindre|inaccessible|no route", re.I)

# Adresses de passerelles LAN très répandues, sondées pour révéler des réseaux non annoncés.
COMMON_GATEWAYS = ("192.168.0.1", "192.168.1.1", "192.168.2.1", "192.168.3.1", "192.168.8.1", "192.168.10.1",
                   "192.168.11.1", "192.168.20.1", "192.168.50.1", "192.168.88.1", "192.168.100.1", "192.168.178.1",
                   "10.0.0.1", "10.0.1.1", "10.1.1.1", "10.10.0.1", "10.0.0.138", "172.16.0.1", "172.16.1.1",
                   "172.20.0.1")
# Destinations privées sans doute inexistantes : leur chemin révèle les routeurs en amont (double NAT).
SENTINELS = ("10.255.255.254", "172.31.255.254", "192.168.255.254")


def _check(target: str) -> None:
    if not is_rfc1918(target):
        raise ValueError(f"cible refusée (hors réseaux privés RFC 1918) : {target}")


def ttl_ping_args(ip: str, ttl: int, timeout_ms: int) -> List[str]:
    if IS_WIN:
        return ["ping", "-n", "1", "-i", str(ttl), "-w", str(timeout_ms), ip]
    secs = str(max(1, round(timeout_ms / 1000)))
    if OS == "darwin":
        return ["ping", "-c", "1", "-m", str(ttl), "-t", secs, ip]
    return ["ping", "-c", "1", "-t", str(ttl), "-W", secs, ip]


def parse_ttl_ping(out: str, target: str) -> Dict[str, Any]:
    """Interprète la sortie d'un ping à TTL limité (formats Windows FR/EN, Linux, macOS)."""
    res: Dict[str, Any] = {"hop": None, "reached": False, "unreachable": False, "rtt": None}
    for line in out.splitlines():
        ips = IP_RE.findall(line)
        if not ips:
            continue
        if target in ips and re.search(r"ttl\s*=\s*\d+", line, re.I):
            res["reached"] = True
            m = re.search(r"[=<]\s*([\d.,]+)\s*ms", line)
            res["rtt"] = float(m.group(1).replace(",", ".")) if m else None
            return res
        other = [ip for ip in ips if ip != target]
        # Ligne d'en-tête (« PING 10.0.0.1 (10.0.0.1) » / « Envoi d'une requête 'Ping' 10.0.0.1 ») : ignorée
        if other and res["hop"] is None and not re.match(r"\s*(PING|Envoi|Pinging|Statisti)", line, re.I):
            res["hop"] = other[0]
            res["unreachable"] = bool(UNREACH_RE.search(line))
    return res


async def ttl_probe(target: str, ttl: int, timeout_ms: int = 900) -> Dict[str, Any]:
    _check(target)
    try:
        p = await asyncio.create_subprocess_exec(*ttl_ping_args(target, ttl, timeout_ms),
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except (FileNotFoundError, OSError):
        return {"ttl": ttl, "hop": None, "reached": False, "unreachable": False, "rtt": None}
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout_ms / 1000 + 2.5)
    except asyncio.TimeoutError:
        try:
            p.kill()
        except Exception:
            pass
        out = b""
    except asyncio.CancelledError:
        try:
            p.kill()
        except Exception:
            pass
        raise
    return {"ttl": ttl, **parse_ttl_ping(out.decode(errors="replace"), target)}


async def trace_private(target: str, max_hops: int = 4, timeout_ms: int = 900,
                        sem: Optional[asyncio.Semaphore] = None, first_hop: Optional[str] = None,
                        retries: int = 2, retry_unreached: bool = False) -> Dict[str, Any]:
    """Traceroute vers une adresse privée. path = sauts privés avant la cible ('*' si muet).

    first_hop : premier routeur connu par la table de routage (il n'est alors pas sondé). Les routeurs
    limitent l'émission des « TTL expiré » (souvent ~1/s) : un saut muet n'est resondé, espacé d'une seconde,
    que s'il existe forcément (cible atteinte plus loin) ou si retry_unreached est demandé."""
    _check(target)
    sem = sem or asyncio.Semaphore(8)
    start = 2 if first_hop else 1

    async def one(ttl: int) -> Dict[str, Any]:
        async with sem:
            return await ttl_probe(target, ttl, timeout_ms)

    by_ttl = {r["ttl"]: r for r in await asyncio.gather(*(one(t) for t in range(start, max_hops + 1)))}
    reached = min((t for t, r in by_ttl.items() if r["reached"]), default=None)
    if reached or retry_unreached:
        for t in range(start, reached or max_hops + 1):
            n = 0
            while by_ttl[t]["hop"] is None and not by_ttl[t]["reached"] and n < retries:
                await asyncio.sleep(1.1)
                by_ttl[t] = await one(t)
                n += 1
            if by_ttl[t]["reached"] or (by_ttl[t]["hop"] and not is_rfc1918(by_ttl[t]["hop"])):
                break
    probes = [by_ttl[t] for t in sorted(by_ttl)]
    path: List[str] = [first_hop] if first_hop else []
    out: Dict[str, Any] = {"target": target, "path": path, "reached": False, "hops": None, "rtt": None,
                           "left_private": False, "unreachable_from": None}
    for r in probes:
        if r["reached"]:
            out.update(reached=True, hops=r["ttl"], rtt=r["rtt"])
            break
        hop = r["hop"]
        if hop and not is_rfc1918(hop):
            out["left_private"] = True  # le chemin quitte l'espace privé : on s'arrête là
            break
        path.append(hop or "*")
        if r["unreachable"]:
            out["unreachable_from"] = hop
            break
    while path and path[-1] == "*":
        path.pop()
    return out


# --------------------------------------------------------------------------------------
# Sources de réseaux candidats
# --------------------------------------------------------------------------------------
def _net(s: str) -> Optional[ipaddress.IPv4Network]:
    try:
        n = ipaddress.ip_network(s, strict=False)
        return n if isinstance(n, ipaddress.IPv4Network) else None
    except ValueError:
        return None


def parse_local_routes(lines: Iterable[str]) -> List[Dict[str, str]]:
    """Routes de la table locale (Windows `route print`, Linux `ip route`, macOS `netstat -rn`)."""
    out: List[Dict[str, str]] = []
    for l in lines:
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+\d+", l)
        if m:  # Windows
            n = _net(f"{m.group(1)}/{m.group(2)}")
            gw = m.group(3) if IP_RE.fullmatch(m.group(3)) else ""
            if n:
                out.append({"network": str(n), "gateway": gw, "iface": m.group(4)})
            continue
        m = re.match(r"(\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s+(?:via\s+(\S+)\s+)?dev\s+(\S+)", l)
        if m:  # Linux
            n = _net(m.group(1))
            if n:
                out.append({"network": str(n), "gateway": m.group(2) or "", "iface": m.group(3)})
            continue
        m = re.match(r"(\d+(?:\.\d+){0,3})(?:/(\d+))?\s+(\S+)\s+\S+\s+(?:\S+\s+)?(\S+)\s*$", l)
        if m and not l.startswith(("default", "Destination")):  # macOS / BSD (adresses abrégées « 10.8/24 »)
            octs = m.group(1).split(".")
            plen = int(m.group(2)) if m.group(2) else 8 * len(octs)
            n = _net(".".join(octs + ["0"] * (4 - len(octs))) + f"/{plen}")
            gw = m.group(3) if IP_RE.fullmatch(m.group(3)) else ""
            if n:
                out.append({"network": str(n), "gateway": gw, "iface": m.group(4)})
    return out


def _find_key(o: Any, key: str) -> List[Any]:
    found: List[Any] = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k == key and isinstance(v, list):
                found += v
            else:
                found += _find_key(v, key)
    elif isinstance(o, list):
        for v in o:
            found += _find_key(v, key)
    return found


def eligible(net: Optional[ipaddress.IPv4Network], known: List[ipaddress.IPv4Network]) -> bool:
    """Réseau privé, ni hôte isolé ni réseau déjà connu (local, balayé)."""
    return bool(net and is_rfc1918(net) and 8 <= net.prefixlen <= 30 and not any(net.overlaps(k) for k in known))


def probe_target(net: ipaddress.IPv4Network, hint: str = "") -> str:
    if hint and is_rfc1918(hint) and ipaddress.ip_address(hint) in net:
        return hint
    return str(net.network_address + 1)


def candidates_from_context(ctx: Dict[str, Any], known: List[ipaddress.IPv4Network]) -> Dict[str, Dict[str, Any]]:
    """Réseaux annoncés par la table de routage locale et les routes DHCP (option 121)."""
    cands: Dict[str, Dict[str, Any]] = {}

    def add(n: Optional[ipaddress.IPv4Network], source: str, via: str = "", hint: str = "") -> None:
        if not eligible(n, known):
            return
        c = cands.setdefault(str(n), {"network": str(n), "sources": set(), "via": "", "probe": probe_target(n, hint)})
        c["sources"].add(source)
        if via and is_rfc1918(via) and not c["via"]:
            c["via"] = via

    for r in parse_local_routes(ctx.get("routes") or []):
        add(_net(r["network"]), "table de routage locale", r.get("gateway", ""))
    for r in _find_key(ctx.get("dhcp") or {}, "classless_routes"):
        if isinstance(r, dict):
            add(_net(str(r.get("network"))), "DHCP option 121 (routes statiques)", str(r.get("gateway") or ""))
    return cands


def candidates_from_snmp(router_ip: str, snmp: Dict[str, Any],
                         known: List[ipaddress.IPv4Network]) -> Dict[str, Dict[str, Any]]:
    """Réseaux connectés (ipAddrTable) et routés (table de routage) d'un routeur interrogé en SNMP."""
    cands: Dict[str, Dict[str, Any]] = {}
    for a in snmp.get("ip_addrs") or []:
        n = _net(a.get("network", ""))
        if eligible(n, known):
            c = cands.setdefault(str(n), {"network": str(n), "sources": set(), "via": router_ip,
                                          "probe": probe_target(n, a.get("ip", ""))})
            c["sources"].add(f"SNMP : interface {a.get('ip')} de {router_ip}")
            c["router_ip"] = a.get("ip")
    for r in snmp.get("routes") or []:
        n = _net(r.get("network", ""))
        if eligible(n, known):
            c = cands.setdefault(str(n), {"network": str(n), "sources": set(), "via": router_ip,
                                          "probe": probe_target(n)})
            nh = r.get("next_hop") or ""
            c["sources"].add(f"SNMP : table de routage de {router_ip}" + (f" (via {nh})" if nh and nh != "0.0.0.0" else ""))
            if nh and is_rfc1918(nh) and nh != "0.0.0.0":
                c.setdefault("next_hop", nh)
    return cands


def common_candidates(known: List[ipaddress.IPv4Network], already: Set[str]) -> Dict[str, Dict[str, Any]]:
    cands: Dict[str, Dict[str, Any]] = {}
    for ip in COMMON_GATEWAYS:
        n = ipaddress.ip_network(f"{ip}/24", strict=False)
        if eligible(n, known) and not any(n.overlaps(ipaddress.ip_network(a)) for a in already):
            cands[str(n)] = {"network": str(n), "sources": {"adresse de passerelle usuelle"}, "via": "",
                             "probe": ip, "speculative": True}
    return cands


def first_hop_for(target: str, local_routes: List[Dict[str, str]], default_gw: str) -> Optional[str]:
    """Premier routeur emprunté vers target d'après la table de routage locale (route la plus spécifique)."""
    ip = ipaddress.ip_address(target)
    best: Optional[Dict[str, str]] = None
    best_len = -1
    for r in local_routes:
        n = _net(r["network"])
        if n and ip in n and n.prefixlen > best_len and n.prefixlen > 0:
            best, best_len = r, n.prefixlen
    if best is not None:
        return best["gateway"] if best.get("gateway") and is_rfc1918(best["gateway"]) else None
    return default_gw if default_gw and is_rfc1918(default_gw) else None


def sentinel(known: List[ipaddress.IPv4Network]) -> Optional[str]:
    for s in SENTINELS:
        if not any(ipaddress.ip_address(s) in k for k in known):
            return s
    return None
