"""Sondes actives : ping/RTT, ports TCP, empreinte HTTP/TLS, DNS inverse, traceroute."""
from __future__ import annotations

import asyncio
import re
import shutil
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple

from ..deps import IS_WIN, OS
from ..utils import run_cmd

# --------------------------------------------------------------------------------------
# Collecteurs : ping/RTT, ports TCP, empreinte HTTP/TLS, DNS inverse, traceroute
# --------------------------------------------------------------------------------------
def ping_args(ip: str, timeout_ms: int) -> List[str]:
    if IS_WIN:
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    if OS == "darwin":
        return ["ping", "-c", "1", "-t", str(max(1, round(timeout_ms / 1000))), ip]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]


async def ping_once(ip: str, timeout_ms: int) -> Optional[Tuple[float, Optional[int]]]:
    """Un ping via le binaire système (pas de privilèges requis). Retourne (rtt_ms, ttl) ou None."""
    try:
        p = await asyncio.create_subprocess_exec(*ping_args(ip, timeout_ms), stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.DEVNULL)
    except (FileNotFoundError, OSError):
        return None
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout_ms / 1000 + 2.0)
    except (asyncio.TimeoutError, asyncio.CancelledError) as e:
        try:
            p.kill()
        except Exception:
            pass
        if isinstance(e, asyncio.CancelledError):
            raise
        return None
    txt = out.decode(errors="replace")
    mt = re.search(r"ttl[=\s:]*(\d+)", txt, re.I)
    if p.returncode != 0 or not mt:
        return None
    mr = re.search(r"[=<]\s*([\d.,]+)\s*ms", txt)
    rtt = float(mr.group(1).replace(",", ".")) if mr else 0.5
    return rtt, int(mt.group(1))


async def tcp_alive(ip: str, ports: Tuple[int, ...] = (80, 443, 22, 445)) -> bool:
    """Repli si ping indisponible : un SYN-ACK ou un RST prouve que l'hôte répond."""
    for port in ports:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 0.5)
            w.close()
            return True
        except ConnectionRefusedError:
            return True
        except Exception:
            continue
    return False


# Ports usuels d'appareils domestiques : un seul SYN-ACK ou RST suffit à prouver la présence de l'hôte
ALIVE_PORTS = (80, 443, 22, 445, 139, 135, 53, 8080, 8443, 62078, 7000, 8008, 8009, 554, 1883, 9100, 3389,
               5000, 8000, 49152, 5555, 23, 21, 548)
NBSTAT = b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"


def _udp_alive(ip: str, timeout: float) -> bool:
    """Requête NetBIOS (UDP 137) : une réponse, ou un ICMP « port injoignable » (ConnectionRefused sur un socket
    UDP connecté), prouve que l'hôte existe."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.connect((ip, 137))
        s.send(NBSTAT)
        s.recv(512)
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
    finally:
        s.close()


async def arp_presence(ip: str, timeout: float = 4.0) -> Optional[bool]:
    """True = présent (répond ou filtre l'ICMP), False = adresse libre, None = indéterminé. Linux/Android."""
    return await _arp_probe(ip, timeout)


async def _arp_probe(ip: str, timeout: float) -> Optional[bool]:
    """Présence déduite de la résolution ARP, sans lire la table ARP (interdite aux applications Android).

    Le ping de Linux/Android signale « Destination Host Unreachable » quand l'ARP n'obtient aucune réponse
    (adresse libre, ~2-3 s). Un appareil présent mais qui filtre l'ICMP (pare-feu Windows…) répond à l'ARP :
    le ping reste alors simplement muet jusqu'au délai. Muet = présent ; injoignable = absent.
    """
    try:
        p = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", str(int(timeout)), ip,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(p.communicate(), timeout + 3)
    except Exception:
        return None
    txt = out.decode(errors="replace")
    if re.search(r"ttl=\d+", txt, re.I):
        return True
    if re.search(r"unreachable|\+\d+ errors", txt, re.I):
        return False
    if re.search(r"1 packets transmitted, 0 received", txt):
        return True
    return None


async def deep_alive(ip: str, timeout: float = 0.8, arp_timing: bool = False) -> Optional[str]:
    """Détection sans ICMP ni table ARP (Android) : sondes TCP parallèles + NetBIOS, et en option la résolution
    ARP déduite du délai d'échec de connexion (Linux uniquement). Retourne la preuve ou None."""
    async def tcp(port: int) -> Optional[str]:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            w.close()
            return f"tcp/{port} ouvert"
        except ConnectionRefusedError:
            return f"tcp/{port} refusé (RST)"
        except Exception:
            return None
    async def udp() -> Optional[str]:
        return "udp/137 (NetBIOS)" if await asyncio.to_thread(_udp_alive, ip, timeout) else None

    async def arp() -> Optional[str]:
        r = await _arp_probe(ip, 4.0)
        if r is False:
            return "absent"  # ARP sans réponse : l'adresse est libre, inutile d'attendre les autres sondes
        return "présent : ARP résolu mais tout est filtré (pare-feu)" if r else None

    tasks = [asyncio.ensure_future(tcp(p)) for p in ALIVE_PORTS] + [asyncio.ensure_future(udp())]
    if arp_timing:
        tasks.append(asyncio.ensure_future(arp()))
    try:
        for fut in asyncio.as_completed(tasks):
            r = await fut
            if r == "absent":
                return None
            if r:
                return r
        return None
    finally:
        for t in tasks:
            t.cancel()


async def probe_port(ip: str, port: int, timeout: float = 0.7) -> Optional[str]:
    """Connexion TCP + bannière légère. Retourne la bannière ('' si aucune) ou None si fermé."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except Exception:
        return None
    banner = ""
    try:
        if port in (80, 81, 8080, 8008, 8880, 1400, 5000, 7547):
            w.write(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            await w.drain()
            data = await asyncio.wait_for(r.read(768), 0.8)
            m = re.search(rb"(?im)^server:\s*(.+)$", data)
            banner = m.group(1).decode(errors="replace").strip() if m else data.split(b"\r\n", 1)[0].decode(errors="replace")
        elif port in (21, 22, 23, 25):
            data = await asyncio.wait_for(r.read(160), 0.8)
            banner = data.decode(errors="replace").strip().splitlines()[0] if data.strip() else ""
        elif port in (443, 8443, 5001):
            banner = "TLS"
        elif port == 8291:
            banner = "MikroTik Winbox"
        elif port == 8728:
            banner = "MikroTik API"
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass
    return banner[:120]


def _der_cn(der: bytes) -> List[str]:
    """Extrait grossièrement les CN (OID 2.5.4.3) et SAN DNS d'un certificat DER, sans dépendance."""
    out = []
    for m in re.finditer(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16](.)", der, re.S):
        ln = m.group(1)[0]
        s = der[m.end():m.end() + ln].decode(errors="replace")
        if s and s not in out:
            out.append(s)
    for m in re.finditer(rb"\x82(.)", der, re.S):
        ln = m.group(1)[0]
        s = der[m.end():m.end() + ln]
        if 3 < ln < 80 and re.fullmatch(rb"[A-Za-z0-9.\-*]+\.[A-Za-z0-9\-]+", s):
            v = s.decode()
            if v not in out:
                out.append(v)
    return out[:6]


HTTP_HINTS = [  # (motif, constructeur, rôle suggéré)
    (r"unifi|ubnt|ubiquiti|airos|edgeos", "Ubiquiti", "ap"), (r"omada|tp-?link|deco", "TP-Link", "ap"),
    (r"routeros|mikrotik|webfig", "MikroTik", "router"), (r"fritz!?box", "AVM", "gateway"),
    (r"livebox", "Orange (Sagemcom)", "gateway"), (r"freebox", "Free", "gateway"), (r"bbox", "Bouygues", "gateway"),
    (r"sfr ?box|neufbox", "SFR", "gateway"), (r"orbi|netgear", "Netgear", "ap"), (r"asuswrt|asus router|rt-[a-z]{1,2}\d", "ASUS", "router"),
    (r"openwrt|luci", "OpenWrt", "router"), (r"pfsense", "pfSense", "router"), (r"opnsense", "OPNsense", "router"),
    (r"eero", "eero", "ap"), (r"aruba|instant ap", "Aruba", "ap"), (r"meraki", "Cisco Meraki", "ap"),
    (r"ruckus|unleashed", "Ruckus", "ap"), (r"cisco", "Cisco", "switch"), (r"synology|diskstation", "Synology", "nas"),
    (r"qnap|qts", "QNAP", "nas"), (r"hikvision|dvrdvs", "Hikvision", "camera"), (r"dahua", "Dahua", "camera"),
    (r"laserjet|officejet|hp http server|deskjet", "HP", "printer"), (r"brother", "Brother", "printer"),
    (r"epson", "Epson", "printer"), (r"canon", "Canon", "printer"), (r"pi-?hole", "Pi-hole", "server"),
    (r"home ?assistant", "Home Assistant", "server"), (r"proxmox", "Proxmox", "server"), (r"jellyfin|plex", "Media server", "server"),
    (r"shelly", "Shelly", "iot"), (r"tasmota", "Tasmota", "iot"), (r"esphome", "ESPHome", "iot"),
    (r"zyxel|nebula", "Zyxel", "ap"), (r"d-?link", "D-Link", "router"), (r"linksys|velop", "Linksys", "ap"),
    (r"access point|point d'accès|wireless ap", "", "ap"), (r"switch", "", "switch"), (r"repeater|répéteur|extender", "", "ap"),
]


async def http_fingerprint(ip: str, ports: List[int]) -> Dict[str, Any]:
    """GET / (HTTP et HTTPS non vérifié) : titre, Server, realm, redirection, CN du certificat, indices constructeur."""
    res: Dict[str, Any] = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for port in ports:
        tls = port in (443, 8443, 5001)
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx if tls else None,
                                                                  server_hostname=None if not tls else ""), 1.5)
        except Exception:
            continue
        info: Dict[str, Any] = {}
        try:
            if tls:
                sobj = w.get_extra_info("ssl_object")
                der = sobj.getpeercert(binary_form=True) if sobj else None
                if der:
                    info["cert_names"] = _der_cn(der)
            w.write(f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetCrawler/3\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
            await w.drain()
            data = b""
            try:
                while len(data) < 16384:
                    chunk = await asyncio.wait_for(r.read(4096), 1.2)
                    if not chunk:
                        break
                    data += chunk
            except Exception:
                pass
            txt = data.decode(errors="replace")
            m = re.match(r"HTTP/\S+\s+(\d+)", txt)
            if m:
                info["status"] = int(m.group(1))
            for hk, key in (("server", "server"), ("www-authenticate", "auth"), ("location", "location"),
                            ("x-powered-by", "powered_by")):
                m = re.search(rf"(?im)^{hk}:\s*(.+)$", txt)
                if m:
                    info[key] = m.group(1).strip()[:120]
            m = re.search(r"(?is)<title[^>]*>(.*?)</title>", txt)
            if m:
                info["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            hay = " ".join([txt[:6000], " ".join(info.get("cert_names", []))]).lower()
            for pat, vendor, role in HTTP_HINTS:
                if re.search(pat, hay):
                    info.setdefault("hints", []).append({"pattern": pat, "vendor": vendor, "role": role})
                    if len(info["hints"]) >= 4:
                        break
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass
        if info:
            res[str(port)] = info
    return res


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def traceroute(target: str = "1.1.1.1", max_hops: int = 5) -> List[str]:
    """Premiers sauts vers Internet : deux sauts privés = double NAT / routeur derrière la box."""
    if IS_WIN:
        out = run_cmd(["tracert", "-d", "-h", str(max_hops), "-w", "800", target], 30)
        hops = []
        for line in out.splitlines():
            m = re.match(r"\s*(\d+)\s+.*?(\d+\.\d+\.\d+\.\d+)\s*$", line)
            if m and m.group(2) != target:
                hops.append(m.group(2))
            elif re.match(r"\s*\d+\s+(\*\s+){3}", line):
                hops.append("*")
        return hops
    cmd = shutil.which("traceroute") or shutil.which("tracepath")
    if not cmd:
        return []
    if cmd.endswith("tracepath"):
        out = run_cmd([cmd, "-n", "-m", str(max_hops), target], 25)
        seen: Dict[int, str] = {}
        for line in out.splitlines():
            m = re.match(r"\s*(\d+)\??:\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                seen.setdefault(int(m.group(1)), m.group(2))
        return [seen[k] for k in sorted(seen)]
    out = run_cmd([cmd, "-n", "-m", str(max_hops), "-w", "1", "-q", "1", target], 25)
    hops = []
    for line in out.splitlines()[1:]:
        m = re.match(r"\s*\d+\s+(\d+\.\d+\.\d+\.\d+)", line)
        hops.append(m.group(1) if m else "*")
    return hops
