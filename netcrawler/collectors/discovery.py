"""Protocoles de découverte : mDNS, SSDP, WS-Discovery, LLMNR, NetBIOS, Ubiquiti, MNDP, LLDP/CDP."""
from __future__ import annotations

import collections
import concurrent.futures
import ipaddress
import json
import random
import re
import socket
import struct
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from ..deps import HAS_SCAPY, sniff
from ..utils import _iface_socket, _recv_loop, norm_mac, run_cmd

# --------------------------------------------------------------------------------------
# DNS générique (mDNS, LLMNR) + collecteurs mDNS, SSDP, NetBIOS, WS-Discovery, LLMNR
# --------------------------------------------------------------------------------------
MDNS_SERVICES = ["_services._dns-sd._udp.local", "_http._tcp.local", "_airplay._tcp.local", "_raop._tcp.local",
                 "_googlecast._tcp.local", "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local",
                 "_pdl-datastream._tcp.local", "_scanner._tcp.local", "_uscan._tcp.local", "_ssh._tcp.local",
                 "_sftp-ssh._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local", "_hap._tcp.local",
                 "_spotify-connect._tcp.local", "_workstation._tcp.local", "_device-info._tcp.local",
                 "_companion-link._tcp.local", "_apple-mobdev2._tcp.local", "_sonos._tcp.local", "_homekit._tcp.local",
                 "_matter._tcp.local", "_matterc._udp.local", "_meshcop._udp.local", "_hue._tcp.local",
                 "_esphomelib._tcp.local", "_home-assistant._tcp.local", "_mqtt._tcp.local", "_amzn-wplay._tcp.local",
                 "_androidtvremote2._tcp.local", "_ubnt-disc._udp.local", "_rdlink._tcp.local", "_adisk._tcp.local",
                 "_nvstream._tcp.local", "_daap._tcp.local", "_sleep-proxy._udp.local", "_airport._tcp.local"]


def _dns_name(buf: bytes, off: int) -> Tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while off < len(buf) and hops < 40:
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                break
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | buf[off + 1]
            jumped, hops = True, hops + 1
            continue
        labels.append(buf[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if jumped else off)


def _dns_encode(name: str) -> bytes:
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in name.strip(".").split(".") if p) + b"\x00"


def _dns_query(names: List[Tuple[str, int]], qu: bool = False, tid: int = 0) -> bytes:
    pkt = struct.pack(">HHHHHH", tid, 0, len(names), 0, 0, 0)
    for name, qtype in names:
        pkt += _dns_encode(name) + struct.pack(">HH", qtype, 0x8001 if qu else 1)
    return pkt


def _mdns_query() -> bytes:
    return _dns_query([(n, 12) for n in MDNS_SERVICES], qu=True)  # PTR, classe IN + bit QU (réponse unicast)


def _mdns_parse(data: bytes, store: Dict[str, Any]) -> None:
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
        off = 12
        for _ in range(qd):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _dns_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            rd = off
            off += rdlen
            if rtype == 12:
                target, _ = _dns_name(data, rd)
                if name.startswith("_services."):
                    store.setdefault("service_types", set()).add(target)
                elif name.endswith(".arpa"):
                    store.setdefault("hosts", set()).add(target)
                else:
                    store.setdefault("service_types", set()).add(name)
                    store.setdefault("instances", set()).add(target.split("._")[0])
            elif rtype == 1 and rdlen == 4:
                store.setdefault("a", {})[socket.inet_ntoa(data[rd:rd + 4])] = name
            elif rtype == 33:
                target, _ = _dns_name(data, rd + 6)
                store.setdefault("hosts", set()).add(target)
            elif rtype == 16:
                p = rd
                while p < rd + rdlen:
                    ln = data[p]
                    kv = data[p + 1:p + 1 + ln].decode("utf-8", "replace")
                    p += 1 + ln
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        if k.lower() in ("md", "model", "fn", "ty", "usb_mdl", "usb_mfg", "am", "manufacturer", "mf",
                                         "osxvers", "deviceid", "serialnumber", "rpmd", "ve", "vs", "mac", "id",
                                         "product", "board", "version", "pk", "srcvers"):
                            store.setdefault("txt", {})[k.lower()] = v[:80]
    except Exception:
        pass


def collect_mdns(duration: float = 3.0, iface_ips: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """Requête mDNS sur chaque interface (unicast QU + écoute multicast si possible). Retourne {ip: infos}."""
    results: Dict[str, Dict[str, Any]] = collections.defaultdict(dict)
    socks: List[socket.socket] = []
    for ip in (iface_ips or [None]):  # type: ignore[list-item]
        try:
            socks.append(_iface_socket(ip, ttl=255))
        except Exception:
            pass
    try:  # écoute multicast sur 5353 (certains répondeurs ignorent le bit QU)
        l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        l.bind(("", 5353))
        for ip in (iface_ips or ["0.0.0.0"]):
            try:
                l.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                             struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(ip)))
            except OSError:
                pass
        socks.append(l)
    except Exception:
        pass
    q = _mdns_query()
    for sk in socks[:-1] if len(socks) > 1 else socks:
        for _ in range(2):
            try:
                sk.sendto(q, ("224.0.0.251", 5353))
            except Exception:
                pass

    def handle(data: bytes, src: str, _sk: socket.socket) -> None:
        if len(data) > 12 and data[2] & 0x80:  # réponses uniquement
            _mdns_parse(data, results[src])
    _recv_loop(socks, duration, handle)
    for sk in socks:
        sk.close()
    return dict(results)


def mdns_unicast(ip: str, timeout: float = 1.2) -> Dict[str, Any]:
    """Requête mDNS « legacy unicast » adressée directement à l'hôte (port 5353) : services + nom inverse.
    Fonctionne même quand le multicast est filtré (isolation Wi-Fi, IGMP snooping)."""
    store: Dict[str, Any] = {}
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(_dns_query([(rev, 12), ("_services._dns-sd._udp.local", 12), ("_device-info._tcp.local", 12)],
                            tid=random.randint(1, 65000)), (ip, 5353))
        data, _ = s.recvfrom(9000)
        _mdns_parse(data, store)
        s.close()
    except Exception:
        pass
    return {k: sorted(v) if isinstance(v, set) else v for k, v in store.items()}


def llmnr_reverse(ip: str, timeout: float = 1.0) -> str:
    """LLMNR (UDP 5355, Windows/Linux systemd-resolved) : nom de la machine par requête PTR unicast."""
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(_dns_query([(rev, 12)], tid=random.randint(1, 65000)), (ip, 5355))
        data, _ = s.recvfrom(2048)
        s.close()
        store: Dict[str, Any] = {}
        _mdns_parse(data, store)
        hosts = sorted(store.get("hosts", []))
        return hosts[0] if hosts else ""
    except Exception:
        return ""


def collect_ssdp(duration: float = 3.0, iface_ips: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """Découverte SSDP/UPnP sur chaque interface + lecture de la description XML (friendlyName, modèle...)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    res: Dict[str, Dict[str, Any]] = collections.defaultdict(lambda: {"st": set()})
    socks: List[socket.socket] = []
    for ip in (iface_ips or [None]):  # type: ignore[list-item]
        try:
            s = _iface_socket(ip, ttl=2)
            for _ in range(2):
                s.sendto(msg, ("239.255.255.250", 1900))
            socks.append(s)
        except Exception:
            pass

    def handle(data: bytes, src: str, _sk: socket.socket) -> None:
        hdr = {}
        for line in data.decode(errors="replace").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
        r = res[src]
        if hdr.get("server"):
            r["server"] = hdr["server"]
        if hdr.get("location"):
            r["location"] = hdr["location"]
        if hdr.get("st"):
            r["st"].add(hdr["st"])
        if hdr.get("usn"):
            r["usn"] = hdr["usn"][:120]
    _recv_loop(socks, duration, handle)
    for s in socks:
        s.close()

    def fetch(ip: str, url: str) -> None:
        try:
            host = re.match(r"https?://([^/:]+)", url)
            if not host or not ipaddress.ip_address(host.group(1)).is_private:
                return
            xml = urllib.request.urlopen(url, timeout=2).read(65536).decode(errors="replace")
            for tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "modelDescription", "deviceType",
                        "serialNumber", "presentationURL"):
                m = re.search(rf"<{tag}>([^<]+)</{tag}>", xml)
                if m:
                    res[ip][tag] = m.group(1).strip()[:100]
            res[ip]["embedded"] = sorted(set(re.findall(r"<deviceType>([^<]+)</deviceType>", xml)))[:10]
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        for ip, r in list(res.items()):
            if r.get("location"):
                ex.submit(fetch, ip, r["location"])
    return {ip: {**r, "st": sorted(r["st"])} for ip, r in res.items()}


def collect_wsd(duration: float = 3.0, iface_ips: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """WS-Discovery (UDP 3702) : PC Windows (découverte réseau), imprimantes, scanners, caméras ONVIF."""
    import uuid
    probe = ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
             'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
             'xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header>'
             '<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
             '<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
             f'<wsa:MessageID>urn:uuid:{uuid.uuid4()}</wsa:MessageID></soap:Header>'
             '<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>').encode()
    res: Dict[str, Dict[str, Any]] = {}
    socks: List[socket.socket] = []
    for ip in (iface_ips or [None]):  # type: ignore[list-item]
        try:
            s = _iface_socket(ip, ttl=2)
            for _ in range(2):
                s.sendto(probe, ("239.255.255.250", 3702))
            socks.append(s)
        except Exception:
            pass

    def handle(data: bytes, src: str, _sk: socket.socket) -> None:
        txt = data.decode(errors="replace")
        if "ProbeMatch" not in txt:
            return
        r = res.setdefault(src, {})
        m = re.search(r"<[^>]*Types>([^<]+)<", txt)
        if m:
            r["types"] = sorted(set(t.split(":")[-1] for t in m.group(1).split()))
        m = re.search(r"<[^>]*XAddrs>([^<]+)<", txt)
        if m:
            r["xaddrs"] = m.group(1).split()[:3]
        m = re.search(r"<[^>]*Scopes[^>]*>([^<]+)<", txt)
        if m:
            scopes = m.group(1).split()
            r["scopes"] = scopes[:12]
            for sc in scopes:
                mm = re.match(r"onvif://www\.onvif\.org/(name|hardware|location|type)/(.+)", sc)
                if mm:
                    r[f"onvif_{mm.group(1)}"] = urllib.request.unquote(mm.group(2))[:80]
        m = re.search(r"<[^>]*Address>(urn:uuid:[^<]+)<", txt)
        if m:
            r["endpoint"] = m.group(1)
    _recv_loop(socks, duration, handle)
    for s in socks:
        s.close()
    return res


def collect_netbios(ips: List[str], duration: float = 2.0) -> Dict[str, Dict[str, Any]]:
    """Requête NetBIOS Node Status (UDP 137) : nom machine, groupe de travail, MAC, services (suffixes)."""
    name = b"*" + b"\x00" * 15
    enc = bytes([0x20]) + bytes(c for b in name for c in (0x41 + (b >> 4), 0x41 + (b & 0x0F))) + b"\x00"
    res: Dict[str, Dict[str, Any]] = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        for i, ip in enumerate(ips):
            pkt = struct.pack(">HHHHHH", (0x1000 + i) & 0xFFFF, 0, 1, 0, 0, 0) + enc + struct.pack(">HH", 0x21, 1)
            try:
                s.sendto(pkt, (ip, 137))
            except Exception:
                pass

        def handle(data: bytes, src: str, _sk: socket.socket) -> None:
            n = data[56]
            names, group, suffixes = [], "", set()
            for k in range(n):
                e = data[57 + k * 18:57 + (k + 1) * 18]
                nm, suf, fl = e[:15].decode(errors="replace").strip(), e[15], struct.unpack(">H", e[16:18])[0]
                suffixes.add(f"{suf:02X}")
                if fl & 0x8000:
                    group = group or nm
                elif suf == 0x00:
                    names.append(nm)
            mac = data[57 + n * 18:57 + n * 18 + 6]
            res[src] = {"name": names[0] if names else "", "group": group, "suffixes": sorted(suffixes),
                        "file_server": "20" in suffixes, "domain_controller": "1C" in suffixes,
                        "mac": norm_mac(mac.hex(":")) if len(mac) == 6 else ""}
        _recv_loop([s], duration, handle)
        s.close()
    except Exception:
        pass
    return res


# --------------------------------------------------------------------------------------
# Protocoles de découverte constructeurs : Ubiquiti, MikroTik MNDP, LLDP/CDP/STP passifs
# --------------------------------------------------------------------------------------
def collect_ubnt(duration: float = 3.0, iface_ips: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """Ubiquiti Discovery (UDP 10001) : MAC, modèle, firmware, nom, SSID des AP UniFi/airMAX/EdgeRouter."""
    res: Dict[str, Dict[str, Any]] = {}
    socks: List[socket.socket] = []
    for ip in (iface_ips or [None]):  # type: ignore[list-item]
        try:
            s = _iface_socket(ip, broadcast=True)
            for dst in ("255.255.255.255", "233.89.188.1"):
                try:
                    s.sendto(b"\x01\x00\x00\x00", (dst, 10001))
                except OSError:
                    pass
            socks.append(s)
        except Exception:
            pass

    def handle(data: bytes, src: str, _sk: socket.socket) -> None:
        if len(data) < 4 or data[0] not in (1, 2):
            return
        r: Dict[str, Any] = {"protocol": "ubnt"}
        p = 4
        while p + 3 <= len(data):
            t, ln = data[p], struct.unpack(">H", data[p + 1:p + 3])[0]
            v = data[p + 3:p + 3 + ln]
            p += 3 + ln
            if t == 0x01 and ln == 6:
                r["mac"] = norm_mac(v.hex(":"))
            elif t == 0x02 and ln == 10:
                r.setdefault("macs", []).append(norm_mac(v[:6].hex(":")))
                r.setdefault("ips", []).append(socket.inet_ntoa(v[6:10]))
            elif t == 0x03:
                r["firmware"] = v.decode(errors="replace")
            elif t == 0x0B:
                r["hostname"] = v.decode(errors="replace")
            elif t == 0x0C:
                r["platform"] = v.decode(errors="replace")
            elif t == 0x0D:
                r["essid"] = v.decode(errors="replace")
            elif t in (0x14, 0x15):
                r["model"] = v.decode(errors="replace")
            elif t == 0x0A and ln == 4:
                r["uptime_s"] = struct.unpack(">I", v)[0]
        if len(r) > 1:
            res[src] = r
    _recv_loop(socks, duration, handle)
    for s in socks:
        s.close()
    return res


def collect_mndp(duration: float = 3.0, iface_ips: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """MikroTik Neighbor Discovery (UDP 5678) : identité, version RouterOS, carte, interface d'émission."""
    res: Dict[str, Dict[str, Any]] = {}
    socks: List[socket.socket] = []
    try:
        l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        l.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        l.bind(("", 5678))
        l.sendto(b"\x00\x00\x00\x00", ("255.255.255.255", 5678))
        socks.append(l)
    except Exception:
        pass
    for ip in (iface_ips or []):
        try:
            s = _iface_socket(ip, broadcast=True)
            s.sendto(b"\x00\x00\x00\x00", ("255.255.255.255", 5678))
            socks.append(s)
        except Exception:
            pass

    def handle(data: bytes, src: str, _sk: socket.socket) -> None:
        if len(data) < 8:
            return
        r: Dict[str, Any] = {"protocol": "mndp"}
        p = 4
        while p + 4 <= len(data):
            t, ln = struct.unpack(">HH", data[p:p + 4])
            v = data[p + 4:p + 4 + ln]
            p += 4 + ln
            if t == 1 and ln == 6:
                r["mac"] = norm_mac(v.hex(":"))
            elif t == 5:
                r["hostname"] = v.decode(errors="replace")
            elif t == 7:
                r["firmware"] = v.decode(errors="replace")
            elif t == 8:
                r["platform"] = v.decode(errors="replace")
            elif t == 10 and ln == 4:
                r["uptime_s"] = struct.unpack("<I", v)[0]
            elif t == 11:
                r["software_id"] = v.decode(errors="replace")
            elif t == 12:
                r["model"] = v.decode(errors="replace")
            elif t == 16:
                r["iface"] = v.decode(errors="replace")
            elif t == 17 and ln == 4:
                r["ip"] = socket.inet_ntoa(v)
        if r.get("mac") or r.get("hostname"):
            res[r.get("ip") or src] = r
    _recv_loop(socks, duration, handle)
    for s in socks:
        s.close()
    return res


def _parse_lldp(payload: bytes) -> Dict[str, Any]:
    r: Dict[str, Any] = {"protocol": "LLDP"}
    p = 0
    while p + 2 <= len(payload):
        hdr = struct.unpack(">H", payload[p:p + 2])[0]
        t, ln = hdr >> 9, hdr & 0x1FF
        v = payload[p + 2:p + 2 + ln]
        p += 2 + ln
        if t == 0:
            break
        if t == 1 and v:
            r["chassis_id"] = norm_mac(v[1:].hex(":")) if v[0] == 4 and len(v) == 7 else v[1:].decode(errors="replace")
        elif t == 2 and v:
            r["port_id"] = norm_mac(v[1:].hex(":")) if v[0] == 3 and len(v) == 7 else v[1:].decode(errors="replace")
        elif t == 4:
            r["port_descr"] = v.decode(errors="replace")
        elif t == 5:
            r["sys_name"] = v.decode(errors="replace")
        elif t == 6:
            r["sys_descr"] = v.decode(errors="replace")[:200]
        elif t == 7 and len(v) >= 4:
            caps = struct.unpack(">H", v[2:4])[0]
            r["capabilities"] = [n for b, n in ((2, "repeater"), (4, "bridge"), (8, "wlan-ap"), (16, "router"),
                                                (32, "phone"), (128, "station")) if caps & b]
        elif t == 8 and len(v) >= 6 and v[1] == 1:
            r["mgmt_ip"] = socket.inet_ntoa(v[2:6])
    return r


def _parse_cdp(payload: bytes) -> Dict[str, Any]:
    r: Dict[str, Any] = {"protocol": "CDP"}
    p = 4
    while p + 4 <= len(payload):
        t, ln = struct.unpack(">HH", payload[p:p + 4])
        if ln < 4:
            break
        v = payload[p + 4:p + ln]
        p += ln
        if t == 1:
            r["sys_name"] = v.decode(errors="replace")
        elif t == 3:
            r["port_id"] = v.decode(errors="replace")
        elif t == 5:
            r["sys_descr"] = v.decode(errors="replace")[:200]
        elif t == 6:
            r["platform"] = v.decode(errors="replace")
        elif t == 2 and len(v) >= 13:
            r["mgmt_ip"] = socket.inet_ntoa(v[-4:])
        elif t == 4 and len(v) == 4:
            caps = struct.unpack(">I", v)[0]
            r["capabilities"] = [n for b, n in ((1, "router"), (2, "bridge"), (8, "switch"), (16, "host")) if caps & b]
    return r


def passive_l2_listen(iface: str, seconds: float) -> List[Dict[str, Any]]:
    """Écoute passive (scapy, root) des trames LLDP, CDP et STP reçues sur l'interface : identifie le
    commutateur/AP auquel CETTE machine est directement raccordée (nom, port, capacités)."""
    if not HAS_SCAPY or seconds <= 0:
        return []
    found: Dict[str, Dict[str, Any]] = {}

    def cb(pkt: Any) -> None:
        try:
            raw = bytes(pkt)
            dst, src = norm_mac(raw[0:6].hex(":")), norm_mac(raw[6:12].hex(":"))
            etype = struct.unpack(">H", raw[12:14])[0]
            if etype == 0x88CC:
                r = _parse_lldp(raw[14:])
            elif dst == "01:00:0c:cc:cc:cc" and raw[14:17] == b"\xaa\xaa\x03":
                r = _parse_cdp(raw[22:])
            elif dst == "01:80:c2:00:00:00":
                bpdu = raw[17:]
                r = {"protocol": "STP", "root_bridge": bpdu[5:13].hex(":") if len(bpdu) >= 13 else "",
                     "bridge_id": bpdu[17:25].hex(":") if len(bpdu) >= 25 else ""}
            else:
                return
            r["src_mac"], r["iface"] = src, iface
            found[f"{r['protocol']}:{src}"] = r
        except Exception:
            pass
    try:
        sniff(iface=iface, timeout=seconds, store=False, prn=cb,
              filter="ether dst 01:80:c2:00:00:0e or ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 "
                     "or ether dst 01:80:c2:00:00:03")
    except Exception:
        return list(found.values())
    return list(found.values())


def lldpd_neighbors() -> List[Dict[str, Any]]:
    """Voisins LLDP/CDP connus du démon lldpd local (Linux/macOS) si installé, sans privilèges."""
    out = run_cmd(["lldpctl", "-f", "json"])
    if not out:
        return []
    try:
        j = json.loads(out).get("lldp", {}).get("interface", [])
        items = j if isinstance(j, list) else [{k: v} for k, v in j.items()]
        res = []
        for it in items:
            for ifname, d in it.items():
                ch = d.get("chassis", {})
                name = next(iter(ch.keys()), "") if isinstance(ch, dict) else ""
                cd = ch.get(name, {}) if name else {}
                port = d.get("port", {})
                res.append({"protocol": str(d.get("via", "LLDP")), "iface": ifname, "sys_name": name,
                            "sys_descr": str(cd.get("descr", ""))[:200],
                            "mgmt_ip": (cd.get("mgmt-ip") or [""])[0] if isinstance(cd.get("mgmt-ip"), list) else cd.get("mgmt-ip", ""),
                            "chassis_id": norm_mac(str((cd.get("id") or {}).get("value", ""))) or str((cd.get("id") or {}).get("value", "")),
                            "port_id": str((port.get("id") or {}).get("value", "")), "port_descr": str(port.get("descr", "")),
                            "capabilities": [c.get("type", "").lower() for c in (cd.get("capability") or []) if isinstance(c, dict) and c.get("enabled")]})
        return res
    except Exception:
        return []
