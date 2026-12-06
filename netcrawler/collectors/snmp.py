"""Client SNMP v1/v2c/v3 sans dépendance et sonde SNMP."""
from __future__ import annotations

import collections
import ipaddress
import random
import re
import socket
from typing import Any, Dict, List, Optional, Set, Tuple

from ..utils import is_useful_mac, norm_mac

# --------------------------------------------------------------------------------------
# Client SNMP v1/v2c (BER, GET / GETNEXT / GETBULK) + découverte SNMPv3, sans dépendance
# --------------------------------------------------------------------------------------
def _ber_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(v: int) -> bytes:
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _ber_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _ber_read(buf: bytes, off: int) -> Tuple[int, bytes, int]:
    if off + 2 > len(buf):
        raise ValueError("BER tronqué")
    tag, ln = buf[off], buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + ln > len(buf):
        raise ValueError("BER tronqué")
    return tag, buf[off:off + ln], off + ln


def _oid_decode(b: bytes) -> str:
    if not b:
        return ""
    first = min(b[0] // 40, 2)
    parts, val = [first, b[0] - 40 * first], 0
    for c in b[1:]:
        val = (val << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


SNMP_EXC = (0x80, 0x81, 0x82)  # noSuchObject, noSuchInstance, endOfMibView


def _snmp_value(vt: int, vv: bytes) -> Any:
    if vt == 0x02:
        return int.from_bytes(vv, "big", signed=True) if vv else 0
    if vt in (0x41, 0x42, 0x43, 0x46, 0x47):
        return int.from_bytes(vv, "big") if vv else 0
    if vt == 0x06:
        return _oid_decode(vv)
    if vt == 0x40 and len(vv) == 4:
        return socket.inet_ntoa(vv)
    if vt == 0x05:
        return None
    return vv


def snmp_str(v: Any) -> str:
    if isinstance(v, bytes):
        s = v.rstrip(b"\x00")
        try:
            t = s.decode("utf-8")
            if all(c.isprintable() or c in "\r\n\t" for c in t):
                return t.strip()
        except UnicodeDecodeError:
            pass
        return v.hex(":")
    return "" if v is None else str(v)


class SNMPClient:
    """GET / GET multiple / walk (GETBULK en v2c, GETNEXT en v1)."""

    def __init__(self, ip: str, community: str, timeout: float = 0.8, version: int = 1, retries: int = 0) -> None:
        self.ip, self.community, self.timeout, self.version, self.retries = ip, community, timeout, version, retries
        self.rid = random.randint(1000, 0x3FFFFFFF)

    def _request(self, tag: int, oids: List[str], f2: int = 0, f3: int = 0) -> Optional[List[Tuple[str, int, Any]]]:
        """Retourne None si pas de réponse, [] si erreur SNMP, sinon [(oid, type, valeur)]."""
        self.rid = (self.rid + 1) & 0x7FFFFFFF
        vbl = b"".join(_tlv(0x30, _ber_oid(o) + b"\x05\x00") for o in oids)
        pdu = _tlv(tag, _ber_int(self.rid) + _ber_int(f2) + _ber_int(f3) + _tlv(0x30, vbl))
        msg = _tlv(0x30, _ber_int(self.version) + _tlv(0x04, self.community.encode()) + pdu)
        data = None
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            for _ in range(self.retries + 1):
                try:
                    s.sendto(msg, (self.ip, 161))
                    data, _ = s.recvfrom(65535)
                    break
                except socket.timeout:
                    continue
        except Exception:
            return None
        finally:
            s.close()
        if not data:
            return None
        try:
            _, m, _ = _ber_read(data, 0)
            o = _ber_read(m, 0)[2]
            o = _ber_read(m, o)[2]
            _, pdu_b, _ = _ber_read(m, o)
            p = _ber_read(pdu_b, 0)[2]
            _, err, p = _ber_read(pdu_b, p)
            p = _ber_read(pdu_b, p)[2]
            _, vbl_b, _ = _ber_read(pdu_b, p)
            if int.from_bytes(err, "big") != 0:
                return []
            out: List[Tuple[str, int, Any]] = []
            q = 0
            while q < len(vbl_b):
                _, vb, q = _ber_read(vbl_b, q)
                _, oidb, r = _ber_read(vb, 0)
                vt, vv, _ = _ber_read(vb, r)
                out.append((_oid_decode(oidb), vt, _snmp_value(vt, vv)))
            return out
        except Exception:
            return None

    def get(self, oid: str) -> Any:
        r = self._request(0xA0, [oid])
        if not r:
            return None
        _, vt, v = r[0]
        return None if vt in SNMP_EXC else v

    def get_many(self, oids: Dict[str, str]) -> Dict[str, Any]:
        names = list(oids)
        r = self._request(0xA0, [oids[n] for n in names])
        if r is None:
            return {}
        if not r:  # SNMPv1 : un seul OID absent fait échouer toute la requête -> repli OID par OID
            res: Dict[str, Any] = {}
            for n in names:
                v = self.get(oids[n])
                if v is not None:
                    res[n] = v
            return res
        return {n: v for n, (_, vt, v) in zip(names, r) if vt not in SNMP_EXC and v is not None}

    def walk(self, prefix: str, limit: int = 256) -> List[Tuple[str, Any]]:
        out: List[Tuple[str, Any]] = []
        cur, seen = prefix, set()
        while len(out) < limit:
            if self.version >= 1:
                r = self._request(0xA5, [cur], 0, max(1, min(25, limit - len(out))))
            else:
                r = self._request(0xA1, [cur])
            if not r:
                break
            stop = False
            for o, vt, v in r:
                if vt in SNMP_EXC or not o.startswith(prefix + ".") or o in seen:
                    stop = True
                    break
                seen.add(o)
                out.append((o[len(prefix) + 1:], v))
                cur = o
            if stop:
                break
        return out


# Numéros d'entreprise IANA (sysObjectID / engineID SNMPv3) -> (constructeur, catégorie)
SNMP_ENTERPRISES: Dict[int, Tuple[str, str]] = {
    9: ("Cisco", "net"), 11: ("HP / HPE", "net"), 43: ("3Com", "net"), 171: ("D-Link", "net"),
    253: ("Xerox", "printer"), 311: ("Microsoft (Windows)", "pc"), 367: ("Ricoh", "printer"), 641: ("Lexmark", "printer"),
    674: ("Dell", "pc"), 872: ("AVM (FRITZ!Box)", "net"), 890: ("Zyxel", "net"), 1248: ("Epson", "printer"),
    1347: ("Kyocera", "printer"), 1588: ("Brocade", "net"), 1602: ("Canon", "printer"), 1916: ("Extreme Networks", "net"),
    2011: ("Huawei", "net"), 2021: ("UCD-SNMP (Linux)", "server"), 2356: ("LANCOM", "net"), 2385: ("Sharp", "printer"),
    2435: ("Brother", "printer"), 2636: ("Juniper", "net"), 3955: ("Linksys", "net"), 4413: ("Broadcom (firmware embarqué)", "net"),
    4526: ("Netgear", "net"), 5624: ("Enterasys", "net"), 6486: ("Alcatel-Lucent", "net"), 6527: ("Nokia", "net"),
    6574: ("Synology", "nas"), 6876: ("VMware", "virtual"), 8072: ("Net-SNMP (Linux/BSD)", "server"),
    10002: ("Ubiquiti (airOS)", "net"), 11863: ("TP-Link", "net"), 12356: ("Fortinet", "net"), 14823: ("Aruba", "net"),
    14988: ("MikroTik", "net"), 24681: ("QNAP", "nas"), 25053: ("Ruckus", "net"), 25506: ("H3C", "net"),
    29671: ("Cisco Meraki", "net"), 30065: ("Arista", "net"), 39165: ("Hikvision", "camera"), 41112: ("Ubiquiti", "net"),
}


def snmpv3_discover(ip: str, timeout: float = 0.8) -> Optional[Dict[str, Any]]:
    """Découverte SNMPv3 sans identifiants (RFC 3414) : l'agent renvoie un Report contenant son engineID
    (constructeur IANA + souvent sa MAC), son nombre de redémarrages et son uptime."""
    msgid = random.randint(1, 0x7FFFFFFF)
    usm = _tlv(0x30, _tlv(0x04, b"") + _ber_int(0) + _ber_int(0) + _tlv(0x04, b"") + _tlv(0x04, b"") + _tlv(0x04, b""))
    gdata = _tlv(0x30, _ber_int(msgid) + _ber_int(65507) + _tlv(0x04, b"\x04") + _ber_int(3))
    pdu = _tlv(0xA0, _ber_int(msgid) + _ber_int(0) + _ber_int(0) + _tlv(0x30, b""))
    scoped = _tlv(0x30, _tlv(0x04, b"") + _tlv(0x04, b"") + pdu)
    msg = _tlv(0x30, _ber_int(3) + gdata + _tlv(0x04, usm) + scoped)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, (ip, 161))
        data, _ = s.recvfrom(4096)
    except Exception:
        return None
    finally:
        s.close()
    try:
        _, m, _ = _ber_read(data, 0)
        o = _ber_read(m, 0)[2]
        o = _ber_read(m, o)[2]
        _, secp, _ = _ber_read(m, o)
        _, seq, _ = _ber_read(secp, 0)
        _, eid, q = _ber_read(seq, 0)
        _, boots, q = _ber_read(seq, q)
        _, etime, q = _ber_read(seq, q)
    except Exception:
        return None
    if not eid:
        return None
    info: Dict[str, Any] = {"engine_id": eid.hex(), "boots": int.from_bytes(boots, "big") if boots else 0,
                            "engine_time_s": int.from_bytes(etime, "big") if etime else 0}
    ent = None
    if eid[0] & 0x80 and len(eid) >= 5:
        ent = int.from_bytes(eid[:4], "big") & 0x7FFFFFFF
        fmt, body = eid[4], eid[5:]
        if fmt == 1 and len(body) == 4:
            info["engine_ip"] = socket.inet_ntoa(body)
        elif fmt == 3 and len(body) >= 6:
            info["engine_mac"] = norm_mac(body[:6].hex(":"))
        elif fmt == 4:
            info["engine_text"] = body.decode(errors="replace")[:60]
    elif len(eid) >= 4:
        ent = int.from_bytes(eid[:4], "big")
    if ent is not None:
        info["enterprise"] = ent
        name, cat = SNMP_ENTERPRISES.get(ent, (f"Entreprise IANA {ent}", ""))
        info["vendor"], info["cat"] = name, cat
    return info


SYS_OIDS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0", "sysUpTime": "1.3.6.1.2.1.1.3.0",
            "sysContact": "1.3.6.1.2.1.1.4.0", "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0",
            "sysServices": "1.3.6.1.2.1.1.7.0"}
EXTRA_OIDS = {"ipForwarding": "1.3.6.1.2.1.4.1.0", "dot1dBaseNumPorts": "1.3.6.1.2.1.17.1.2.0",
              "dot1dBaseBridgeAddress": "1.3.6.1.2.1.17.1.1.0", "lldpLocSysName": "1.0.8802.1.1.2.1.3.3.0",
              "prtSerial": "1.3.6.1.2.1.43.5.1.1.17.1", "hrDeviceDescr1": "1.3.6.1.2.1.25.3.2.1.3.1"}
OID = {"ifDescr": "1.3.6.1.2.1.2.2.1.2", "ifType": "1.3.6.1.2.1.2.2.1.3", "ifPhysAddress": "1.3.6.1.2.1.2.2.1.6",
       "ifOperStatus": "1.3.6.1.2.1.2.2.1.8", "ifName": "1.3.6.1.2.1.31.1.1.1.1",
       "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2", "dot1dTpFdbPort": "1.3.6.1.2.1.17.4.3.1.2",
       "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2", "ipNetToMediaPhys": "1.3.6.1.2.1.4.22.1.2",
       "entPhysical": "1.3.6.1.2.1.47.1.1.1.1", "lldpRem": "1.0.8802.1.1.2.1.4.1.1", "lldpRemManAddr": "1.0.8802.1.1.2.1.4.2.1.3",
       "cdpCache": "1.3.6.1.4.1.9.9.23.1.2.1.1", "dot11DesiredSSID": "1.2.840.10036.1.1.1.9",
       "mtxrWlApSsid": "1.3.6.1.4.1.14988.1.1.1.3.1.4", "mtxrWlRtabStrength": "1.3.6.1.4.1.14988.1.1.1.2.1.3",
       "unifiVapEssId": "1.3.6.1.4.1.41112.1.6.1.2.1.6", "unifiVapNumStations": "1.3.6.1.4.1.41112.1.6.1.2.1.8",
       "ubntStaMac": "1.3.6.1.4.1.41112.1.4.7.1.1",
       "ipAdEntIfIndex": "1.3.6.1.2.1.4.20.1.2", "ipAdEntNetMask": "1.3.6.1.2.1.4.20.1.3",
       "ipRoute": "1.3.6.1.2.1.4.21.1", "ipCidrRoute": "1.3.6.1.2.1.4.24.4.1"}
LLDP_CAPS = ((0x40, "repeater"), (0x20, "bridge"), (0x10, "wlan-ap"), (0x08, "router"), (0x04, "phone"), (0x01, "station"))
RADIO_IF_RE = re.compile(r"^(wlan|ath|wifi|wl\d|rai?\d|apcli|radio|wlan-)|802\.11|wireless|wi-?fi|ssid", re.I)


def _mask_len(mask: Any) -> Optional[int]:
    try:
        m = socket.inet_ntoa(mask) if isinstance(mask, bytes) and len(mask) == 4 else str(mask)
        return ipaddress.ip_network(f"0.0.0.0/{m}").prefixlen
    except (ValueError, OSError):
        return None


def snmp_ip_addrs(c: "SNMPClient") -> List[Dict[str, Any]]:
    """ipAddrTable : chaque adresse IPv4 de l'agent avec son masque = un réseau directement connecté."""
    out = []
    ifidx = {suf: v for suf, v in c.walk(OID["ipAdEntIfIndex"], 128)}
    for suf, mask in c.walk(OID["ipAdEntNetMask"], 128):
        plen = _mask_len(mask)
        if plen is None or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", suf) or suf.startswith("127."):
            continue
        out.append({"ip": suf, "prefix": plen, "ifindex": ifidx.get(suf),
                    "network": str(ipaddress.ip_network(f"{suf}/{plen}", strict=False))})
    return out


def snmp_routes(c: "SNMPClient", limit: int = 512) -> List[Dict[str, Any]]:
    """Table de routage : ipCidrRouteTable (RFC 2096), sinon ipRouteTable (RFC 1213)."""
    routes: List[Dict[str, Any]] = []
    for suf, ifindex in c.walk(f"{OID['ipCidrRoute']}.5", limit):
        p = suf.split(".")
        if len(p) != 13:
            continue
        plen = _mask_len(".".join(p[4:8]))
        if plen is None:
            continue
        routes.append({"network": str(ipaddress.ip_network(f"{'.'.join(p[:4])}/{plen}", strict=False)),
                       "next_hop": ".".join(p[9:13]), "ifindex": ifindex, "source": "ipCidrRouteTable"})
    if routes:
        return routes
    masks = {suf: v for suf, v in c.walk(f"{OID['ipRoute']}.11", limit)}
    hops = {suf: v for suf, v in c.walk(f"{OID['ipRoute']}.7", limit)}
    types = {suf: v for suf, v in c.walk(f"{OID['ipRoute']}.8", limit)}
    for dest, mask in masks.items():
        plen = _mask_len(mask)
        if plen is None or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", dest):
            continue
        nh = hops.get(dest)
        nh = socket.inet_ntoa(nh) if isinstance(nh, bytes) and len(nh) == 4 else str(nh or "")
        routes.append({"network": str(ipaddress.ip_network(f"{dest}/{plen}", strict=False)), "next_hop": nh,
                       "type": {3: "direct", 4: "indirect"}.get(types.get(dest), ""), "source": "ipRouteTable"})
    return routes


def snmp_probe(ip: str, communities: List[str], safe: bool) -> Optional[Dict[str, Any]]:
    """Interroge un agent SNMP : système, ENTITY (modèle/série/firmware), IF-MIB (MAC radio = BSSID),
    BRIDGE/Q-BRIDGE (FDB), ARP, LLDP, CDP, 802.11 (SSID), clients Wi-Fi MikroTik/Ubiquiti, imprimante."""
    v3 = snmpv3_discover(ip)
    for comm in communities:
        c = SNMPClient(ip, comm)
        sysd = c.get_many(SYS_OIDS)
        if "sysDescr" not in sysd:
            c = SNMPClient(ip, comm, version=0)
            sysd = c.get_many(SYS_OIDS)
        if "sysDescr" not in sysd:
            continue
        c.retries = 1
        info: Dict[str, Any] = {"community": comm, "version": "v2c" if c.version == 1 else "v1"}
        for k, v in sysd.items():
            info[k] = v if k in ("sysUpTime", "sysServices") else snmp_str(v)
        info["sysDescr"] = info.get("sysDescr", "")[:300]
        if isinstance(info.get("sysUpTime"), int):
            info["uptime_s"] = info["sysUpTime"] // 100
        if isinstance(info.get("sysServices"), int):
            info["layers"] = [n for b, n in ((1, "physique"), (2, "liaison (pont)"), (4, "réseau (routage)"),
                                             (8, "transport"), (64, "application")) if info["sysServices"] & b]
        m = re.match(r"1\.3\.6\.1\.4\.1\.(\d+)", info.get("sysObjectID", ""))
        if m:
            info["enterprise"] = int(m.group(1))
            info["enterprise_name"], info["enterprise_cat"] = SNMP_ENTERPRISES.get(int(m.group(1)), (f"Entreprise IANA {m.group(1)}", ""))
        if v3:
            info["v3"] = v3
        ex = c.get_many(EXTRA_OIDS)
        info["ipForwarding"] = ex.get("ipForwarding")
        info["bridgePorts"] = ex.get("dot1dBaseNumPorts")
        ba = ex.get("dot1dBaseBridgeAddress")
        if isinstance(ba, bytes) and len(ba) == 6:
            info["bridge_mac"] = norm_mac(ba.hex(":"))
        for k in ("lldpLocSysName", "prtSerial", "hrDeviceDescr1"):
            if ex.get(k) is not None:
                info[k] = snmp_str(ex[k])[:120]
        if safe:
            return info
        ent = info.get("enterprise")
        # ENTITY-MIB : châssis (modèle, numéro de série, versions)
        rows: Dict[str, Dict[str, Any]] = collections.defaultdict(dict)
        descr = c.walk(f"{OID['entPhysical']}.2", 40)
        if descr:
            for suf, v in descr:
                rows[suf]["descr"] = snmp_str(v)[:100]
            for col, key in ((5, "class"), (8, "hw_rev"), (9, "fw_rev"), (10, "sw_rev"), (11, "serial"), (12, "mfg"), (13, "model")):
                for suf, v in c.walk(f"{OID['entPhysical']}.{col}", 40):
                    rows[suf][key] = v if key == "class" else snmp_str(v)[:80]
            chassis = next((r for r in rows.values() if r.get("class") == 3), None) or \
                next((r for r in rows.values() if r.get("model") or r.get("serial")), None)
            if chassis:
                info["entity"] = {k: v for k, v in chassis.items() if v not in ("", None) and k != "class"}
        # IF-MIB : interfaces, MAC (dont MAC radio = BSSID potentiels)
        ifs: Dict[str, Dict[str, Any]] = collections.defaultdict(dict)
        for suf, v in c.walk(OID["ifDescr"], 96):
            ifs[suf]["descr"] = snmp_str(v)[:60]
        if ifs:
            for suf, v in c.walk(OID["ifType"], 96):
                ifs[suf]["type"] = v
            for suf, v in c.walk(OID["ifPhysAddress"], 96):
                if isinstance(v, bytes) and len(v) == 6:
                    ifs[suf]["mac"] = norm_mac(v.hex(":"))
            for suf, v in c.walk(OID["ifOperStatus"], 96):
                ifs[suf]["oper"] = "up" if v == 1 else "down"
            for suf, v in c.walk(OID["ifName"], 96):
                ifs[suf]["name"] = snmp_str(v)[:40]
        info["interfaces"] = dict(ifs)
        info["ifDescr"] = {k: v.get("name") or v.get("descr", "") for k, v in ifs.items()}
        info["macs"] = sorted({v["mac"] for v in ifs.values() if is_useful_mac(v.get("mac", ""))})
        radio = [k for k, v in ifs.items() if v.get("type") == 71 or
                 RADIO_IF_RE.search(f"{v.get('name', '')} {v.get('descr', '')}")]
        info["radio_ifaces"] = [ifs[k].get("name") or ifs[k].get("descr", "") for k in radio][:16]
        info["radio_macs"] = sorted({ifs[k]["mac"] for k in radio if is_useful_mac(ifs[k].get("mac", ""))})
        # BRIDGE-MIB / Q-BRIDGE-MIB : table d'adresses MAC (FDB)
        info["bridge_port_ifindex"] = {suf: str(v) for suf, v in c.walk(OID["dot1dBasePortIfIndex"], 128)}
        fdb: Dict[str, int] = {}
        for suf, port in c.walk(OID["dot1dTpFdbPort"], 1024):
            parts = suf.split(".")
            if len(parts) == 6 and isinstance(port, int) and port > 0:
                fdb[":".join(f"{int(x):02x}" for x in parts)] = port
        if not fdb:
            for suf, port in c.walk(OID["dot1qTpFdbPort"], 1024):
                parts = suf.split(".")
                if len(parts) == 7 and isinstance(port, int) and port > 0:
                    fdb[":".join(f"{int(x):02x}" for x in parts[1:])] = port
        info["fdb"] = fdb
        # ARP du routeur
        arp: Dict[str, str] = {}
        for suf, mac in c.walk(OID["ipNetToMediaPhys"], 1024):
            parts = suf.split(".")
            if len(parts) == 5 and isinstance(mac, bytes) and len(mac) == 6:
                arp[".".join(parts[1:])] = norm_mac(mac.hex(":"))
        info["arp"] = arp
        # IP-MIB : adresses des interfaces (réseaux directement connectés) et table de routage
        info["ip_addrs"] = snmp_ip_addrs(c)
        info["routes"] = snmp_routes(c)
        # LLDP-MIB : voisins
        lldp: Dict[str, Dict[str, Any]] = collections.defaultdict(dict)
        names = c.walk(f"{OID['lldpRem']}.9", 64)
        chassis_ids = c.walk(f"{OID['lldpRem']}.5", 64)
        if names or chassis_ids:
            cols = [(9, "sysName", names), (5, "chassis_id", chassis_ids)]
            for col, key in ((7, "port_id"), (8, "port_descr"), (12, "caps")):
                cols.append((col, key, c.walk(f"{OID['lldpRem']}.{col}", 64)))
            for _, key, vals in cols:
                for suf, v in vals:
                    parts = suf.split(".")
                    if len(parts) < 3:
                        continue
                    row = lldp[".".join(parts[:3])]
                    row["local_port"] = parts[1]
                    if key == "chassis_id" and isinstance(v, bytes) and len(v) == 6:
                        row[key] = norm_mac(v.hex(":"))
                    elif key == "caps" and isinstance(v, bytes) and v:
                        row[key] = [n for b, n in LLDP_CAPS if v[0] & b]
                    else:
                        row[key] = snmp_str(v)[:80]
            for suf, _ in c.walk(OID["lldpRemManAddr"], 64):
                parts = suf.split(".")
                if len(parts) >= 9 and parts[3] == "1":
                    lldp[".".join(parts[:3])]["mgmt_ip"] = ".".join(parts[-4:])
        info["lldp"] = [dict(r) for r in lldp.values()]
        # CDP (Cisco)
        cdp: Dict[str, Dict[str, Any]] = collections.defaultdict(dict)
        dev_ids = c.walk(f"{OID['cdpCache']}.6", 64)
        if dev_ids:
            for col, key, vals in ((6, "deviceId", dev_ids), (7, "port", c.walk(f"{OID['cdpCache']}.7", 64)),
                                   (8, "platform", c.walk(f"{OID['cdpCache']}.8", 64)),
                                   (4, "address", c.walk(f"{OID['cdpCache']}.4", 64))):
                for suf, v in vals:
                    row = cdp[suf]
                    row["ifIndex"] = suf.split(".")[0]
                    if key == "address":
                        if isinstance(v, bytes) and len(v) == 4:
                            row["mgmt_ip"] = socket.inet_ntoa(v)
                    else:
                        row[key] = snmp_str(v)[:80]
        info["cdp"] = list(cdp.values())
        # IEEE 802.11 + MIB constructeurs : SSID et clients Wi-Fi associés
        ssids = [snmp_str(v) for _, v in c.walk(OID["dot11DesiredSSID"], 32)]
        clients: Set[str] = set()
        if ent == 14988:
            ssids += [snmp_str(v) for _, v in c.walk(OID["mtxrWlApSsid"], 32)]
            for suf, _ in c.walk(OID["mtxrWlRtabStrength"], 256):
                parts = suf.split(".")
                if len(parts) >= 6:
                    clients.add(":".join(f"{int(x):02x}" for x in parts[:6]))
        if ent in (41112, 10002):
            ssids += [snmp_str(v) for _, v in c.walk(OID["unifiVapEssId"], 32)]
            n_sta = sum(v for _, v in c.walk(OID["unifiVapNumStations"], 32) if isinstance(v, int))
            if n_sta:
                info["wifi_station_count"] = n_sta
            for _, v in c.walk(OID["ubntStaMac"], 256):
                if isinstance(v, bytes) and len(v) == 6:
                    clients.add(norm_mac(v.hex(":")))
        info["ssids"] = sorted({s for s in ssids if s and not re.fullmatch(r"[0-9a-f:]+", s)})
        info["wifi_clients"] = sorted(clients)
        return info
    if v3:
        return {"v3_only": True, "v3": v3}
    return None
