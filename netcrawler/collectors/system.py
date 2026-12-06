"""Collecteurs système : privilèges, interfaces, Wi-Fi, routes, ARP/NDP, DHCP."""
from __future__ import annotations

import glob
import ipaddress
import os
import random
import re
import shutil
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from ..deps import ARP, Ether, HAS_BLEAK, HAS_FASTAPI, HAS_PSUTIL, HAS_SCAPY, IS_WIN, OS, psutil, srp
from ..utils import IP4_RE, MAC_RE, is_useful_mac, norm_mac, normtext, run_cmd

# --------------------------------------------------------------------------------------
# Privilèges
# --------------------------------------------------------------------------------------
def detect_privileges(safe_mode: bool) -> Dict[str, Any]:
    if IS_WIN:
        try:
            import ctypes
            admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            admin = False
    else:
        admin = hasattr(os, "geteuid") and os.geteuid() == 0
    raw = False
    if admin:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            s.close()
            raw = True
        except Exception:
            raw = False
    active_arp = admin and HAS_SCAPY and not safe_mode
    methods = ["Table ARP/NDP système", "Ping ICMP (binaire système)", "Sondes TCP + empreinte HTTP/TLS",
               "mDNS (multicast + unicast)", "SSDP/UPnP", "WS-Discovery", "LLMNR", "NetBIOS",
               "SNMP v1/v2c + découverte v3", "Ubiquiti Discovery", "MikroTik MNDP", "Baux DHCP système",
               "Table de routage", "Traceroute", "Toutes les interfaces"]
    if active_arp:
        methods.insert(0, "ARP actif niveau 2 (scapy)")
    if admin and not safe_mode:
        methods.append("DHCPDISCOVER actif")
    if admin and HAS_SCAPY and not safe_mode:
        methods.append("Écoute LLDP/CDP/STP (scapy)")
    if HAS_BLEAK:
        methods.append("Bluetooth LE (bleak)")
    methods.append("Bluetooth classique (outils système)")
    return {"admin": admin, "raw_sockets": raw, "scapy": HAS_SCAPY, "active_arp": active_arp,
            "level": "élevé" if admin else "standard", "methods": methods, "safe_mode": safe_mode,
            "psutil": HAS_PSUTIL, "bleak": HAS_BLEAK, "fastapi": HAS_FASTAPI}


# --------------------------------------------------------------------------------------
# Collecteurs : interfaces (toutes), Wi-Fi, routes, ARP/NDP
# --------------------------------------------------------------------------------------
VIRTUAL_PAT = re.compile(r"^(tun|tap|wg|utun|ppp|ipsec|tailscale|zt|docker|br-|veth|virbr|vmnet|vboxnet|"
                         r"vethernet|nordlynx|proton|mullvad|gif|stf|awdl|llw|anpi|bridge|lxc|lxd|cni|flannel|"
                         r"cali|kube|podman|vpn|openvpn|forti|anyconnect|cscotun|zerotier)|hyper-v|virtualbox|vmware|"
                         r"tap-windows|wintun|wireguard", re.I)
WIFI_PAT = re.compile(r"^(wlan|wlp|wlx|wl|ath|ra\d|wifi)|wi-?fi|wireless|sans fil|wlan|802\.11", re.I)
BT_PAT = re.compile(r"^(bnep|bt|pan)\d|bluetooth", re.I)


def classify_iface(name: str, mac_os_wifi: Set[str], desc: str = "") -> str:
    n = name.lower()
    full = f"{n} {desc.lower()}"
    if n.startswith("lo") or "loopback" in full:
        return "loopback"
    if BT_PAT.search(n) or "bluetooth" in full:
        return "bluetooth"
    if VIRTUAL_PAT.search(n) or VIRTUAL_PAT.search(desc or ""):
        return "virtual"
    if name in mac_os_wifi or WIFI_PAT.search(full) or os.path.exists(f"/sys/class/net/{name}/wireless") or \
            os.path.exists(f"/sys/class/net/{name}/phy80211"):
        return "wifi"
    if os.path.exists(f"/sys/class/net/{name}/bridge"):
        return "virtual"
    return "ethernet"


def macos_hw_ports() -> Dict[str, str]:
    """macOS : {device: hardware port} (Wi-Fi, Ethernet, Thunderbolt Bridge, Bluetooth PAN...)."""
    out = run_cmd(["networksetup", "-listallhardwareports"]) if OS == "darwin" else ""
    res, cur = {}, ""
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            cur = line.split(":", 1)[1].strip()
        elif line.startswith("Device:"):
            res[line.split(":", 1)[1].strip()] = cur
    return res


def macos_wifi_ifaces() -> Set[str]:
    return {d for d, p in macos_hw_ports().items() if "Wi-Fi" in p or "AirPort" in p}


def primary_ip() -> str:
    """IP source utilisée vers Internet (aucun paquet n'est envoyé avec UDP connect)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def _ifaces_fallback() -> List[Dict[str, Any]]:
    """Inventaire sans psutil : ip (Linux), ifconfig (macOS/BSD), ipconfig /all (Windows)."""
    res: Dict[str, Dict[str, Any]] = {}

    def item(name: str) -> Dict[str, Any]:
        return res.setdefault(name, {"name": name, "desc": "", "up": True, "speed": 0, "mtu": 0, "ipv4": [],
                                     "ipv6": [], "mac": ""})
    if OS == "linux" and shutil.which("ip"):
        for line in run_cmd(["ip", "-o", "link"]).splitlines():
            m = re.match(r"\d+:\s+([^:@]+)[^<]*<([^>]*)>.*?mtu (\d+).*?link/\S+\s+([0-9a-f:]{17})?", line)
            if m:
                it = item(m.group(1).strip())
                it["up"] = "UP" in m.group(2).split(",")
                it["mtu"] = int(m.group(3))
                it["mac"] = norm_mac(m.group(4) or "")
        for line in run_cmd(["ip", "-o", "addr"]).splitlines():
            m = re.match(r"\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if m:
                net = ipaddress.ip_network(f"{m.group(2)}/{m.group(3)}", strict=False)
                item(m.group(1))["ipv4"].append({"addr": m.group(2), "netmask": str(net.netmask)})
            m = re.match(r"\d+:\s+(\S+)\s+inet6\s+([0-9a-f:]+)/", line)
            if m:
                item(m.group(1))["ipv6"].append(m.group(2))
    elif IS_WIN:
        cur: Optional[Dict[str, Any]] = None
        for line in run_cmd(["ipconfig", "/all"], 10).splitlines():
            if not line.strip():
                continue
            if not line.startswith(" ") and line.rstrip().endswith(":"):
                name = re.sub(r"^(Carte|Ethernet adapter|Wireless LAN adapter|Unknown adapter|Adaptateur)\s*",
                              "", line.strip().rstrip(":")).strip()
                cur = item(name or line.strip().rstrip(":"))
                cur["desc"] = line.strip()
                continue
            if cur is None or ":" not in line:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            kl = normtext(k)
            v = v.replace("(préféré)", "").replace("(Preferred)", "").strip()
            if kl.startswith("description"):
                cur["desc"] += " " + v
            elif kl.startswith("adressephysique") or kl.startswith("physicaladdress"):
                cur["mac"] = norm_mac(v)
            elif ("ipv4" in kl) and IP4_RE.search(v):
                cur["ipv4"].append({"addr": IP4_RE.search(v).group(1), "netmask": "255.255.255.0"})
            elif ("masque" in kl or "subnetmask" in kl) and cur["ipv4"] and IP4_RE.search(v):
                cur["ipv4"][-1]["netmask"] = IP4_RE.search(v).group(1)
            elif "ipv6" in kl and ":" in v:
                cur["ipv6"].append(v.split("%")[0])
            elif "statutdumedia" in kl or "mediastate" in kl:
                cur["up"] = not ("déconnecté" in v.lower() or "disconnected" in v.lower())
    elif shutil.which("ifconfig"):
        cur = None
        for line in run_cmd(["ifconfig", "-a"]).splitlines():
            m = re.match(r"^(\S+?):?\s+flags=\d+<([^>]*)>.*?mtu (\d+)", line)
            if m:
                cur = item(m.group(1).rstrip(":"))
                cur["up"] = "UP" in m.group(2).split(",") and "RUNNING" in m.group(2).split(",")
                cur["mtu"] = int(m.group(3))
                continue
            if cur is None:
                continue
            m = re.search(r"\bether\s+([0-9a-f:]{11,17})", line)
            if m:
                cur["mac"] = norm_mac(m.group(1))
            m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-f]+|\d+\.\d+\.\d+\.\d+)", line)
            if m:
                nm = m.group(2)
                if nm.startswith("0x"):
                    nm = socket.inet_ntoa(struct.pack(">I", int(nm, 16)))
                cur["ipv4"].append({"addr": m.group(1), "netmask": nm})
            m = re.search(r"\binet6\s+([0-9a-f:]+)", line)
            if m:
                cur["ipv6"].append(m.group(1))
            if "status: inactive" in line:
                cur["up"] = False
    if not res:
        ip = primary_ip()
        res["principale"] = {"name": "principale", "desc": "", "up": True, "speed": 0, "mtu": 0,
                             "ipv4": [{"addr": ip, "netmask": "255.255.255.0"}], "ipv6": [], "mac": "",
                             "note": "inventaire impossible : masque /24 supposé"}
    return list(res.values())


def collect_interfaces() -> List[Dict[str, Any]]:
    """Toutes les interfaces : nom, type (ethernet/wifi/bluetooth/virtual/loopback), état, MAC, IPv4/IPv6."""
    hw = macos_hw_ports()
    wifi_mac = {d for d, p in hw.items() if "Wi-Fi" in p or "AirPort" in p}
    res: List[Dict[str, Any]] = []
    if HAS_PSUTIL:
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            st = stats.get(name)
            item: Dict[str, Any] = {"name": name, "desc": hw.get(name, ""), "up": bool(st and st.isup),
                                    "speed": getattr(st, "speed", 0), "mtu": getattr(st, "mtu", 0),
                                    "ipv4": [], "ipv6": [], "mac": ""}
            for a in addrs:
                if a.family == socket.AF_INET:
                    item["ipv4"].append({"addr": a.address, "netmask": a.netmask or "255.255.255.0"})
                elif a.family == getattr(socket, "AF_INET6", None):
                    item["ipv6"].append(a.address.split("%")[0])
                elif str(a.family).endswith(("AF_LINK", "AF_PACKET")) or a.family == -1:
                    item["mac"] = norm_mac(a.address)
            res.append(item)
    else:
        res = _ifaces_fallback()
        for it in res:
            it["desc"] = it.get("desc") or hw.get(it["name"], "")
    for it in res:
        it["kind"] = classify_iface(it["name"], wifi_mac, it.get("desc", ""))
        if "bluetooth" in hw.get(it["name"], "").lower():
            it["kind"] = "bluetooth"
        if it["kind"] != "loopback":
            it["ipv4"] = [a for a in it["ipv4"] if not a["addr"].startswith("127.")]
    return res


def scannable_networks(ifaces: List[Dict[str, Any]], primary: str) -> List[Dict[str, Any]]:
    """Réseaux IPv4 balayables par interface active (hors loopback, APIPA, tunnels point à point /32)."""
    out, seen = [], set()
    for it in ifaces:
        if not it.get("up") or it.get("kind") == "loopback":
            continue
        for a in it.get("ipv4", []):
            try:
                net = ipaddress.ip_network(f"{a['addr']}/{a.get('netmask') or '255.255.255.0'}", strict=False)
            except ValueError:
                continue
            if net.network_address.is_link_local or net.prefixlen >= 31 or a["addr"].startswith("169.254."):
                continue
            limited = False
            if net.prefixlen < 22:
                net = ipaddress.ip_network(f"{a['addr']}/24", strict=False)
                limited = True
            if str(net) in seen:
                continue
            seen.add(str(net))
            out.append({"iface": it["name"], "kind": it["kind"], "ip": a["addr"], "mac": it.get("mac", ""),
                        "network": str(net), "limited": limited, "primary": a["addr"] == primary})
    out.sort(key=lambda x: (not x["primary"], x["kind"] == "virtual"))
    return out


def _nmcli_split(line: str) -> List[str]:
    """nmcli -t échappe les ':' par '\\:'."""
    return [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]


def collect_wifi_info(ifname: str) -> Dict[str, Any]:
    """SSID, BSSID, signal, canal de l'interface Wi-Fi (plusieurs outils par OS, du plus précis au moins précis)."""
    info: Dict[str, Any] = {}
    if OS == "linux":
        out = run_cmd(["iw", "dev", ifname, "link"])
        m = re.search(r"Connected to ([0-9a-f:]{17})", out)
        if m:
            info["bssid"] = norm_mac(m.group(1))
            info["tool"] = "iw"
        for key, pat in (("ssid", r"SSID:\s*(.+)"), ("signal", r"signal:\s*(.+)"), ("tx_bitrate", r"tx bitrate:\s*(.+)"),
                         ("rx_bitrate", r"rx bitrate:\s*(.+)"), ("freq", r"freq:\s*(.+)")):
            m = re.search(pat, out)
            if m:
                info[key] = m.group(1).strip()
        if not info.get("bssid"):
            for line in run_cmd(["nmcli", "-t", "-f", "ACTIVE,BSSID,SSID,CHAN,SIGNAL,FREQ,RATE", "dev", "wifi", "list",
                                 "ifname", ifname]).splitlines():
                p = _nmcli_split(line)
                if len(p) >= 7 and p[0] in ("yes", "oui"):
                    info.update({"bssid": norm_mac(p[1]), "ssid": p[2], "channel": p[3], "signal": f"{p[4]} %",
                                 "freq": p[5], "tx_bitrate": p[6], "tool": "nmcli"})
                    break
        if not info.get("bssid"):
            out = run_cmd(["iwconfig", ifname])
            m = re.search(r"Access Point:\s*([0-9A-Fa-f:]{17})", out)
            if m:
                info["bssid"], info["tool"] = norm_mac(m.group(1)), "iwconfig"
            m = re.search(r'ESSID:"([^"]*)"', out)
            if m:
                info.setdefault("ssid", m.group(1))
    elif IS_WIN:
        out = run_cmd(["netsh", "wlan", "show", "interfaces"])
        block: Dict[str, str] = {}
        blocks: List[Dict[str, str]] = []
        for line in out.splitlines():
            if ":" not in line:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            kl = normtext(k)
            if kl in ("nom", "name") and block:
                blocks.append(block)
                block = {}
            block[kl] = v
        if block:
            blocks.append(block)
        chosen = next((b for b in blocks if b.get("nom", b.get("name", "")) == ifname), blocks[0] if blocks else {})
        for kl, v in chosen.items():
            if kl == "bssid" or kl == "apbssid":
                info["bssid"] = norm_mac(v)
            elif kl == "ssid":
                info["ssid"] = v
            elif kl in ("signal", "reception"):
                info["signal"] = v
            elif "radio" in kl:
                info["radio"] = v
            elif "canal" in kl or kl == "channel":
                info["channel"] = v
            elif "bande" in kl or kl == "band":
                info["freq"] = v
            elif "vitesse" in kl or "rate" in kl:
                info.setdefault("tx_bitrate", v)
        if info:
            info["tool"] = "netsh"
    elif OS == "darwin":
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        out = run_cmd([airport, "-I"]) if os.path.exists(airport) else ""
        for line in out.splitlines():
            if ":" in line:
                k, v = [x.strip() for x in line.split(":", 1)]
                if k == "BSSID" and norm_mac(v):
                    info["bssid"], info["tool"] = norm_mac(v), "airport"
                elif k == "SSID":
                    info["ssid"] = v
                elif k == "agrCtlRSSI":
                    info["signal"] = f"{v} dBm"
                elif k == "channel":
                    info["channel"] = v
        if not info.get("bssid"):  # macOS 14.4+ : airport supprimé
            out = run_cmd(["ipconfig", "getsummary", ifname])
            m = re.search(r"\bBSSID\s*:\s*([0-9a-fA-F:]{11,17})", out)
            if m and norm_mac(m.group(1)):
                info["bssid"], info["tool"] = norm_mac(m.group(1)), "ipconfig getsummary"
            m = re.search(r"\bSSID\s*:\s*(.+)", out)
            if m and "redacted" not in m.group(1).lower():
                info.setdefault("ssid", m.group(1).strip())
        if not info.get("bssid") and hasattr(os, "geteuid") and os.geteuid() == 0:
            out = run_cmd(["wdutil", "info"], 8)
            m = re.search(r"BSSID\s*:\s*([0-9a-fA-F:]{11,17})", out)
            if m and norm_mac(m.group(1)):
                info["bssid"], info["tool"] = norm_mac(m.group(1)), "wdutil"
            for key, pat in (("ssid", r"\bSSID\s*:\s*(.+)"), ("signal", r"RSSI\s*:\s*(.+)"), ("channel", r"Channel\s*:\s*(.+)")):
                m = re.search(pat, out)
                if m:
                    info.setdefault(key, m.group(1).strip())
        if not info.get("ssid"):
            out = run_cmd(["networksetup", "-getairportnetwork", ifname])
            m = re.search(r"Network:\s*(.+)", out)
            if m:
                info["ssid"] = m.group(1).strip()
        if not info.get("bssid"):
            info["note"] = "BSSID masqué par macOS (autorisation Localisation ou sudo requis pour wdutil)"
    return info


def scan_wifi_neighbors(ifname: str) -> List[Dict[str, Any]]:
    """BSSID visibles (même SSID sur plusieurs BSSID = plusieurs AP ou réseau maillé)."""
    res: List[Dict[str, Any]] = []
    if OS == "linux":
        for line in run_cmd(["nmcli", "-t", "-f", "BSSID,SSID,CHAN,SIGNAL,FREQ", "dev", "wifi", "list", "ifname", ifname],
                            8).splitlines():
            p = _nmcli_split(line)
            if len(p) >= 5 and norm_mac(p[0]):
                res.append({"bssid": norm_mac(p[0]), "ssid": p[1], "channel": p[2], "signal": f"{p[3]} %", "freq": p[4]})
    elif IS_WIN:
        ssid = ""
        cur: Optional[Dict[str, Any]] = None
        for line in run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], 8).splitlines():
            if ":" not in line:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            kl = normtext(k)
            if re.match(r"^ssid\d+$", kl):
                ssid = v
            elif re.match(r"^bssid\d+$", kl):
                cur = {"bssid": norm_mac(v), "ssid": ssid}
                res.append(cur)
            elif cur is not None and kl in ("signal", "reception"):
                cur["signal"] = v
            elif cur is not None and ("canal" in kl or kl == "channel"):
                cur["channel"] = v
    elif OS == "darwin":
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        if os.path.exists(airport):
            for line in run_cmd([airport, "-s"], 10).splitlines()[1:]:
                m = re.match(r"\s*(.*?)\s+([0-9a-f:]{17})\s+(-?\d+)\s+(\S+)", line)
                if m:
                    res.append({"ssid": m.group(1), "bssid": norm_mac(m.group(2)), "signal": f"{m.group(3)} dBm",
                                "channel": m.group(4)})
    return [r for r in res if r.get("bssid")]


def collect_routes() -> Dict[str, Any]:
    """Table de routage brute, passerelle par défaut et passerelles par interface."""
    gw, gw_if, lines = None, None, []
    gws: List[Dict[str, str]] = []
    if OS == "linux":
        out = run_cmd(["ip", "route", "show"])
        lines = out.splitlines()
        for l in lines:
            m = re.match(r"default via (\S+) dev (\S+)", l)
            if m:
                gws.append({"gateway": m.group(1), "iface": m.group(2)})
    elif IS_WIN:
        out = run_cmd(["route", "print", "-4"])
        lines = [l for l in out.splitlines() if IP4_RE.search(l)]
        for l in lines:
            m = re.match(r"\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", l)
            if m:
                gws.append({"gateway": m.group(1), "iface": m.group(2)})
    else:
        out = run_cmd(["netstat", "-rn", "-f", "inet"])
        lines = out.splitlines()
        for l in lines:
            m = re.match(r"default\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+(?:\S+\s+)?(\S+)", l)
            if m:
                gws.append({"gateway": m.group(1), "iface": m.group(2)})
    if gws:
        gw, gw_if = gws[0]["gateway"], gws[0]["iface"]
    return {"gateway": gw, "gateway_iface": gw_if, "gateways": gws, "table": lines[:80]}


def read_arp_table() -> List[Tuple[str, str, str]]:
    """Retourne [(ip, mac, interface)] depuis le cache ARP du système (sans privilèges)."""
    res: List[Tuple[str, str, str]] = []
    if os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp") as f:
                for line in f.readlines()[1:]:
                    p = line.split()
                    if len(p) >= 6 and p[2] != "0x0":
                        res.append((p[0], norm_mac(p[3]), p[5]))
            return [r for r in res if is_useful_mac(r[1])]
        except Exception:
            pass
    out = run_cmd(["arp", "-an"] if not IS_WIN else ["arp", "-a"])
    cur_if = ""
    for line in out.splitlines():
        if IS_WIN and ("Interface" in line or "Schnittstelle" in line):
            m = IP4_RE.search(line)
            cur_if = m.group(1) if m else ""
            continue
        mi, mm = IP4_RE.search(line), MAC_RE.search(line)
        if mi and mm:
            mac = norm_mac(mm.group(1))
            mo = re.search(r" on (\S+)", line)
            if is_useful_mac(mac):
                res.append((mi.group(1), mac, mo.group(1) if mo else cur_if))
    return res


def read_ndp_table() -> List[Tuple[str, str, bool]]:
    """Voisinage IPv6 : [(ipv6, mac, est_routeur)]."""
    res: List[Tuple[str, str, bool]] = []
    if OS == "linux":
        out = run_cmd(["ip", "-6", "neigh"])
    elif IS_WIN:
        out = run_cmd(["netsh", "interface", "ipv6", "show", "neighbors"])
    else:
        out = run_cmd(["ndp", "-an"])
    for line in out.splitlines():
        mm = MAC_RE.search(line)
        parts = line.split()
        if not mm or not parts or ":" not in parts[0]:
            continue
        mac = norm_mac(mm.group(1))
        if is_useful_mac(mac):
            res.append((parts[0].split("%")[0], mac, "router" in line.lower() or " R " in f" {line} "))
    return res


def active_arp_scan(cidr: str, iface: Optional[str] = None, timeout: float = 2.0) -> List[Tuple[str, str]]:
    """ARP actif niveau 2 via scapy (root/admin requis), sur une interface donnée."""
    if not HAS_SCAPY:
        return []
    kw: Dict[str, Any] = {"timeout": timeout, "verbose": 0}
    if iface:
        kw["iface"] = iface
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), **kw)
    return [(r.psrc, norm_mac(r.hwsrc)) for _, r in ans]


# --------------------------------------------------------------------------------------
# Collecteurs : DHCP (baux système + DHCPDISCOVER actif)
# --------------------------------------------------------------------------------------
DHCP_OPT_NAMES = {1: "subnet_mask", 3: "router", 6: "dns", 12: "hostname", 15: "domain", 28: "broadcast",
                  42: "ntp", 43: "vendor_specific", 44: "wins", 51: "lease_time", 54: "server_id", 58: "renew",
                  59: "rebind", 60: "vendor_class", 66: "tftp_server", 67: "bootfile", 119: "search",
                  121: "classless_routes", 125: "vivso", 138: "capwap_ac", 150: "tftp_cisco", 252: "wpad"}


def _dhcp_decode_opt(code: int, val: bytes) -> Any:
    if code in (1, 3, 6, 28, 42, 44, 54, 138, 150) and len(val) % 4 == 0 and val:
        ips = [socket.inet_ntoa(val[i:i + 4]) for i in range(0, len(val), 4)]
        return ips if code in (3, 6, 42, 44, 138, 150) else ips[0]
    if code in (51, 58, 59) and len(val) == 4:
        return struct.unpack(">I", val)[0]
    if code in (12, 15, 60, 66, 67, 252):
        return val.decode(errors="replace").strip("\x00")
    if code == 121 and val:  # routes statiques sans classe (RFC 3442) : largeur, préfixe significatif, routeur
        routes, i = [], 0
        while i < len(val):
            w = val[i]
            n = (w + 7) // 8
            if w > 32 or i + 1 + n + 4 > len(val):
                break
            dest = bytes(val[i + 1:i + 1 + n]) + b"\x00" * (4 - n)
            gw = socket.inet_ntoa(val[i + 1 + n:i + 5 + n])
            routes.append({"network": f"{socket.inet_ntoa(dest)}/{w}", "gateway": gw})
            i += 5 + n
        return routes
    if code == 53 and val:
        return {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK"}.get(val[0], val[0])
    try:
        s = val.decode()
        if s.isprintable():
            return s
    except Exception:
        pass
    return val.hex()


def read_dhcp_leases(ifaces: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Baux DHCP du système (sans privilèges) : {interface: {server_id, router, dns, domain, lease_time...}}."""
    res: Dict[str, Dict[str, Any]] = {}
    names = [i["name"] for i in ifaces if i.get("up") and i.get("ipv4") and i.get("kind") != "loopback"]
    if OS == "linux":
        for n in names:
            out = run_cmd(["nmcli", "-t", "-f", "DHCP4", "device", "show", n])
            d: Dict[str, Any] = {}
            for line in out.splitlines():
                m = re.match(r"DHCP4\.OPTION\[\d+\]:(\S+)\s*=\s*(.*)", line)
                if m:
                    d[m.group(1)] = m.group(2).strip()
            if d:
                res[n] = {"server_id": d.get("dhcp_server_identifier", ""), "router": d.get("routers", ""),
                          "dns": d.get("domain_name_servers", ""), "domain": d.get("domain_name", ""),
                          "lease_time": d.get("dhcp_lease_time", ""), "vendor_class": d.get("vendor_class_identifier", ""),
                          "source": "NetworkManager", "options": d}
        for path in glob.glob("/run/systemd/netif/leases/*"):
            try:
                kv = dict(l.strip().split("=", 1) for l in open(path) if "=" in l)
                idx = os.path.basename(path)
                n = next((i["name"] for i in ifaces if str(i.get("index", "")) == idx), f"ifindex{idx}")
                if os.path.exists("/sys/class/net"):
                    for name in os.listdir("/sys/class/net"):
                        try:
                            if open(f"/sys/class/net/{name}/ifindex").read().strip() == idx:
                                n = name
                        except Exception:
                            pass
                res.setdefault(n, {"server_id": kv.get("SERVER_ADDRESS", ""), "router": kv.get("ROUTER", ""),
                                   "dns": kv.get("DNS", ""), "domain": kv.get("DOMAINNAME", ""),
                                   "lease_time": kv.get("LIFETIME", ""), "source": "systemd-networkd"})
            except Exception:
                pass
        for path in glob.glob("/var/lib/dhcp/dhclient*.leases") + glob.glob("/var/lib/dhclient/*.lease*") + \
                glob.glob("/var/lib/NetworkManager/*.lease"):
            try:
                txt = open(path, errors="replace").read()
                for blk in re.findall(r"lease\s*\{(.*?)\}", txt, re.S)[-3:]:
                    m_if = re.search(r'interface\s+"([^"]+)"', blk)
                    n = m_if.group(1) if m_if else os.path.basename(path)
                    g = lambda p: (re.search(p, blk) or [None, ""])[1]
                    res.setdefault(n, {"server_id": g(r"dhcp-server-identifier\s+([\d.]+)"),
                                       "router": g(r"option routers\s+([^;]+)"),
                                       "dns": g(r"domain-name-servers\s+([^;]+)"),
                                       "domain": g(r'domain-name\s+"([^"]+)"'), "source": path})
            except Exception:
                pass
    elif OS == "darwin":
        for n in names:
            out = run_cmd(["ipconfig", "getpacket", n])
            if not out:
                continue
            d = {}
            for key, pat in (("server_id", r"server_identifier \(ip\): ([\d.]+)"), ("router", r"router \(ip_mult\): \{([^}]*)\}"),
                             ("dns", r"domain_name_server \(ip_mult\): \{([^}]*)\}"), ("domain", r"domain_name \(string\): (.+)"),
                             ("lease_time", r"lease_time \(uint32\): (\S+)"), ("siaddr", r"siaddr = ([\d.]+)"),
                             ("chaddr", r"chaddr = (\S+)")):
                m = re.search(pat, out)
                if m:
                    d[key] = m.group(1).strip()
            if d:
                d["source"] = "ipconfig getpacket"
                res[n] = d
    elif IS_WIN:
        cur = ""
        for line in run_cmd(["ipconfig", "/all"], 10).splitlines():
            if line.strip() and not line.startswith(" ") and line.rstrip().endswith(":"):
                cur = re.sub(r"^(Carte|Ethernet adapter|Wireless LAN adapter|Unknown adapter|Adaptateur)\s*", "",
                             line.strip().rstrip(":")).strip()
                continue
            if ":" not in line or not cur:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            kl = normtext(k)
            if ("serveurdhcp" in kl or "dhcpserver" in kl) and IP4_RE.search(v):
                res.setdefault(cur, {"source": "ipconfig /all"})["server_id"] = IP4_RE.search(v).group(1)
            elif ("passerelle" in kl or "defaultgateway" in kl) and IP4_RE.search(v):
                res.setdefault(cur, {"source": "ipconfig /all"})["router"] = IP4_RE.search(v).group(1)
            elif ("serveursdns" in kl or "dnsservers" in kl) and IP4_RE.search(v):
                res.setdefault(cur, {"source": "ipconfig /all"})["dns"] = IP4_RE.search(v).group(1)
        res = {k: v for k, v in res.items() if v.get("server_id")}
    return res


def dhcp_discover(iface: str, mac: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Envoie un DHCPDISCOVER (sans REQUEST : aucune adresse n'est attribuée) et collecte TOUTES les offres.
    Plusieurs offres = plusieurs serveurs DHCP (ex. AP/répéteur avec DHCP actif, double NAT).
    Nécessite le port UDP 68 (root/admin) ; retourne {"offers": [...], "error": ...}."""
    hw = bytes.fromhex(mac.replace(":", "")) if mac and len(mac) == 17 else \
        bytes([0x02] + [random.randint(0, 255) for _ in range(5)])
    xid = random.randint(1, 0xFFFFFFFF)
    pkt = struct.pack(">BBBBIHH4s4s4s4s16s64s128sI", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                      b"\0" * 4, hw + b"\0" * 10, b"\0" * 64, b"\0" * 128, 0x63825363)
    params = [1, 3, 6, 12, 15, 28, 42, 43, 44, 51, 54, 58, 59, 60, 66, 67, 119, 121, 125, 138, 150, 252]
    pkt += bytes([53, 1, 1, 61, 7, 1]) + hw + bytes([55, len(params)] + params) + bytes([57, 2, 0x05, 0xDC, 255])
    pkt += b"\0" * max(0, 300 - len(pkt))
    offers: List[Dict[str, Any]] = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if OS == "linux" and iface:
            try:
                s.setsockopt(socket.SOL_SOCKET, 25, iface.encode() + b"\0")  # SO_BINDTODEVICE
            except OSError:
                pass
        s.bind(("", 68))
    except OSError as e:
        return {"offers": [], "error": f"port UDP 68 indisponible ({e}) : droits root/admin requis"}
    try:
        s.sendto(pkt, ("255.255.255.255", 67))
        end = time.time() + timeout
        s.settimeout(0.3)
        while time.time() < end:
            try:
                data, (src, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            if len(data) < 240 or data[0] != 2 or struct.unpack(">I", data[4:8])[0] != xid:
                continue
            o: Dict[str, Any] = {"src_ip": src, "yiaddr": socket.inet_ntoa(data[16:20]),
                                 "siaddr": socket.inet_ntoa(data[20:24]), "giaddr": socket.inet_ntoa(data[24:28]),
                                 "sname": data[44:108].split(b"\0")[0].decode(errors="replace"), "options": {}}
            p = 240
            while p < len(data) and data[p] != 255:
                if data[p] == 0:
                    p += 1
                    continue
                code, ln = data[p], data[p + 1]
                val = data[p + 2:p + 2 + ln]
                o["options"][DHCP_OPT_NAMES.get(code, str(code)) if code != 53 else "msg_type"] = _dhcp_decode_opt(code, val)
                p += 2 + ln
            o["server_id"] = o["options"].get("server_id") or src
            if o["giaddr"] != "0.0.0.0":
                o["relay"] = o["giaddr"]
            offers.append(o)
    finally:
        s.close()
    return {"offers": offers, "error": None if offers else "aucune offre reçue (pare-feu ou pas de serveur DHCP)"}


# --------------------------------------------------------------------------------------
# Android : l'API Java remplace les outils système (ip, iw, nmcli) inaccessibles aux applications
# --------------------------------------------------------------------------------------
from ..deps import IS_ANDROID  # noqa: E402

if IS_ANDROID:
    from . import android as _android  # noqa: E402
    collect_interfaces = _android.collect_interfaces  # noqa: F811
    collect_routes = _android.collect_routes  # noqa: F811
    collect_wifi_info = _android.collect_wifi_info  # noqa: F811
    scan_wifi_neighbors = _android.scan_wifi_neighbors  # noqa: F811
    read_dhcp_leases = _android.read_dhcp_leases  # noqa: F811
    primary_ip = _android.primary_ip  # noqa: F811