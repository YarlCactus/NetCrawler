"""Utilitaires : MAC, texte, commandes système, sockets."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import time
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

from .deps import IS_WIN

# --------------------------------------------------------------------------------------
# Utilitaires
# --------------------------------------------------------------------------------------
MAC_RE = re.compile(r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")
IP4_RE = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")


def norm_mac(mac: str) -> str:
    """Normalise une MAC au format aa:bb:cc:dd:ee:ff (accepte '-', '.', zéros omis, 12 hex)."""
    if not mac:
        return ""
    m = mac.strip().lower()
    if re.fullmatch(r"[0-9a-f]{12}", m):
        return ":".join(m[i:i + 2] for i in range(0, 12, 2))
    if re.fullmatch(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}", m):
        m = m.replace(".", "")
        return ":".join(m[i:i + 2] for i in range(0, 12, 2))
    parts = re.split(r"[:-]", m)
    if len(parts) != 6:
        return ""
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return ""


def is_useful_mac(mac: str) -> bool:
    return bool(mac) and mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not mac.startswith("01:00:5e") \
        and not mac.startswith("33:33")


def is_random_mac(mac: str) -> bool:
    """Bit « localement administré » : MAC privée/aléatoire (mobiles modernes, VM, conteneurs, BSSID secondaires)."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except Exception:
        return False


def mac_int(mac: str) -> int:
    try:
        return int(mac.replace(":", ""), 16)
    except Exception:
        return -1


def bssid_relation(mac: str, bssid: str) -> Optional[Tuple[float, str]]:
    """Le BSSID d'un AP diffère souvent de sa MAC filaire : +1..+16sur le dernier octet, bit
    « localement administré » posé sur le premier octet (BSSID virtuels multi-SSID), ou un quartet
    différent. Retourne (poids, explication) si les deux adresses appartiennent probablement au même AP."""
    if not mac or not bssid or len(mac) != 17 or len(bssid) != 17:
        return None
    if mac == bssid:
        return 0.97, "BSSID identique à la MAC"
    a, b = mac_int(mac), mac_int(bssid)
    if a < 0 or b < 0:
        return None
    if a >> 8 == b >> 8 and abs((a & 0xFF) - (b & 0xFF)) <= 16:
        return 0.9, f"BSSID {bssid} = MAC {mac} ± {abs((a & 0xFF) - (b & 0xFF))} (dernier octet)"
    if abs(a - b) <= 32:
        return 0.85, f"BSSID {bssid} numériquement voisin de la MAC {mac} (écart {abs(a - b)})"
    m1, b1 = mac.split(":"), bssid.split(":")
    if m1[1:5] == b1[1:5] and (int(m1[0], 16) | 0x02) == (int(b1[0], 16) | 0x02 | (int(m1[0], 16) & 0xF0 ^ int(b1[0], 16) & 0xF0)):
        diff = abs((a & 0xFF) - (b & 0xFF))
        if diff <= 32:
            return 0.8, f"BSSID {bssid} dérivé de la MAC {mac} (bit localement administré / octet de tête)"
    if mac[3:14] == bssid[3:14]:
        return 0.7, f"BSSID {bssid} et MAC {mac} partagent les octets 2 à 5"
    if mac[:14] == bssid[:14]:
        return 0.75, f"BSSID {bssid} et MAC {mac} partagent les 5 premiers octets"
    return None


def normtext(s: str) -> str:
    s = unicodedata.normalize("NFKD", s or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]", "", s)


def run_cmd(args: List[str], timeout: float = 5.0) -> str:
    """Exécute une commande système et retourne stdout ('' en cas d'échec)."""
    if not shutil.which(args[0]) and not os.path.exists(args[0]):
        return ""
    try:
        kw: Dict[str, Any] = {}
        if IS_WIN:
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", **kw)
        return r.stdout or ""
    except Exception:
        return ""


def is_private_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not a.is_loopback
    except ValueError:
        return False


RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def is_rfc1918(x: Any) -> bool:
    """Vrai uniquement pour une IPv4 ou un réseau IPv4 entièrement inclus dans 10/8, 172.16/12 ou 192.168/16.
    Garde-fou des sondes de découverte de réseaux : aucune adresse publique n'est jamais ciblée."""
    try:
        if isinstance(x, (ipaddress.IPv4Network, ipaddress.IPv4Address)):
            obj = x
        else:
            s = str(x).strip()
            obj = ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_address(s)
    except ValueError:
        return False
    if isinstance(obj, ipaddress.IPv4Address):
        return any(obj in n for n in RFC1918)
    if isinstance(obj, ipaddress.IPv4Network):
        return any(obj.subnet_of(n) for n in RFC1918)
    return False


def in_net(ip: str, net: Any) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)
    except ValueError:
        return False


def _iface_socket(src_ip: Optional[str], ttl: int = 2, port: int = 0, broadcast: bool = False) -> socket.socket:
    """Socket UDP liée à une interface (par son IP) pour émettre multicast/broadcast par cette interface."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    if broadcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if src_ip:
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src_ip))
        except OSError:
            pass
        s.bind((src_ip, port))
    else:
        s.bind(("", port))
    return s


def _recv_loop(socks: List[socket.socket], duration: float, handler: Any) -> None:
    """Boucle de réception commune : appelle handler(data, src_ip, sock) jusqu'à expiration."""
    end = time.time() + duration
    for sk in socks:
        sk.settimeout(0.15)
    while time.time() < end:
        for sk in socks:
            try:
                data, addr = sk.recvfrom(65535)
            except socket.timeout:
                continue
            except Exception:
                continue
            try:
                handler(data, addr[0], sk)
            except Exception:
                continue
