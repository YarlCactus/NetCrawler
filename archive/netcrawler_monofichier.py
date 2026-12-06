#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetCrawler : cartographie de sous-réseaux, inférence de topologie et carte interactive.
=========================================================================================

Application mono-fichier : collecte réseau multi-interfaces, moteur de déduction explicable
(rôles, équipements de niveau 2, points d'accès, types de liaisons avec score de confiance
et preuves) et interface web locale (carte animée sur canvas, fiches détaillées).

Nouveautés de la version 2
--------------------------
- Balayage de TOUTES les interfaces actives (Ethernet, Wi-Fi, Bluetooth PAN, VPN...).
- DHCP : lecture des baux système + DHCPDISCOVER actif (sans REQUEST : aucune adresse prise).
  Les serveurs DHCP, relais et options (43, 60, 138...) servent d'indices de rôle.
- SNMP : v1/v2c (GETBULK), découverte SNMPv3 sans identifiants (engineID -> constructeur, MAC),
  MIB ENTITY (modèle, série, firmware), IF-MIB (MAC radio = BSSID), BRIDGE/Q-BRIDGE (FDB),
  LLDP, CDP, IEEE 802.11 (SSID), MikroTik / Ubiquiti (clients Wi-Fi), Printer-MIB, HOST-RESOURCES.
- Découverte : mDNS (multicast + unicast direct), SSDP/UPnP, WS-Discovery (Windows, imprimantes,
  caméras ONVIF), LLMNR, NetBIOS, Ubiquiti Discovery, MikroTik MNDP, LLDP/CDP/STP passifs,
  lldpd local, empreinte HTTP/TLS, traceroute (double NAT), Bluetooth LE et classique.
- Wi-Fi : BSSID via iw / nmcli / iwconfig / netsh / airport / ipconfig getsummary / wdutil,
  liste des BSSID voisins, rapprochement BSSID <-> MAC d'AP (variantes de MAC radio).

Dépendances
-----------
Obligatoire : Python 3.9+ (bibliothèque standard uniquement).
Optionnelles (chaque absence est gérée par un repli) :
  - fastapi + uvicorn : serveur web moderne (sinon : http.server de la stdlib)
  - psutil            : inventaire détaillé des interfaces (sinon : ip / ifconfig / ipconfig)
  - scapy             : ARP actif et écoute LLDP/CDP/STP (root/admin ; Npcap sous Windows)
  - bleak             : découverte Bluetooth Low Energy

    pip install fastapi uvicorn psutil scapy bleak

Avertissement légal : ne scannez que des réseaux qui vous appartiennent ou pour
lesquels vous disposez d'une autorisation explicite.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import concurrent.futures
import glob
import ipaddress
import json
import math
import os
import platform
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.request
import webbrowser
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

# --------------------------------------------------------------------------------------
# Dépendances optionnelles (fallback gracieux)
# --------------------------------------------------------------------------------------
try:
    import psutil  # type: ignore
    HAS_PSUTIL = True
except Exception:
    HAS_PSUTIL = False

try:
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import ARP, Ether, srp, sniff, conf as scapy_conf  # type: ignore
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

try:
    from bleak import BleakScanner  # type: ignore
    HAS_BLEAK = True
except Exception:
    HAS_BLEAK = False

try:
    from fastapi import FastAPI, Request  # type: ignore
    from fastapi.responses import HTMLResponse, JSONResponse  # type: ignore
    import uvicorn  # type: ignore
    HAS_FASTAPI = True
except Exception:
    HAS_FASTAPI = False

OS = platform.system().lower()  # 'linux', 'darwin', 'windows'
IS_WIN = OS == "windows"


# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------
@dataclass
class Config:
    subnet: Optional[str] = None
    port: int = 8765
    host: str = "127.0.0.1"
    open_browser: bool = True
    snmp_communities: List[str] = field(default_factory=lambda: ["public"])
    safe_mode: bool = False
    demo: bool = False
    tcp_ports: List[int] = field(default_factory=lambda: [
        22, 23, 53, 80, 81, 443, 445, 554, 631, 1400, 1883, 3389, 5000, 5001, 7547, 8008, 8009, 8080, 8291,
        8443, 8728, 8880, 9100, 62078])
    ping_timeout_ms: int = 900
    rtt_samples: int = 5
    max_hosts: int = 1024
    ble: bool = True
    ble_timeout: float = 6.0
    oui_file: Optional[str] = None
    all_ifaces: bool = True
    dhcp: bool = True
    passive_l2: float = 8.0
    traceroute: bool = True
    autoscan: bool = True


# --------------------------------------------------------------------------------------
# Modèle de données
# --------------------------------------------------------------------------------------
@dataclass
class Evidence:
    """Une preuve élémentaire : source, explication lisible et poids (0..1)."""
    source: str
    detail: str
    weight: float

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "detail": self.detail, "weight": round(self.weight, 2)}


def noisy_or(evs: List[Evidence]) -> float:
    """Combinaison probabiliste de preuves indépendantes : 1 - Π(1 - w)."""
    p = 1.0
    for e in evs:
        p *= (1.0 - max(0.0, min(0.99, e.weight)))
    return 1.0 - p


@dataclass
class Device:
    id: str
    ip: str = ""
    mac: str = ""
    ipv6: List[str] = field(default_factory=list)
    hostname: str = ""
    names: Dict[str, str] = field(default_factory=dict)
    vendor: str = ""
    vendor_cat: str = ""
    model: str = ""
    serial: str = ""
    firmware: str = ""
    os_guess: str = ""
    role: str = "host"
    role_conf: float = 0.35
    role_evidence: List[Evidence] = field(default_factory=list)
    alive: bool = False
    rtts: List[float] = field(default_factory=list)
    ttl: Optional[int] = None
    ports: Dict[int, str] = field(default_factory=dict)
    services: List[str] = field(default_factory=list)
    sources: Set[str] = field(default_factory=set)
    snmp: Dict[str, Any] = field(default_factory=dict)
    mdns: Dict[str, Any] = field(default_factory=dict)
    ssdp: Dict[str, Any] = field(default_factory=dict)
    netbios: Dict[str, Any] = field(default_factory=dict)
    wsd: Dict[str, Any] = field(default_factory=dict)
    llmnr: Dict[str, Any] = field(default_factory=dict)
    dhcp: Dict[str, Any] = field(default_factory=dict)
    disco: Dict[str, Any] = field(default_factory=dict)
    http: Dict[str, Any] = field(default_factory=dict)
    ble: Dict[str, Any] = field(default_factory=dict)
    bt: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)
    is_local: bool = False
    is_gateway: bool = False
    iface: str = ""
    ifaces_seen: Set[str] = field(default_factory=set)
    extra_macs: Set[str] = field(default_factory=set)
    random_mac: bool = False
    synthetic: bool = False
    first_seen: float = field(default_factory=time.time)

    def rtt_stats(self) -> Tuple[Optional[float], Optional[float]]:
        """Moyenne et gigue (moyenne des écarts successifs) des RTT mesurés."""
        if not self.rtts:
            return None, None
        avg = sum(self.rtts) / len(self.rtts)
        if len(self.rtts) < 2:
            return avg, None
        jit = sum(abs(a - b) for a, b in zip(self.rtts, self.rtts[1:])) / (len(self.rtts) - 1)
        return avg, jit

    def all_macs(self) -> Set[str]:
        return ({self.mac} if self.mac else set()) | set(self.extra_macs)

    def label(self) -> str:
        return self.hostname or self.names.get("ble", "") or self.names.get("bt", "") or \
            (f"{self.vendor} {self.model}".strip() if self.model else self.vendor) or self.ip or self.mac or self.id

    def to_dict(self) -> Dict[str, Any]:
        avg, jit = self.rtt_stats()
        return {
            "id": self.id, "ip": self.ip, "mac": self.mac, "extra_macs": sorted(self.extra_macs), "ipv6": self.ipv6,
            "hostname": self.hostname, "label": self.label(), "names": self.names, "vendor": self.vendor,
            "vendor_cat": self.vendor_cat, "model": self.model, "serial": self.serial, "firmware": self.firmware,
            "os_guess": self.os_guess, "role": self.role, "role_conf": round(self.role_conf, 2),
            "role_evidence": [e.to_dict() for e in self.role_evidence], "alive": self.alive,
            "rtt_avg": None if avg is None else round(avg, 2), "jitter": None if jit is None else round(jit, 2),
            "rtts": [round(r, 2) for r in self.rtts], "ttl": self.ttl,
            "ports": {str(k): v for k, v in sorted(self.ports.items())}, "services": sorted(set(self.services)),
            "sources": sorted(self.sources), "snmp": _jsonable(self.snmp), "mdns": _jsonable(self.mdns),
            "ssdp": _jsonable(self.ssdp), "netbios": _jsonable(self.netbios), "wsd": _jsonable(self.wsd),
            "llmnr": _jsonable(self.llmnr), "dhcp": _jsonable(self.dhcp), "disco": _jsonable(self.disco),
            "http": _jsonable(self.http), "ble": _jsonable(self.ble), "bt": _jsonable(self.bt),
            "raw": _jsonable(self.raw), "is_local": self.is_local, "is_gateway": self.is_gateway,
            "iface": self.iface, "ifaces_seen": sorted(self.ifaces_seen), "random_mac": self.random_mac,
            "synthetic": self.synthetic,
        }


@dataclass
class Link:
    a: str
    b: str
    kind: str                     # ethernet | wifi | bluetooth | routed | virtual | unknown
    status: str                   # confirmed | deduced
    confidence: float
    evidence: List[Evidence] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return "|".join(sorted((self.a, self.b)))

    def explanation(self) -> str:
        top = sorted(self.evidence, key=lambda e: -e.weight)[:3]
        st = "confirmée" if self.status == "confirmed" else "déduite"
        return f"{KIND_LABELS.get(self.kind, self.kind)} ({st}, {round(self.confidence * 100)} %) : " + \
            "; ".join(e.detail for e in top)

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "a": self.a, "b": self.b, "kind": self.kind, "status": self.status,
                "confidence": round(self.confidence, 2), "evidence": [e.to_dict() for e in self.evidence],
                "explanation": self.explanation(), "meta": _jsonable(self.meta)}


KIND_LABELS = {"ethernet": "Ethernet", "wifi": "Wi-Fi", "bluetooth": "Bluetooth", "routed": "Routée / Passerelle",
               "virtual": "Virtuelle / Tunnel", "unknown": "Inconnue / Déduite"}


def _jsonable(o: Any) -> Any:
    """Convertit récursivement en structure sérialisable JSON."""
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple, set)):
        return [_jsonable(v) for v in o]
    if isinstance(o, bytes):
        return o.hex(":")
    if isinstance(o, float) and (math.isnan(o) or math.isinf(o)):
        return None
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)


class Topology:
    """État partagé (thread-safe) entre le scanner et le serveur web."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.devices: Dict[str, Device] = {}
        self.links: Dict[str, Link] = {}
        self.context: Dict[str, Any] = {}
        self.version = 0
        self.log: collections.deque = collections.deque(maxlen=400)
        self.scan: Dict[str, Any] = {"running": False, "phase": "En attente", "progress": 0.0, "cidr": "",
                                     "started": None, "finished": None, "error": None}

    def add_log(self, msg: str) -> None:
        with self.lock:
            self.log.append({"t": time.time(), "msg": msg})
            self.version += 1

    def set_scan(self, **kw: Any) -> None:
        with self.lock:
            self.scan.update(kw)
            self.version += 1

    def get_ip(self, ip: str) -> Device:
        """Retourne (ou crée) l'appareil identifié par son IP. À appeler sous verrou."""
        did = f"ip:{ip}"
        if did not in self.devices:
            self.devices[did] = Device(id=did, ip=ip)
        return self.devices[did]

    def find_mac(self, mac: str) -> Optional[Device]:
        mac = norm_mac(mac)
        if not mac:
            return None
        for d in self.devices.values():
            if d.mac == mac or mac in d.extra_macs:
                return d
        return None

    def reset(self) -> None:
        with self.lock:
            self.devices.clear()
            self.links.clear()
            self.context.clear()
            self.version += 1

    def snapshot(self) -> Dict[str, Any]:
        with self.lock:
            return {"version": self.version, "scan": dict(self.scan), "context": _jsonable(self.context),
                    "devices": [d.to_dict() for d in self.devices.values()],
                    "links": [l.to_dict() for l in self.links.values()], "log": list(self.log)[-60:]}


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


# --------------------------------------------------------------------------------------
# Base OUI embarquée (indicative, extensible via --oui-file "AA:BB:CC,Constructeur")
# --------------------------------------------------------------------------------------
_OUI_RAW: Dict[str, Tuple[str, List[str]]] = {
    "sbc": ("Raspberry Pi", ["b8:27:eb", "dc:a6:32", "e4:5f:01", "d8:3a:dd", "28:cd:c1", "2c:cf:67"]),
    "iot": ("Espressif", ["24:0a:c4", "30:ae:a4", "84:cc:a8", "a4:cf:12", "24:6f:28", "3c:71:bf", "8c:aa:b5",
                          "ec:fa:bc", "c4:5b:be", "48:3f:da", "10:52:1c", "7c:9e:bd", "cc:50:e3", "5c:cf:7f",
                          "60:01:94", "18:fe:34", "08:3a:f2", "34:94:54", "e8:db:84"]),
    "iot:tuya": ("Tuya", ["d8:1f:12", "10:d5:61", "50:8a:06", "68:57:2d"]),
    "net:ubnt": ("Ubiquiti", ["00:15:6d", "00:27:22", "04:18:d6", "24:a4:3c", "44:d9:e7", "68:72:51", "78:8a:20",
                              "80:2a:a8", "b4:fb:e4", "dc:9f:db", "f0:9f:c2", "fc:ec:da", "74:83:c2", "e0:63:da",
                              "18:e8:29", "24:5a:4c", "70:a7:41", "60:22:32", "d0:21:f9", "ac:8b:a9", "9c:05:d6",
                              "f4:92:bf", "e4:38:83", "28:70:4e", "6c:63:f8"]),
    "net:cisco": ("Cisco", ["00:00:0c", "00:01:42", "00:1a:a1", "00:1b:54", "00:26:0b", "70:db:98", "f8:7b:20"]),
    "net:meraki": ("Cisco Meraki", ["00:18:0a", "88:15:44", "e0:55:3d", "0c:8d:db", "ac:17:c8"]),
    "net:tplink": ("TP-Link", ["50:c7:bf", "14:cc:20", "60:e3:27", "a0:f3:c1", "c0:4a:00", "ec:08:6b", "f4:f2:6d",
                               "98:da:c4", "30:b5:c2", "10:fe:ed", "5c:a6:e6", "b0:95:75", "3c:84:6a", "54:af:97",
                               "e8:48:b8", "b0:4e:26", "1c:3b:f3", "9c:a2:f4", "a8:42:a1", "78:8c:b5"]),
    "net:netgear": ("Netgear", ["00:09:5b", "00:14:6c", "20:4e:7f", "a0:40:a0", "c0:3f:0e", "28:c6:8e", "9c:3d:cf",
                                "e0:91:f5", "3c:37:86", "94:a6:7e", "b0:39:56", "c4:04:15"]),
    "net:mikrotik": ("MikroTik", ["00:0c:42", "4c:5e:0c", "6c:3b:6b", "b8:69:f4", "cc:2d:e0", "d4:ca:6d",
                                  "e4:8d:8c", "48:8f:5a", "2c:c8:1b", "18:fd:74", "dc:2c:6e", "64:d1:54"]),
    "net:aruba": ("Aruba (HPE)", ["00:0b:86", "24:de:c6", "94:b4:0f", "6c:f3:7f", "20:4c:03", "d0:15:a6"]),
    "net:juniper": ("Juniper", ["00:05:85", "28:8a:1c", "f4:cc:55"]),
    "net:zyxel": ("Zyxel", ["00:13:49", "00:a0:c5", "5c:f4:ab", "bc:99:11", "fc:22:f4"]),
    "net:dlink": ("D-Link", ["00:05:5d", "1c:7e:e5", "c4:a8:1d", "28:10:7b", "b0:c5:54", "f0:b4:d2"]),
    "net:asus": ("ASUS", ["04:d9:f5", "2c:fd:a1", "50:46:5d", "ac:9e:17", "f8:32:e4", "1c:87:2c", "08:60:6e",
                          "24:4b:fe", "c8:7f:54"]),
    "net:linksys": ("Linksys", ["00:14:bf", "c0:56:27", "58:6d:8f", "e8:9f:80", "14:91:82"]),
    "net:eero": ("eero (Amazon)", ["f8:bb:bf", "50:27:a9", "c0:36:53", "64:97:14"]),
    "net:fortinet": ("Fortinet", ["00:09:0f", "08:5b:0e", "70:4c:a5", "90:6c:ac"]),
    "net:ruckus": ("Ruckus", ["00:24:82", "2c:e6:cc", "58:b6:33", "c4:01:7c", "ec:58:ea"]),
    "net:engenius": ("EnGenius", ["00:02:6f", "88:dc:96"]),
    "net:freebox": ("Freebox (Iliad)", ["00:07:cb", "00:24:d4", "14:0c:76", "68:a3:78", "f4:ca:e5", "e4:9e:12",
                                        "8c:97:ea"]),
    "net:sagemcom": ("Sagemcom (Livebox/Bbox)", ["00:1f:95", "34:8a:ae", "7c:03:d8", "44:e9:dd", "30:7c:b2",
                                                 "a0:1b:29", "e8:ad:a6", "f8:08:4f", "00:37:b7"]),
    "net:avm": ("AVM (FRITZ!Box)", ["00:04:0e", "3c:a6:2f", "5c:49:79", "c8:0e:14", "2c:91:ab", "e0:28:6d",
                                    "38:10:d5", "98:9b:cb"]),
    "net:huawei": ("Huawei", ["00:e0:fc", "28:6e:d4", "48:46:fb", "70:72:3c", "e0:24:7f", "ac:e2:15"]),
    "net:arcadyan": ("Arcadyan (box opérateur)", ["00:12:bf", "1c:c6:3c", "4c:09:d4", "88:03:55", "d0:05:2a"]),
    "net:technicolor": ("Technicolor / Vantiva", ["00:14:7f", "a4:91:b1", "d4:35:1d", "f8:35:dd"]),
    "nas:synology": ("Synology", ["00:11:32", "90:09:d0"]),
    "nas:qnap": ("QNAP", ["24:5e:be", "00:08:9b"]),
    "pc:intel": ("Intel", ["00:1b:21", "00:13:e8", "00:1f:3b", "7c:7a:91", "a4:34:d9", "3c:a9:f4", "f8:94:c2",
                           "8c:8d:28", "70:9c:d1", "48:51:c5", "a0:a8:cd"]),
    "pc:realtek": ("Realtek", ["00:e0:4c", "52:54:ab"]),
    "pc:dell": ("Dell", ["00:14:22", "18:03:73", "f8:b1:56", "b8:ca:3a", "d4:81:d7", "f4:8e:38"]),
    "pc:lenovo": ("Lenovo", ["54:ee:75", "8c:16:45", "e8:6a:64", "98:fa:9b"]),
    "pc:hpinc": ("HP Inc. (PC)", ["9c:b6:54", "34:64:a9", "c8:d9:d2"]),
    "pc:microsoft": ("Microsoft (Surface/Xbox)", ["28:18:78", "c8:3f:26", "7c:1e:52", "98:5f:d3"]),
    "apple": ("Apple", ["00:1b:63", "00:25:00", "28:cf:e9", "3c:07:54", "40:6c:8f", "60:fb:42", "7c:d1:c3",
                        "88:66:5a", "a4:5e:60", "ac:bc:32", "b8:e8:56", "d0:23:db", "f0:18:98", "f4:5c:89",
                        "8c:85:90", "dc:a9:04", "14:7d:da", "f0:99:bf", "a8:51:ab", "3c:22:fb", "bc:d0:74"]),
    "mobile:samsung": ("Samsung", ["00:16:32", "5c:0a:5b", "8c:77:12", "bc:20:a4", "f0:25:b7", "00:12:fb",
                                   "84:25:19", "e8:50:8b"]),
    "mobile:xiaomi": ("Xiaomi", ["28:6c:07", "64:09:80", "78:11:dc", "7c:49:eb", "f8:a4:5f", "50:ec:50"]),
    "mobile:oneplus": ("OnePlus/OPPO", ["94:65:2d", "c0:ee:fb", "ac:5f:ea"]),
    "media:google": ("Google", ["3c:5a:b4", "54:60:09", "f4:f5:d8", "f4:f5:e8", "48:d6:d5", "1c:f2:9a", "d8:6c:63"]),
    "iot:amazon": ("Amazon", ["44:65:0d", "68:37:e9", "74:c2:46", "f0:27:2d", "fc:65:de", "0c:47:c9", "08:a6:bc"]),
    "media:sonos": ("Sonos", ["00:0e:58", "5c:aa:fd", "94:9f:3e", "78:28:ca", "b8:e9:37", "48:a6:b8"]),
    "media:roku": ("Roku", ["b0:a7:37", "cc:6d:a0", "d8:31:34"]),
    "media:lg": ("LG Electronics", ["a8:23:fe", "58:fd:b1", "c8:08:e9"]),
    "media:sony": ("Sony", ["fc:f1:52", "00:1d:ba", "70:9e:29"]),
    "iot:signify": ("Philips Hue (Signify)", ["00:17:88", "ec:b5:fa"]),
    "iot:shelly": ("Shelly (Allterco)", ["c8:c9:a3", "e8:68:e7"]),
    "printer:hp": ("HP", ["00:1e:0b", "3c:d9:2b", "9c:8e:99", "00:21:5a", "a0:d3:c1", "68:b5:99"]),
    "printer:brother": ("Brother", ["00:80:77", "30:05:5c", "00:1b:a9"]),
    "printer:epson": ("Epson", ["00:26:ab", "64:eb:8c", "38:1a:52"]),
    "printer:canon": ("Canon", ["00:1e:8f", "f4:81:39", "2c:9e:fc"]),
    "camera:hikvision": ("Hikvision", ["44:19:b6", "c0:56:e3", "28:57:be", "bc:ad:28"]),
    "camera:dahua": ("Dahua", ["3c:ef:8c", "90:02:a9", "e0:50:8b"]),
    "camera:reolink": ("Reolink", ["ec:71:db"]),
    "console:nintendo": ("Nintendo", ["00:09:bf", "98:b6:e9", "04:03:d6"]),
    "console:sony": ("Sony Interactive (PlayStation)", ["00:d9:d1", "bc:60:a7", "f8:46:1c"]),
    "virtual:vmware": ("VMware", ["00:50:56", "00:0c:29", "00:05:69"]),
    "virtual:vbox": ("VirtualBox", ["08:00:27", "0a:00:27"]),
    "virtual:hyperv": ("Microsoft Hyper-V", ["00:15:5d"]),
    "virtual:qemu": ("QEMU/KVM", ["52:54:00"]),
    "virtual:proxmox": ("Proxmox", ["bc:24:11"]),
}

# Constructeurs dont les produits sont majoritairement des points d'accès / systèmes maillés
AP_VENDORS = ("ubiquiti", "meraki", "aruba", "ruckus", "engenius", "eero", "tp-link", "netgear", "asus", "linksys",
              "zyxel", "mikrotik", "google", "huawei", "avm")


class OUIDatabase:
    def __init__(self, extra_file: Optional[str] = None) -> None:
        self.db: Dict[str, Tuple[str, str]] = {}
        for key, (vendor, prefixes) in _OUI_RAW.items():
            cat = key.split(":")[0]
            for p in prefixes:
                self.db[p] = (vendor, cat)
        if extra_file and os.path.exists(extra_file):
            self._load(extra_file)

    def _load(self, path: str) -> None:
        """Format accepté : 'AA:BB:CC,Vendeur[,catégorie]' ou lignes '(hex)' du fichier IEEE oui.txt."""
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"\s*([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s*(?:\(hex\)|,)\s*([^,]+),?(.*)",
                             line)
                if m:
                    p = ":".join(x.lower() for x in m.group(1, 2, 3))
                    self.db.setdefault(p, (m.group(4).strip(), (m.group(5) or "").strip() or "unknown"))

    def lookup(self, mac: str) -> Tuple[str, str]:
        if not mac:
            return "", ""
        if mac.startswith("02:42"):
            return "Docker (virtuel)", "virtual"
        if mac[:8] in self.db:
            return self.db[mac[:8]]
        if is_random_mac(mac):
            # BSSID secondaire d'un AP : OUI réel avec le bit 0x02 posé
            alt = f"{int(mac[:2], 16) & 0xFD:02x}{mac[2:8]}"
            if alt in self.db and self.db[alt][1] == "net":
                return self.db[alt][0] + " (adresse dérivée)", "net"
            return "MAC privée (aléatoire)", "random"
        return "", ""


OUI = OUIDatabase()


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
            w.write(f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: NetMapPro/2\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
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

# ===================== FIN DE LA PARTIE 1/3 — la suite (SNMP, Bluetooth, moteur d'inférence) est ajoutée ci-dessous =====================
# ===================== PARTIE 2/4 — à coller juste après la ligne « FIN DE LA PARTIE 1/3 » =====================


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
       "ubntStaMac": "1.3.6.1.4.1.41112.1.4.7.1.1"}
LLDP_CAPS = ((0x40, "repeater"), (0x20, "bridge"), (0x10, "wlan-ap"), (0x08, "router"), (0x04, "phone"), (0x01, "station"))
RADIO_IF_RE = re.compile(r"^(wlan|ath|wifi|wl\d|rai?\d|apcli|radio|wlan-)|802\.11|wireless|wi-?fi|ssid", re.I)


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


# --------------------------------------------------------------------------------------
# Collecteurs Bluetooth : LE (bleak) et classique (outils système)
# --------------------------------------------------------------------------------------
BLE_COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0157: "Huami/Xiaomi",
                 0x0059: "Nordic", 0x02E5: "Espressif", 0x0087: "Garmin", 0x038F: "Xiaomi", 0x0171: "Amazon",
                 0x012D: "Sony", 0x00D2: "Bose", 0x0310: "SGL Italia", 0x05A7: "Sonos", 0x0499: "Ruuvi"}


async def collect_ble(timeout: float) -> List[Dict[str, Any]]:
    if not HAS_BLEAK:
        return []
    out: List[Dict[str, Any]] = []
    try:
        found = await BleakScanner.discover(timeout=timeout, return_adv=True)
        for addr, (dev, adv) in found.items():
            comp = [BLE_COMPANIES.get(k, f"0x{k:04X}") for k in (adv.manufacturer_data or {}).keys()]
            out.append({"address": addr, "name": adv.local_name or dev.name or "", "rssi": adv.rssi,
                        "services": list(adv.service_uuids or [])[:8], "manufacturer": comp,
                        "tx_power": adv.tx_power})
    except TypeError:
        devs = await BleakScanner.discover(timeout=timeout)
        out = [{"address": d.address, "name": d.name or "", "rssi": getattr(d, "rssi", None), "services": [],
                "manufacturer": []} for d in devs]
    return out


def collect_bt_classic() -> List[Dict[str, Any]]:
    """Appareils Bluetooth classiques appairés/connectés : bluetoothctl (Linux), system_profiler (macOS),
    PnP PowerShell (Windows). Aucune inquisition radio active : lecture de l'état du système."""
    res: Dict[str, Dict[str, Any]] = {}
    if OS == "linux" and shutil.which("bluetoothctl"):
        for line in run_cmd(["bluetoothctl", "devices"], 6).splitlines():
            m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)", line.strip())
            if not m:
                continue
            addr = m.group(1).upper()
            out = run_cmd(["bluetoothctl", "info", addr], 4)

            def g(k: str) -> str:
                mm = re.search(rf"{k}:\s*(.+)", out)
                return mm.group(1).strip() if mm else ""
            res[addr] = {"address": addr, "name": m.group(2).strip(), "connected": g("Connected") == "yes",
                         "paired": g("Paired") == "yes", "type": g("Icon"), "source": "bluetoothctl"}
    elif OS == "darwin":
        out = run_cmd(["system_profiler", "SPBluetoothDataType", "-json"], 25)
        try:
            for blk in json.loads(out).get("SPBluetoothDataType", []):
                for key, connected in (("device_connected", True), ("device_not_connected", False)):
                    for entry in blk.get(key, []) or []:
                        for name, d in entry.items():
                            addr = str(d.get("device_address", "")).upper().replace("-", ":")
                            if addr:
                                res[addr] = {"address": addr, "name": name, "connected": connected, "paired": True,
                                             "type": d.get("device_minorType", ""), "source": "system_profiler"}
        except Exception:
            pass
    elif IS_WIN:
        ps = ("Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
              "Select-Object FriendlyName,Status,InstanceId | ConvertTo-Json -Compress")
        out = run_cmd(["powershell", "-NoProfile", "-Command", ps], 25)
        try:
            items = json.loads(out) if out.strip() else []
            for it in ([items] if isinstance(items, dict) else items):
                m = re.search(r"DEV_([0-9A-F]{12})", str(it.get("InstanceId", "")), re.I)
                if m:
                    h = m.group(1).upper()
                    addr = ":".join(h[i:i + 2] for i in range(0, 12, 2))
                    res[addr] = {"address": addr, "name": it.get("FriendlyName", ""), "connected": it.get("Status") == "OK",
                                 "paired": True, "type": "", "source": "PnP Windows"}
        except Exception:
            pass
    return list(res.values())


# --------------------------------------------------------------------------------------
# Moteur d'inférence explicable
# --------------------------------------------------------------------------------------
# Clés de contexte utilisées (renseignées par l'orchestrateur de scan) :
#   interfaces, gateway, gateways [{gateway, iface}], local_ip, local_ips, local_iface, local_kind,
#   wifi (interface principale), wifi_by_iface {iface: info}, wifi_neighbors {iface: [..]},
#   nets (scannable_networks), network, dhcp {leases, discover}, l2_neighbors [..], traceroute [..]
INFRA_ROLES = {"gateway", "router", "switch", "switch_presumed", "ap"}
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
            d.role_evidence = [Evidence("Local", "Machine exécutant NetMap Pro (interfaces locales)", 1.0)]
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
            if d.id in assigned or d.is_gateway or d.is_local:
                continue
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


ENGINE = InferenceEngine()

# ===================== FIN DE LA PARTIE 2/4 — suite : orchestrateur de scan multi-interfaces + mode démo =====================
# ===================== PARTIE 3/4 — à coller juste après la ligne « FIN DE LA PARTIE 2/4 » =====================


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
        try:
            await self._run(cidr)
            t.set_scan(running=False, progress=100.0, phase="Terminé", finished=time.time())
            t.add_log(f"Scan terminé : {len(t.devices)} nœuds, {len(t.links)} liaisons")
        except asyncio.CancelledError:
            t.set_scan(running=False, phase="Annulé", finished=time.time())
            t.add_log("Scan annulé par l'utilisateur")
        except Exception as e:  # erreur inattendue : on l'expose dans l'UI
            t.set_scan(running=False, phase="Erreur", error=str(e), finished=time.time())
            t.add_log(f"Erreur : {e!r}")
        finally:
            ENGINE.infer(t)

    def phase(self, name: str, progress: float) -> None:
        self.topo.set_scan(phase=name, progress=progress)
        self.topo.add_log(name)

    # ---- Outils ---------------------------------------------------------------------------
    async def _th(self, fn: Any, *args: Any) -> Any:
        """Exécute une fonction bloquante dans le pool dédié (évite de saturer l'exécuteur par défaut)."""
        return await asyncio.get_running_loop().run_in_executor(self.pool, lambda: fn(*args))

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
        if cfg.traceroute:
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
        merge_arp(await asyncio.to_thread(read_arp_table), "arp")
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


# --------------------------------------------------------------------------------------
# Mode démonstration : données simulées passant par le même moteur d'inférence
# Scénario : box Freebox (DHCP désactivé) + Pi-hole serveur DHCP/DNS, switch managé,
# AP UniFi (cette machine y est associée), répéteur TP-Link en MAC-NAT avec 2 clients,
# AP en mode pont sans IP (BSSID voisin du même SSID), Bluetooth LE et classique.
# --------------------------------------------------------------------------------------
class DemoScanManager(ScanManager):
    async def _run(self, cidr: Optional[str]) -> None:
        t = self.topo
        t.reset()
        ap_mac, gw_mac, sw_mac = "78:8a:20:3c:00:03", "f4:ca:e5:12:34:56", "28:c6:8e:aa:00:02"
        rep_mac, me_mac = "b0:4e:26:aa:bb:01", "8c:85:90:11:22:42"
        iphone, laptop = "7a:1f:2e:3d:4c:5b", "a4:34:d9:12:34:56"
        stable = lambda base: [round(base + random.uniform(-0.25, 0.25), 2) for _ in range(6)]
        jittery = lambda: [round(random.uniform(3, 18), 2) for _ in range(6)]
        self.phase("[Démo] Contexte local simulé : interfaces, Wi-Fi, DHCP", 3)
        nets = [{"iface": "en0", "kind": "wifi", "ip": "192.168.1.42", "mac": me_mac, "network": "192.168.1.0/24",
                 "limited": False, "primary": True},
                {"iface": "wg0", "kind": "virtual", "ip": "10.8.0.2", "mac": "", "network": "10.8.0.0/24",
                 "limited": False, "primary": False}]
        wifi = {"ssid": "Maison", "bssid": "78:8a:20:3c:00:04", "signal": "-52 dBm", "channel": "36 (5 GHz)", "tool": "démo"}
        with t.lock:
            t.context.update({
                "platform": "Simulation", "demo": True, "local_ip": "192.168.1.42", "local_ips": ["10.8.0.2", "192.168.1.42"],
                "local_iface": "en0", "local_kind": "wifi", "gateway": "192.168.1.1", "gateway_iface": "en0",
                "gateways": [{"gateway": "192.168.1.1", "iface": "en0"}],
                "network": "192.168.1.0/24", "target": "192.168.1.0/24", "nets": nets, "targets": nets[:1],
                "wifi": wifi, "wifi_by_iface": {"en0": wifi},
                "wifi_neighbors": {"en0": [
                    {"bssid": "78:8a:20:3c:00:04", "ssid": "Maison", "signal": "-52 dBm", "channel": "36"},
                    {"bssid": "78:8a:20:3c:00:05", "ssid": "Maison", "signal": "-49 dBm", "channel": "6"},
                    {"bssid": "b0:4e:26:aa:bb:02", "ssid": "Maison", "signal": "-71 dBm", "channel": "1"},
                    {"bssid": "9c:a2:f4:5e:6f:71", "ssid": "Maison", "signal": "-78 dBm", "channel": "149"},
                    {"bssid": "ac:84:c6:00:11:22", "ssid": "Voisin-5G", "signal": "-85 dBm", "channel": "44"}]},
                "dhcp": {"leases": {"en0": {"server_id": "192.168.1.12", "router": "192.168.1.1", "dns": "192.168.1.12",
                                            "domain": "lan", "lease_time": "86400", "source": "démo"}},
                         "discover": {"en0": {"offers": [{"src_ip": "192.168.1.12", "server_id": "192.168.1.12",
                                                          "yiaddr": "192.168.1.42", "giaddr": "0.0.0.0",
                                                          "options": {"msg_type": "OFFER", "router": ["192.168.1.1"],
                                                                      "dns": ["192.168.1.12"], "lease_time": 86400,
                                                                      "domain": "lan"}}], "error": None}}},
                "l2_neighbors": [], "traceroute": ["192.168.1.1", "78.194.34.1", "*"],
                "privileges": {"level": "démo", "admin": False, "active_arp": False, "methods": ["Données simulées"],
                               "safe_mode": False, "scapy": HAS_SCAPY, "bleak": HAS_BLEAK, "psutil": HAS_PSUTIL,
                               "fastapi": HAS_FASTAPI},
                "interfaces": [
                    {"name": "en0", "kind": "wifi", "up": True, "mac": me_mac, "desc": "Wi-Fi",
                     "ipv4": [{"addr": "192.168.1.42", "netmask": "255.255.255.0"}], "ipv6": ["fe80::1c2:3ff:fe4a:42"]},
                    {"name": "en5", "kind": "ethernet", "up": False, "mac": "a0:ce:c8:00:11:42", "desc": "USB 10/100/1000 LAN",
                     "ipv4": [], "ipv6": []},
                    {"name": "wg0", "kind": "virtual", "up": True, "mac": "",
                     "ipv4": [{"addr": "10.8.0.2", "netmask": "255.255.255.0"}], "ipv6": []}],
                "routes": ["default via 192.168.1.1 dev en0", "10.8.0.0/24 dev wg0", "192.168.1.0/24 dev en0"]})
            me = t.get_ip("192.168.1.42")
            me.is_local, me.alive, me.mac, me.iface = True, True, me_mac, "en0"
            me.names["dns"] = "macbook-lea"
            me.ifaces_seen.update({"en0", "wg0"})
            me.sources.add("local")
        t.set_scan(cidr="192.168.1.0/24")
        ENGINE.infer(t)

        hosts = [
            # ip, mac, noms, rtts, ttl, ports, services mDNS, ssdp
            ("192.168.1.1", gw_mac, {"dns": "freebox.lan"}, stable(2.3), 64, {53: "", 80: "nginx", 443: "TLS", 7547: ""}, [],
             {"st": ["urn:schemas-upnp-org:device:InternetGatewayDevice:1"], "friendlyName": "Freebox Server",
              "manufacturer": "Freebox SAS", "modelName": "Freebox Server Pop"}),
            ("192.168.1.2", sw_mac, {}, stable(2.5), 255, {80: "", 443: "TLS"}, [], {}),
            ("192.168.1.3", ap_mac, {"dns": "ap-etage"}, stable(2.4), 64, {22: "SSH-2.0-dropbear", 443: "TLS"}, [], {}),
            ("192.168.1.10", "00:11:32:0a:0b:0c", {"mdns": "nas-maison.local"}, stable(2.4), 64,
             {22: "SSH-2.0-OpenSSH_8.2", 80: "nginx", 443: "TLS", 445: "", 5000: "nginx"},
             ["_smb._tcp.local", "_http._tcp.local", "_adisk._tcp.local"], {}),
            ("192.168.1.11", "3c:a9:f4:11:22:33", {"netbios": "BUREAU-PC"}, stable(2.6), 128, {445: "", 3389: ""}, [], {}),
            ("192.168.1.12", "dc:a6:32:44:55:66", {"dns": "pihole.lan"}, stable(2.3), 64,
             {22: "SSH-2.0-OpenSSH_9.2p1 Debian", 53: "", 80: "lighttpd"}, [], {}),
            ("192.168.1.20", "3c:d9:2b:77:88:99", {"mdns": "HP-LaserJet.local"}, stable(2.7), 64,
             {80: "HP HTTP Server", 631: "", 9100: ""}, ["_ipp._tcp.local", "_printer._tcp.local"], {}),
            ("192.168.1.21", "5c:aa:fd:01:02:03", {"mdns": "Sonos-Salon.local"}, stable(2.6), 64, {1400: "Linux UPnP/1.0 Sonos"},
             ["_sonos._tcp.local", "_spotify-connect._tcp.local"], {"st": ["urn:schemas-upnp-org:device:MediaRenderer:1"]}),
            ("192.168.1.30", iphone, {"mdns": "iPhone-de-Lea.local"}, jittery(), 64, {62078: ""},
             ["_companion-link._tcp.local"], {}),
            ("192.168.1.31", "24:0a:c4:9a:8b:7c", {"mdns": "shelly-salon.local"}, jittery(), 64, {80: ""}, ["_http._tcp.local"], {}),
            ("192.168.1.32", "f4:f5:d8:ab:cd:ef", {"mdns": "Chromecast-Salon.local"}, jittery(), 64, {8008: "", 8009: ""},
             ["_googlecast._tcp.local"], {}),
            ("192.168.1.33", laptop, {"netbios": "PORTABLE-LEA"}, jittery(), 128, {445: ""}, [], {}),
            ("192.168.1.34", "78:11:dc:56:78:9a", {"dns": "roborock-vacuum"}, jittery(), 64, {}, [], {}),
            ("192.168.1.40", "44:19:b6:01:02:03", {"dns": "camera-entree"}, stable(2.5), 64, {80: "", 554: ""}, [], {}),
            ("192.168.1.50", rep_mac, {"dns": "repeteur-garage"}, jittery(), 64, {80: "TP-LINK HTTPD"}, [], {}),
            ("192.168.1.51", rep_mac, {"mdns": "Echo-Garage.local"}, jittery(), 64, {}, ["_amzn-wplay._tcp.local"], {}),
            ("192.168.1.52", rep_mac, {"mdns": "esp-arrosage.local"}, jittery(), 64, {80: ""}, ["_esphomelib._tcp.local"], {}),
        ]
        extras: Dict[str, Dict[str, Any]] = {
            "192.168.1.1": {"http": {"80": {"status": 200, "title": "Freebox OS", "server": "nginx",
                                            "hints": [{"pattern": "freebox", "vendor": "Free", "role": "gateway"}]}}},
            "192.168.1.3": {"disco": {"protocol": "ubnt", "mac": ap_mac, "hostname": "ap-etage", "model": "U6-Lite",
                                      "platform": "UAL6", "firmware": "6.6.77", "essid": "Maison",
                                      "macs": [ap_mac], "ips": ["192.168.1.3"], "uptime_s": 1209600}},
            "192.168.1.12": {"http": {"80": {"status": 200, "title": "Pi-hole Admin Console", "server": "lighttpd",
                                             "hints": [{"pattern": "pi-?hole", "vendor": "Pi-hole", "role": "server"}]}},
                             "dhcp": {"lease_for": ["en0"], "offers": [{"iface": "en0", "offered_ip": "192.168.1.42",
                                                                        "router": ["192.168.1.1"], "dns": ["192.168.1.12"]}]}},
            "192.168.1.20": {"wsd": {"types": ["PrintDeviceType", "Device"], "xaddrs": ["http://192.168.1.20:3911/"]}},
            "192.168.1.33": {"wsd": {"types": ["Computer", "Device"]}, "llmnr": {"name": "PORTABLE-LEA"}},
            "192.168.1.40": {"wsd": {"types": ["NetworkVideoTransmitter", "Device"], "onvif_hardware": "DS-2CD2143G2-I",
                                     "onvif_name": "Camera Entree"}},
            "192.168.1.50": {"http": {"80": {"status": 200, "title": "TP-Link Range Extender RE450",
                                             "server": "TP-LINK HTTPD",
                                             "hints": [{"pattern": "omada|tp-?link|deco", "vendor": "TP-Link", "role": "ap"}]}}},
        }

        self.phase("[Démo] Table ARP et balayage ICMP", 15)
        for i, (ip, mac, names, rtts, ttl, ports, svcs, ssdp) in enumerate(hosts):
            await asyncio.sleep(0.3)
            with t.lock:
                d = t.get_ip(ip)
                d.mac, d.alive, d.ttl, d.rtts = mac, True, ttl, rtts
                d.sources.update({"arp", "icmp"})
                d.ifaces_seen.add("en0")
                d.is_gateway = ip == "192.168.1.1"
                if d.is_gateway:
                    d.raw["ndp_router"] = True
                    d.ipv6 = ["fe80::f6ca:e5ff:fe12:3456"]
            t.set_scan(progress=15 + 30 * (i + 1) / len(hosts))
            ENGINE.infer(t)

        self.phase("[Démo] DHCP : un seul serveur (Pi-hole 192.168.1.12), la box n'en est pas un", 48)
        await asyncio.sleep(0.5)
        ENGINE.infer(t)

        self.phase("[Démo] Noms, mDNS, SSDP, WS-Discovery, Ubiquiti Discovery, ports et HTTP", 55)
        for ip, mac, names, rtts, ttl, ports, svcs, ssdp in hosts:
            await asyncio.sleep(0.1)
            with t.lock:
                d = t.get_ip(ip)
                d.names.update(names)
                d.ports = dict(ports)
                d.services = list(svcs)
                d.ssdp = dict(ssdp)
                if svcs:
                    d.mdns = {"service_types": svcs}
                    d.sources.add("mdns")
                if ssdp:
                    d.sources.add("ssdp")
                if "netbios" in names:
                    d.netbios = {"name": names["netbios"], "group": "WORKGROUP", "mac": mac, "suffixes": ["00", "20"],
                                 "file_server": True, "domain_controller": False}
                for key, val in extras.get(ip, {}).items():
                    setattr(d, key, val)
                    d.sources.add({"disco": "ubnt"}.get(key, key))
            ENGINE.infer(t)

        self.phase("[Démo] SNMP : switch managé (ENTITY, FDB, LLDP) et AP UniFi (SSID, clients Wi-Fi)", 75)
        await asyncio.sleep(0.8)
        port8 = [ap_mac, me_mac, iphone, "24:0a:c4:9a:8b:7c", "f4:f5:d8:ab:cd:ef", laptop, rep_mac, "78:11:dc:56:78:9a"]
        fdb = {gw_mac: 1, "00:11:32:0a:0b:0c": 2, "3c:a9:f4:11:22:33": 3, "dc:a6:32:44:55:66": 4,
               "44:19:b6:01:02:03": 5, "3c:d9:2b:77:88:99": 6, "5c:aa:fd:01:02:03": 6, **{m: 8 for m in port8}}
        with t.lock:
            sw = t.get_ip("192.168.1.2")
            sw.snmp = {"community": "public", "version": "v2c", "sysDescr": "GS110TP Smart Managed Pro Switch",
                       "sysName": "sw-salon", "sysObjectID": "1.3.6.1.4.1.4526.100.4.18", "enterprise": 4526,
                       "enterprise_name": "Netgear", "enterprise_cat": "net", "sysServices": 2, "layers": ["liaison (pont)"],
                       "ipForwarding": 2, "bridgePorts": 10, "bridge_mac": sw_mac, "fdb": fdb,
                       "entity": {"descr": "GS110TPv3", "model": "GS110TPv3", "serial": "4TT1234567", "sw_rev": "V7.0.0.22",
                                  "mfg": "NETGEAR"},
                       "ifDescr": {str(i): f"g{i}" for i in range(1, 11)},
                       "bridge_port_ifindex": {str(i): str(i) for i in range(1, 11)},
                       "lldp": [{"local_port": "8", "sysName": "ap-etage", "chassis_id": ap_mac, "caps": ["bridge", "wlan-ap"]}],
                       "cdp": [], "arp": {}}
            sw.names["snmp"] = "sw-salon"
            sw.sources.add("snmp")
            ap = t.get_ip("192.168.1.3")
            ap.snmp = {"community": "public", "version": "v2c", "sysDescr": "Linux U6-Lite 6.6.77 aarch64",
                       "sysName": "ap-etage", "enterprise": 41112, "enterprise_name": "Ubiquiti", "enterprise_cat": "net",
                       "ipForwarding": 2, "radio_ifaces": ["ra0", "rai0"],
                       "radio_macs": ["78:8a:20:3c:00:04", "78:8a:20:3c:00:05"], "ssids": ["Maison"],
                       "wifi_clients": [iphone, laptop], "wifi_station_count": 6, "fdb": {}, "lldp": [], "cdp": [], "arp": {}}
            ap.sources.add("snmp")
        ENGINE.infer(t)

        self.phase("[Démo] Bluetooth : classique (AirPods connectés) et LE", 90)
        with t.lock:
            bid = "bt:F0:C1:12:34:56:78"
            t.devices[bid] = Device(id=bid, mac="f0:c1:12:34:56:78", alive=True, vendor="Apple", names={"bt": "AirPods Pro"},
                                    sources={"bt"}, bt={"address": "F0:C1:12:34:56:78", "name": "AirPods Pro",
                                                        "connected": True, "paired": True, "type": "Headphones",
                                                        "source": "démo"},
                                    ble={"address": "F0:C1:12:34:56:78", "name": "AirPods Pro", "rssi": -47})
        for addr, name, rssi, manu in [("4C:57:CA:10:20:30", "iPhone de Léa", -58, ["Apple"]),
                                       ("C8:0F:10:AA:BB:CC", "Mi Smart Band 7", -71, ["Huami/Xiaomi"])]:
            await asyncio.sleep(0.4)
            with t.lock:
                bid = f"ble:{addr}"
                t.devices[bid] = Device(id=bid, mac=norm_mac(addr), alive=True, vendor=", ".join(manu),
                                        names={"ble": name}, sources={"ble"},
                                        ble={"address": addr, "name": name, "rssi": rssi, "manufacturer": manu, "services": []})
            ENGINE.infer(t)
        self.phase("[Démo] Inférence finale", 97)
        await asyncio.sleep(0.3)
        ENGINE.infer(t)

# ===================== FIN DE LA PARTIE 3/4 — suite : interface web, serveurs HTTP et point d'entrée CLI =====================
# ===================== PARTIE 4/4 — à coller juste après la ligne « FIN DE LA PARTIE 3/4 » =====================


# --------------------------------------------------------------------------------------
# Interface web (HTML/CSS/JS intégrés, sans CDN : fonctionne hors ligne)
# --------------------------------------------------------------------------------------
INDEX_HTML = r"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetMap Pro 2</title>
<style>
:root{--bg:#0b0f17;--panel:#111827cc;--line:#1f2937;--txt:#e5e7eb;--mut:#8b98ad;--acc:#22d3ee;--ok:#34d399;--warn:#fbbf24;--bad:#f87171}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--txt);font:14px/1.45 Inter,"Segoe UI",system-ui,sans-serif;overflow:hidden}
header{position:fixed;top:0;left:0;right:0;height:58px;display:flex;align-items:center;gap:12px;padding:0 16px;background:#0d1320ee;border-bottom:1px solid var(--line);backdrop-filter:blur(10px);z-index:5}
.logo{font-weight:700;letter-spacing:.3px;font-size:16px;white-space:nowrap}.logo b{color:var(--acc)}.logo sup{color:var(--mut);font-size:10px}
.badge{padding:3px 9px;border-radius:999px;font-size:12px;border:1px solid var(--line);background:#0f172a;color:var(--mut);white-space:nowrap}
.badge.hi{color:var(--ok);border-color:#065f46}.badge.lo{color:var(--warn);border-color:#78350f}.badge.demo{color:#c4b5fd;border-color:#5b21b6}
input,button{font:inherit;color:var(--txt);background:#0f172a;border:1px solid var(--line);border-radius:8px;padding:7px 10px;outline:none}
input:focus{border-color:var(--acc)}button{cursor:pointer;transition:.15s}button:hover{border-color:var(--acc);color:#fff}
button.pri{background:linear-gradient(135deg,#0891b2,#6366f1);border:0;font-weight:600}button.pri:hover{filter:brightness(1.15)}
.grow{flex:1}.prog{position:fixed;top:58px;left:0;right:0;height:2px;background:#111827;z-index:5}.prog i{display:block;height:100%;width:0;background:linear-gradient(90deg,#22d3ee,#a78bfa);transition:width .4s;box-shadow:0 0 12px #22d3ee}
.live{width:9px;height:9px;border-radius:50%;background:#475569;display:inline-block;margin-right:6px}.live.on{background:var(--ok);animation:pul 1.2s infinite}
@keyframes pul{0%{box-shadow:0 0 0 0 #34d39988}100%{box-shadow:0 0 0 10px #34d39900}}
#phase{max-width:340px;display:inline-block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}
aside{position:fixed;top:60px;left:0;bottom:0;width:290px;padding:14px;overflow:auto;background:var(--panel);border-right:1px solid var(--line);backdrop-filter:blur(8px);z-index:3}
aside h4{margin:16px 0 8px;font-size:11px;text-transform:uppercase;letter-spacing:1.2px;color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:6px}.chip{display:flex;align-items:center;gap:6px;padding:4px 9px;border-radius:999px;border:1px solid var(--line);font-size:12px;cursor:pointer;user-select:none;transition:.15s}
.chip.off{opacity:.35}.chip i{width:9px;height:9px;border-radius:50%;display:inline-block}.chip .n{color:var(--mut)}
.stats{display:grid;grid-template-columns:1fr 1fr 1fr;gap:6px}.stat{background:#0f172a;border:1px solid var(--line);border-radius:10px;padding:8px;text-align:center}.stat b{display:block;font-size:18px}.stat span{font-size:11px;color:var(--mut)}
.log{font:12px ui-monospace,Consolas,monospace;color:var(--mut);max-height:220px;overflow:auto}.log div{padding:2px 0;border-bottom:1px dashed #1f293766}
.attach{background:#0f172a;border:1px solid var(--line);border-radius:10px;padding:8px;font-size:12px;cursor:pointer}.attach:hover{border-color:var(--acc)}
canvas{position:fixed;top:60px;left:290px;right:0;bottom:0;width:calc(100% - 290px);height:calc(100% - 60px);cursor:grab}
#drawer{position:fixed;top:60px;right:0;bottom:0;width:460px;max-width:94vw;background:#0d1320f2;border-left:1px solid var(--line);backdrop-filter:blur(12px);transform:translateX(105%);transition:transform .35s cubic-bezier(.2,.8,.2,1);z-index:6;overflow:auto;padding:18px 18px 40px}
#drawer.open{transform:none}#drawer h2{margin:0 0 4px;font-size:19px;padding-right:30px}#drawer .x{position:absolute;right:14px;top:12px}
.sec{margin-top:16px;border-top:1px solid var(--line);padding-top:12px}.sec h3{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--mut)}
table.kv{width:100%;border-collapse:collapse}table.kv td{padding:3px 0;vertical-align:top;word-break:break-word}table.kv td:first-child{color:var(--mut);width:38%}
.ev{display:flex;gap:8px;align-items:flex-start;margin:6px 0}.ev .bar{flex:0 0 46px;height:6px;border-radius:3px;background:#1f2937;margin-top:7px;overflow:hidden}.ev .bar i{display:block;height:100%;background:var(--acc)}
.ev small{color:var(--mut)}.tag{display:inline-block;padding:1px 7px;margin:2px;border-radius:6px;background:#1e293b;font-size:12px}
.lnk{padding:8px;border:1px solid var(--line);border-radius:9px;margin:6px 0;cursor:pointer;transition:.15s}.lnk:hover{border-color:var(--acc)}
pre{background:#0a0f1a;border:1px solid var(--line);border-radius:8px;padding:8px;font-size:11px;overflow:auto;max-height:240px}
details summary{cursor:pointer;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:1px}
.conf{font-weight:700}.mut{color:var(--mut)}.hint{position:fixed;bottom:10px;right:14px;color:#475569;font-size:12px;z-index:2}
#tip{position:fixed;pointer-events:none;background:#0f172af0;border:1px solid var(--line);padding:6px 9px;border-radius:8px;font-size:12px;opacity:0;transition:opacity .15s;z-index:7}
</style></head><body>
<header>
  <div class="logo">Net<b>Map</b> Pro <sup>2</sup></div>
  <span id="priv" class="badge">…</span><span id="plat" class="badge">…</span>
  <span class="grow"></span>
  <span class="mut"><span id="live" class="live"></span><span id="phase">En attente</span></span>
  <input id="cidr" placeholder="CIDR (auto : toutes interfaces)" size="22">
  <button class="pri" id="bscan">Scanner</button><button id="bcancel">Annuler</button>
  <input id="q" placeholder="Rechercher IP / MAC / nom / modèle  ( / )" size="26">
  <button id="bfit" title="Ajuster (F)">Ajuster</button><button id="bexp" title="Exporter l'état en JSON">Export</button>
</header>
<div class="prog"><i id="pbar"></i></div>
<aside>
  <div class="stats"><div class="stat"><b id="sN">0</b><span>nœuds</span></div><div class="stat"><b id="sI">0</b><span>infra</span></div><div class="stat"><b id="sL">0</b><span>liaisons</span></div></div>
  <h4>Rattachement de cette machine</h4><div id="attach" class="mut" style="font-size:12px">—</div>
  <h4>Types d'appareils</h4><div class="chips" id="fRoles"></div>
  <h4>Types de liaisons</h4><div class="chips" id="fKinds"></div>
  <h4>Statut des liaisons</h4><div class="chips" id="fStatus"></div>
  <h4>Contexte</h4><div id="ctx" class="mut" style="font-size:12px"></div>
  <h4>Journal</h4><div class="log" id="log"></div>
</aside>
<canvas id="cv"></canvas>
<div id="drawer"><button class="x" onclick="closeDrawer()">✕</button><div id="dc"></div></div>
<div id="tip"></div>
<div class="hint">Glisser : déplacer · Molette : zoom · Double-clic : libérer un nœud · Échap : fermer · Pointillés : déduit</div>
<script>
const ROLES={internet:["Internet","#94a3b8","WAN"],gateway:["Passerelle","#f59e0b","GW"],router:["Routeur","#fb923c","R"],switch:["Switch","#22d3ee","SW"],
switch_presumed:["Switch présumé","#0e7490","SW?"],ap:["Point d'accès","#a78bfa","AP"],local:["Cette machine","#34d399","MOI"],host:["Hôte","#60a5fa","PC"],
server:["Serveur","#38bdf8","SRV"],nas:["NAS","#2dd4bf","NAS"],printer:["Imprimante","#e879f9","IMP"],phone:["Mobile","#f472b6","TEL"],
media:["Multimédia","#fb7185","TV"],iot:["IoT","#facc15","IoT"],camera:["Caméra","#f97316","CAM"],ble:["Bluetooth","#3b82f6","BT"],virtual:["Virtuel / VPN","#c084fc","VPN"]};
const KINDS={ethernet:["Ethernet","#22d3ee",.55],wifi:["Wi-Fi","#a78bfa",.35],bluetooth:["Bluetooth","#3b82f6",.3],routed:["Routée / Passerelle","#f59e0b",.6],virtual:["Virtuelle / Tunnel","#f472b6",.45],unknown:["Inconnue / Déduite","#64748b",.25]};
const LEN={ethernet:120,wifi:150,bluetooth:90,routed:170,virtual:110,unknown:160};
const INFRA=['gateway','router','switch','switch_presumed','ap'];
const cv=document.getElementById('cv'),cx=cv.getContext('2d');
let W=0,H=0,DPR=1,view={x:0,y:0,k:1},target=null,alpha=1,version=-1,data=null;
const nodes=new Map();let links=[];const off={roles:new Set(),kinds:new Set(),status:new Set()};
let hover=null,hoverLink=null,selected=null,query='',drag=null,pan=null,down=null;
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
function resize(){DPR=window.devicePixelRatio||1;W=cv.clientWidth;H=cv.clientHeight;cv.width=W*DPR;cv.height=H*DPR;if(!view.init){view={x:W/2,y:H/2,k:1,init:1}}}
window.addEventListener('resize',resize);resize();
const toW=(sx,sy)=>[(sx-view.x)/view.k,(sy-view.y)/view.k];

// ---------- Synchronisation avec le serveur ----------
async function poll(){try{const r=await fetch('/api/state?since='+version);const j=await r.json();if(j.changed!==false)apply(j);}catch(e){}setTimeout(poll,700)}
function apply(s){data=s;version=s.version;const now=performance.now();const seen=new Set();
 for(const d of s.devices){seen.add(d.id);let n=nodes.get(d.id);
  if(!n){const nb=s.links.find(l=>l.a===d.id&&nodes.has(l.b)||l.b===d.id&&nodes.has(l.a));const p=nb?nodes.get(nb.a===d.id?nb.b:nb.a):null;
   n={id:d.id,x:(p?p.x:0)+(Math.random()-.5)*80,y:(p?p.y:0)+(Math.random()-.5)*80,vx:0,vy:0,born:now,pin:false};nodes.set(d.id,n);alpha=Math.max(alpha,.8)}
  n.d=d;n.r=['gateway','internet','switch','ap','router'].includes(d.role)?20:d.role==='local'?18:d.role==='switch_presumed'?16:13}
 for(const id of [...nodes.keys()])if(!seen.has(id)){nodes.delete(id);alpha=Math.max(alpha,.5)}
 const old=new Map(links.map(l=>[l.id,l]));links=s.links.filter(l=>nodes.has(l.a)&&nodes.has(l.b)).map(l=>({...l,born:old.has(l.id)?old.get(l.id).born:now,seed:old.has(l.id)?old.get(l.id).seed:Math.random()}));
 alpha=Math.max(alpha,.3);ui(s);if(selected){if(selected.t==='n'&&nodes.has(selected.id))openNode(selected.id,true);else if(selected.t==='l')openLink(selected.id,true)}}
function ui(s){const c=s.context||{},p=c.privileges||{};const b=$('priv');b.className='badge '+(c.demo?'demo':p.admin?'hi':'lo');
 b.textContent=c.demo?'Mode démo':'Privilèges : '+(p.level||'?')+(p.active_arp?' · ARP actif':'')+(p.safe_mode?' · sûr':'');
 b.title=(p.methods||[]).join('\n');$('plat').textContent=(c.platform||'')+(s.scan.cidr?' · '+s.scan.cidr:'');
 $('phase').textContent=s.scan.phase+(s.scan.running?' ('+Math.round(s.scan.progress)+' %)':'')+(s.scan.error?' : '+s.scan.error:'');$('phase').title=$('phase').textContent;
 $('live').className='live'+(s.scan.running?' on':'');$('pbar').style.width=(s.scan.running?s.scan.progress:100)+'%';$('pbar').style.opacity=s.scan.running?1:.25;
 $('sN').textContent=s.devices.length;$('sI').textContent=s.devices.filter(d=>INFRA.includes(d.role)).length;$('sL').textContent=s.links.length;
 chips('fRoles',ROLES,off.roles,s.devices.map(d=>d.role));chips('fKinds',KINDS,off.kinds,s.links.map(l=>l.kind));
 chips('fStatus',{confirmed:['Confirmée','#34d399'],deduced:['Déduite','#fbbf24']},off.status,s.links.map(l=>l.status));
 // Rattachement de la machine locale
 const me=s.devices.find(d=>d.is_local);let att='—';
 if(me){const ls=s.links.filter(l=>(l.a===me.id||l.b===me.id)&&['wifi','ethernet','bluetooth'].includes(l.kind));
  att=ls.map(l=>{const o=s.devices.find(d=>d.id===(l.a===me.id?l.b:l.a));const K=KINDS[l.kind]||KINDS.unknown;
   return `<div class="attach" onclick="openLink('${esc(l.id)}')"><b style="color:${K[1]}">${K[0]}</b>${l.meta&&l.meta.iface?' ('+esc(l.meta.iface)+')':''} → <b>${esc(o?o.label:'?')}</b><br><span class="mut">${l.status==='confirmed'?'confirmée':'déduite'} · ${Math.round(l.confidence*100)} %${l.meta&&l.meta.bssid?' · BSSID '+esc(l.meta.bssid):''}</span></div>`}).join('')||'<span class="mut">Pas encore déterminé</span>'}
 $('attach').innerHTML=att;
 // Contexte
 const ifs=(c.interfaces||[]).filter(i=>i.up&&i.kind!=='loopback'&&(i.ipv4||[]).length);
 const wb=c.wifi_by_iface||{};const dh=(c.dhcp||{});const srv=new Set();
 Object.values(dh.leases||{}).forEach(x=>x.server_id&&srv.add(x.server_id));Object.values(dh.discover||{}).forEach(r=>((r||{}).offers||[]).forEach(o=>srv.add(o.server_id||o.src_ip)));
 let h=`IP locale : ${esc(c.local_ip)}<br>Passerelle : ${esc(c.gateway||'—')}`;
 h+=ifs.map(i=>{const w=wb[i.name]||{};return `<br><span class="tag">${esc(i.name)} · ${esc(i.kind)} · ${esc(i.ipv4.map(a=>a.addr).join(', '))}</span>`+
  (w.ssid||w.bssid?`<br>&nbsp;&nbsp;Wi-Fi « ${esc(w.ssid||'?')} » ${w.bssid?'BSSID '+esc(w.bssid):'<i>BSSID inconnu</i>'} ${esc(w.signal||'')}`:'')}).join('');
 if(c.targets)h+=`<br>Réseaux balayés : ${esc((c.targets||[]).map(n=>n.network).join(', '))}`;
 if(srv.size)h+=`<br>Serveur(s) DHCP : ${esc([...srv].join(', '))}${srv.size>1?' <b style="color:var(--warn)">(plusieurs !)</b>':''}`;
 if((c.traceroute||[]).length)h+=`<br>Traceroute : ${esc(c.traceroute.join(' → '))}`;
 if((c.l2_neighbors||[]).length)h+=`<br>Voisins L2 : ${esc(c.l2_neighbors.map(n=>(n.protocol||'')+' '+(n.sys_name||n.chassis_id||n.src_mac||'')).join(', '))}`;
 $('ctx').innerHTML=h;
 $('log').innerHTML=(s.log||[]).slice().reverse().map(l=>`<div>${new Date(l.t*1000).toLocaleTimeString()} · ${esc(l.msg)}</div>`).join('')}
function chips(id,defs,set,vals){const cnt={};vals.forEach(v=>cnt[v]=(cnt[v]||0)+1);
 $(id).innerHTML=Object.keys(defs).filter(k=>cnt[k]).map(k=>`<span class="chip ${set.has(k)?'off':''}" data-k="${k}"><i style="background:${defs[k][1]}"></i>${defs[k][0]} <span class="n">${cnt[k]}</span></span>`).join('');
 $(id).querySelectorAll('.chip').forEach(e=>e.onclick=()=>{const k=e.dataset.k;set.has(k)?set.delete(k):set.add(k);e.classList.toggle('off')})}

// ---------- Visibilité / recherche ----------
const nVis=n=>n&&n.d&&!off.roles.has(n.d.role);
const lVis=l=>!off.kinds.has(l.kind)&&!off.status.has(l.status)&&nVis(nodes.get(l.a))&&nVis(nodes.get(l.b));
function match(n){if(!query)return true;const d=n.d;return [d.ip,d.mac,(d.extra_macs||[]).join(' '),d.label,d.hostname,d.vendor,d.model,d.os_guess,(d.ipv6||[]).join(' ')].join(' ').toLowerCase().includes(query)}
function neighbors(id){const s=new Set([id]);for(const l of links)if(lVis(l)){if(l.a===id)s.add(l.b);if(l.b===id)s.add(l.a)}return s}

// ---------- Physique (layout dirigé par forces) ----------
function step(){if(alpha<.004)return;const arr=[...nodes.values()];
 for(let i=0;i<arr.length;i++){const a=arr[i];for(let j=i+1;j<arr.length;j++){const b=arr[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy;if(d2<1){dx=Math.random();dy=Math.random();d2=1}
  if(d2>360000)continue;const f=2600/d2*alpha,d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}}
 for(const l of links){const a=nodes.get(l.a),b=nodes.get(l.b);if(!a||!b)continue;let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||1;
  const f=(d-(LEN[l.kind]||130))/d*.05*alpha;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}
 for(const n of arr){n.vx-=n.x*.003*alpha;n.vy-=n.y*.003*alpha;if(n.pin||drag&&drag.n===n){n.vx=n.vy=0;continue}n.vx*=.62;n.vy*=.62;n.x+=n.vx;n.y+=n.vy}
 alpha*=.985}

// ---------- Rendu ----------
const ease=t=>{t=Math.min(1,Math.max(0,t));const c=1.70158;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)};
function draw(now){step();if(target){view.x+=(target.x-view.x)*.14;view.y+=(target.y-view.y)*.14;view.k+=(target.k-view.k)*.14;if(Math.abs(target.k-view.k)<.002&&Math.abs(target.x-view.x)<.5)target=null}
 cx.setTransform(DPR,0,0,DPR,0,0);cx.clearRect(0,0,W,H);
 cx.save();cx.globalAlpha=.25;cx.fillStyle='#1e293b';const g=40*view.k;if(g>12){for(let x=view.x%g;x<W;x+=g)for(let y=view.y%g;y<H;y+=g)cx.fillRect(x,y,1.2,1.2)}cx.restore();
 cx.setTransform(DPR*view.k,0,0,DPR*view.k,DPR*view.x,DPR*view.y);
 const foc=hover?neighbors(hover.id):null,t=now/1000;
 for(const l of links){if(!lVis(l))continue;const a=nodes.get(l.a),b=nodes.get(l.b),K=KINDS[l.kind]||KINDS.unknown;
  const app=Math.min(1,(now-l.born)/700);let al=(foc?(foc.has(l.a)&&foc.has(l.b)?1:.06):.75)*app;if(query&&!(match(a)||match(b)))al*=.15;
  if(hoverLink===l||selected&&selected.t==='l'&&selected.id===l.id)al=1;
  cx.globalAlpha=al;cx.strokeStyle=K[1];cx.lineWidth=(1+2.2*l.confidence)/Math.sqrt(view.k);
  cx.setLineDash(l.kind==='wifi'?(l.status==='deduced'?[2,7]:[3,4]):(l.status==='deduced'?[6,5]:[]));
  const ex=a.x+(b.x-a.x)*app,ey=a.y+(b.y-a.y)*app;cx.beginPath();cx.moveTo(a.x,a.y);cx.lineTo(ex,ey);cx.stroke();cx.setLineDash([]);
  if(app===1&&al>.3){const np=l.status==='confirmed'?2:1;for(let k=0;k<np;k++){const p=(t*K[2]+l.seed+k/np)%1;const px=a.x+(b.x-a.x)*p,py=a.y+(b.y-a.y)*p;
   cx.beginPath();cx.fillStyle=K[1];cx.shadowColor=K[1];cx.shadowBlur=10;cx.arc(px,py,2.3/Math.sqrt(view.k),0,7);cx.fill();cx.shadowBlur=0}}}
 cx.globalAlpha=1;
 for(const n of nodes.values()){if(!nVis(n))continue;const d=n.d,R=ROLES[d.role]||ROLES.host,s=ease((now-n.born)/650);if(s<=0)continue;
  let al=foc?(foc.has(n.id)?1:.15):1;if(query&&!match(n))al=.12;cx.globalAlpha=al;const r=n.r*s;
  if(['gateway','switch','ap','router','local'].includes(d.role)){cx.beginPath();cx.strokeStyle=R[1];cx.globalAlpha=al*.25;cx.lineWidth=1.5;cx.arc(n.x,n.y,r+6+Math.sin(t*2+n.x)*2,0,7);cx.stroke();cx.globalAlpha=al}
  cx.beginPath();cx.fillStyle='#0b1220';cx.shadowColor=R[1];cx.shadowBlur=hover===n?28:14;cx.arc(n.x,n.y,r,0,7);cx.fill();cx.shadowBlur=0;
  cx.lineWidth=d.synthetic?1.5:2.2;cx.strokeStyle=R[1];if(d.synthetic||d.role==='switch_presumed')cx.setLineDash([4,3]);cx.stroke();cx.setLineDash([]);
  if(selected&&selected.t==='n'&&selected.id===n.id){cx.beginPath();cx.strokeStyle='#fff';cx.lineWidth=1.5;cx.arc(n.x,n.y,r+4+Math.sin(t*4)*1.5,0,7);cx.stroke()}
  if(n.pin){cx.fillStyle='#fff';cx.beginPath();cx.arc(n.x+r*.75,n.y-r*.75,2.5,0,7);cx.fill()}
  cx.fillStyle=R[1];cx.font=`700 ${Math.max(8,r*.62)}px Inter,system-ui,sans-serif`;cx.textAlign='center';cx.textBaseline='middle';cx.fillText(R[2],n.x,n.y+.5);
  if(view.k>.55||hover===n||foc&&foc.has(n.id)){const lb=d.label||'';cx.fillStyle='#cbd5e1';cx.font='12px Inter,system-ui,sans-serif';cx.fillText(lb.length>28?lb.slice(0,27)+'…':lb,n.x,n.y+r+12);
   const sub=d.ip&&lb!==d.ip?d.ip:(d.model&&!lb.includes(d.model)?d.model:'');if(sub){cx.fillStyle='#64748b';cx.font='10px ui-monospace,monospace';cx.fillText(sub,n.x,n.y+r+25)}}}
 cx.globalAlpha=1;requestAnimationFrame(draw)}
requestAnimationFrame(draw);

// ---------- Interactions ----------
function hitNode(wx,wy){let best=null,bd=1e9;for(const n of nodes.values()){if(!nVis(n))continue;const d=Math.hypot(n.x-wx,n.y-wy);if(d<n.r+5&&d<bd){bd=d;best=n}}return best}
function hitLink(wx,wy){const tol=7/view.k;let best=null,bd=tol;for(const l of links){if(!lVis(l))continue;const a=nodes.get(l.a),b=nodes.get(l.b);
 const dx=b.x-a.x,dy=b.y-a.y,L=dx*dx+dy*dy||1;let u=((wx-a.x)*dx+(wy-a.y)*dy)/L;u=Math.max(0,Math.min(1,u));const d=Math.hypot(a.x+u*dx-wx,a.y+u*dy-wy);if(d<bd){bd=d;best=l}}return best}
const pos=e=>{const r=cv.getBoundingClientRect();return [e.clientX-r.left,e.clientY-r.top]};
cv.addEventListener('mousedown',e=>{const [sx,sy]=pos(e),[wx,wy]=toW(sx,sy);down=[sx,sy];target=null;const n=hitNode(wx,wy);
 if(n){drag={n,ox:wx-n.x,oy:wy-n.y,pinBefore:n.pin,moved:false};alpha=Math.max(alpha,.3)}else pan={sx,sy,vx:view.x,vy:view.y};cv.style.cursor='grabbing'});
window.addEventListener('mousemove',e=>{const [sx,sy]=pos(e),[wx,wy]=toW(sx,sy);
 if(drag){if(down&&Math.hypot(sx-down[0],sy-down[1])>=4)drag.moved=true;if(drag.moved){drag.n.x=wx-drag.ox;drag.n.y=wy-drag.oy;drag.n.pin=true;alpha=Math.max(alpha,.25)}return}
 if(pan){view.x=pan.vx+sx-pan.sx;view.y=pan.vy+sy-pan.sy;return}
 if(e.target!==cv){return}hover=hitNode(wx,wy);hoverLink=hover?null:hitLink(wx,wy);cv.style.cursor=hover||hoverLink?'pointer':'grab';
 const tip=$('tip');if(hover||hoverLink){tip.style.opacity=1;tip.style.left=e.clientX+14+'px';tip.style.top=e.clientY+14+'px';
  tip.innerHTML=hover?`<b>${esc(hover.d.label)}</b><br>${esc((ROLES[hover.d.role]||[''])[0])} · ${Math.round(hover.d.role_conf*100)} %${hover.d.model?'<br>'+esc(hover.d.model):''}<br><span class="mut">${esc(hover.d.ip||hover.d.mac)}</span>`
  :`<b>${esc((KINDS[hoverLink.kind]||KINDS.unknown)[0])}</b> · ${hoverLink.status==='confirmed'?'confirmée':'déduite'} · ${Math.round(hoverLink.confidence*100)} %`}else tip.style.opacity=0});
window.addEventListener('mouseup',e=>{const [sx,sy]=pos(e);const click=down&&Math.hypot(sx-down[0],sy-down[1])<4;
 if(click&&e.target===cv){const [wx,wy]=toW(sx,sy);const n=hitNode(wx,wy);if(n){if(drag&&!drag.moved)n.pin=drag.pinBefore;openNode(n.id)}else{const l=hitLink(wx,wy);if(l)openLink(l.id);else closeDrawer()}}
 drag=null;pan=null;down=null;cv.style.cursor='grab'});
cv.addEventListener('dblclick',e=>{const [wx,wy]=toW(...pos(e));const n=hitNode(wx,wy);if(n){n.pin=false;alpha=Math.max(alpha,.4)}});
cv.addEventListener('wheel',e=>{e.preventDefault();target=null;const [sx,sy]=pos(e);const k=Math.min(4,Math.max(.15,view.k*Math.exp(-e.deltaY*.0015)));
 view.x=sx-(sx-view.x)*k/view.k;view.y=sy-(sy-view.y)*k/view.k;view.k=k},{passive:false});
function fit(){const vs=[...nodes.values()].filter(n=>nVis(n)&&(!query||match(n)));if(!vs.length)return;let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;
 for(const n of vs){x0=Math.min(x0,n.x);y0=Math.min(y0,n.y);x1=Math.max(x1,n.x);y1=Math.max(y1,n.y)}
 const k=Math.min(2.2,Math.max(.2,Math.min(W/(x1-x0+220),H/(y1-y0+220))));target={k,x:W/2-(x0+x1)/2*k,y:H/2-(y0+y1)/2*k}}
$('bfit').onclick=fit;
$('bexp').onclick=()=>{if(!data)return;const b=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});const a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download='netmap-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
$('q').addEventListener('input',e=>{query=e.target.value.trim().toLowerCase()});
$('q').addEventListener('keydown',e=>{if(e.key==='Enter'){const n=[...nodes.values()].find(n=>nVis(n)&&match(n));if(n){target={k:1.6,x:W/2-n.x*1.6,y:H/2-n.y*1.6};openNode(n.id)}}});
document.addEventListener('keydown',e=>{if(e.target.tagName==='INPUT')return;if(e.key==='Escape')closeDrawer();if(e.key==='/'){e.preventDefault();$('q').focus()}if(e.key==='f')fit()});
$('bscan').onclick=async()=>{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cidr:$('cidr').value.trim()||null})});const j=await r.json();
 if(!j.ok)alert(j.error);else{nodes.clear();links=[];closeDrawer();version=-1}};
$('bcancel').onclick=()=>fetch('/api/cancel',{method:'POST'});

// ---------- Fiches détaillées ----------
const pct=v=>`<span class="conf" style="color:${v>=.75?'#34d399':v>=.5?'#fbbf24':'#f87171'}">${Math.round(v*100)} %</span>`;
const evs=list=>(list||[]).map(e=>`<div class="ev"><div class="bar"><i style="width:${Math.round(e.weight*100)}%"></i></div><div>${esc(e.detail)}<br><small>${esc(e.source)} · poids ${e.weight}</small></div></div>`).join('')||'<span class="mut">Aucune</span>';
const kv=rows=>'<table class="kv">'+rows.filter(r=>r[1]!==''&&r[1]!=null&&!(Array.isArray(r[1])&&!r[1].length)).map(r=>`<tr><td>${r[0]}</td><td>${r[2]?r[1]:esc(Array.isArray(r[1])?r[1].join(', '):r[1])}</td></tr>`).join('')+'</table>';
const raw=(t,o)=>o&&Object.keys(o).length?`<div class="sec"><details><summary>${t}</summary><pre>${esc(JSON.stringify(o,null,2))}</pre></details></div>`:'';
function openDrawer(html){$('dc').innerHTML=html;$('drawer').classList.add('open')}
function closeDrawer(){$('drawer').classList.remove('open');selected=null}
function openNode(id,refresh){const n=nodes.get(id);if(!n)return;const d=n.d,R=ROLES[d.role]||ROLES.host;selected={t:'n',id};if(refresh&&!$('drawer').classList.contains('open'))return;
 const ls=links.filter(l=>l.a===id||l.b===id);const ctx=data.context||{};const sn=d.snmp||{},ent=sn.entity||{};
 const ifs=d.is_local?(ctx.interfaces||[]).filter(i=>i.up&&i.ipv4&&i.ipv4.length).map(i=>{const w=(ctx.wifi_by_iface||{})[i.name]||{};
  return `<span class="tag">${esc(i.name)} · ${esc(i.kind)} · ${esc(i.ipv4.map(a=>a.addr).join(', '))}${i.mac?' · '+esc(i.mac):''}${w.bssid?' · BSSID '+esc(w.bssid):''}</span>`}).join(''):'';
 const alts=Object.entries((d.raw||{}).role_alternatives||{}).map(([r,p])=>`<span class="tag">${esc((ROLES[r]||[r])[0])} ${Math.round(p*100)} %</span>`).join('');
 const http=Object.entries(d.http||{}).map(([p,h])=>`<div class="lnk" style="cursor:default"><b>port ${esc(p)}</b> ${h.status?'· '+esc(h.status):''} ${h.title?'· « '+esc(h.title)+' »':''}<br><small class="mut">${esc([h.server,(h.cert_names||[]).join(', '),h.auth].filter(Boolean).join(' · '))}</small></div>`).join('');
 openDrawer(`<div class="mut" style="font-size:12px">${esc(R[0])}${d.synthetic?' · nœud déduit (non joignable directement)':''}</div><h2>${esc(d.label)}</h2>
 <div><span class="badge" style="color:${R[1]};border-color:${R[1]}55">${esc(R[0])}</span> confiance ${pct(d.role_conf)} ${d.alive?'<span class="badge hi">actif</span>':''}</div>
 <div class="sec"><h3>Identité</h3>${kv([['IP',d.ip],['MAC',d.mac?d.mac+(d.random_mac?' (aléatoire)':''):''],['Autres MAC',d.extra_macs],['IPv6',d.ipv6],
  ['Constructeur',d.vendor],['Modèle',d.model],['N° de série',d.serial],['Firmware / version',d.firmware],['Système (estimé)',d.os_guess],['Nom d\'hôte',d.hostname],
  ['Noms par source',Object.entries(d.names||{}).filter(([k,v])=>v).map(([k,v])=>`<span class="tag">${esc(k)} : ${esc(v)}</span>`).join(''),1],
  ['Vu sur',d.ifaces_seen],['Sources',d.sources]])}</div>
 <div class="sec"><h3>État et latence</h3>${kv([['RTT moyen',d.rtt_avg!=null?d.rtt_avg+' ms':''],['Gigue',d.jitter!=null?d.jitter+' ms':''],['Échantillons',d.rtts],['TTL',d.ttl],['Interface',d.iface],
  ['Uptime (SNMP)',sn.uptime_s?Math.round(sn.uptime_s/3600)+' h':''],['Emplacement (SNMP)',sn.sysLocation]])}</div>
 ${ifs?`<div class="sec"><h3>Interfaces locales</h3>${ifs}</div>`:''}
 ${d.is_local||d.is_gateway?`<div class="sec"><details><summary>Routes</summary><pre>${esc((ctx.routes||[]).join('\n'))}</pre></details></div>`:''}
 ${(sn.ssids||[]).length||(sn.radio_macs||[]).length?`<div class="sec"><h3>Wi-Fi (SNMP)</h3>${kv([['SSID',sn.ssids],['Radios',sn.radio_ifaces],['MAC radio',sn.radio_macs],['Clients',(sn.wifi_clients||[]).length||sn.wifi_station_count||'']])}</div>`:''}
 <div class="sec"><h3>Ports et services</h3>${Object.entries(d.ports||{}).map(([p,b])=>`<span class="tag">${p}${b?' · '+esc(b):''}</span>`).join('')||'<span class="mut">Aucun port ouvert détecté</span>'}
  ${(d.services||[]).length?'<div style="margin-top:6px">'+d.services.map(s=>`<span class="tag">${esc(s)}</span>`).join('')+'</div>':''}</div>
 ${http?`<div class="sec"><h3>Interfaces web</h3>${http}</div>`:''}
 <div class="sec"><h3>Pourquoi ce rôle ?</h3>${evs(d.role_evidence)}${alts?`<div style="margin-top:8px"><small class="mut">Autres hypothèses :</small> ${alts}</div>`:''}</div>
 <div class="sec"><h3>Liaisons (${ls.length})</h3>${ls.map(l=>{const o=nodes.get(l.a===id?l.b:l.a);const K=KINDS[l.kind]||KINDS.unknown;return `<div class="lnk" onclick="openLink('${esc(l.id)}')">
  <b style="color:${K[1]}">${K[0]}</b> → ${esc(o?o.d.label:'?')} · ${l.status==='confirmed'?'confirmée':'déduite'} · ${pct(l.confidence)}<br><small class="mut">${esc(l.explanation)}</small></div>`}).join('')}</div>
 ${raw('SNMP',d.snmp)}${raw('DHCP',d.dhcp)}${raw('Découverte constructeur (Ubiquiti / MikroTik)',d.disco)}${raw('mDNS',d.mdns)}${raw('SSDP / UPnP',d.ssdp)}
 ${raw('WS-Discovery',d.wsd)}${raw('NetBIOS',d.netbios)}${raw('LLMNR',d.llmnr)}${raw('HTTP / TLS',d.http)}${raw('Bluetooth LE',d.ble)}${raw('Bluetooth classique',d.bt)}${raw('Données brutes',d.raw)}`)}
function openLink(id,refresh){const l=links.find(x=>x.id===id);if(!l)return;selected={t:'l',id};if(refresh&&!$('drawer').classList.contains('open'))return;const K=KINDS[l.kind]||KINDS.unknown,a=nodes.get(l.a),b=nodes.get(l.b);
 if(!a||!b)return;
 openDrawer(`<div class="mut" style="font-size:12px">Liaison</div><h2 style="color:${K[1]}">${K[0]}</h2>
 <div><span class="badge ${l.status==='confirmed'?'hi':'lo'}">${l.status==='confirmed'?'Confirmée':'Déduite'}</span> confiance ${pct(l.confidence)}</div>
 <div class="sec"><h3>Extrémités</h3><div class="lnk" onclick="openNode('${esc(l.a)}')">${esc(a.d.label)} <span class="mut">${esc(a.d.ip)}</span></div><div class="lnk" onclick="openNode('${esc(l.b)}')">${esc(b.d.label)} <span class="mut">${esc(b.d.ip)}</span></div></div>
 <div class="sec"><h3>Explication</h3>${esc(l.explanation)}</div>
 <div class="sec"><h3>Critères (${l.evidence.length})</h3>${evs(l.evidence)}</div>${raw('Métadonnées',l.meta)}`)}
poll();setTimeout(fit,2500);setInterval(()=>{if(data&&data.scan.running)fit()},6000);
</script></body></html>"""


# --------------------------------------------------------------------------------------
# Serveurs HTTP : FastAPI (préféré) ou http.server (repli)
# --------------------------------------------------------------------------------------
def state_payload(topo: Topology, since: Optional[str]) -> Dict[str, Any]:
    try:
        if since is not None and int(since) == topo.version:
            return {"changed": False}
    except ValueError:
        pass
    return topo.snapshot()


def serve_fastapi(topo: Topology, mgr: ScanManager, cfg: Config) -> None:
    app = FastAPI(title="NetMap Pro", docs_url=None, redoc_url=None)

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return INDEX_HTML

    @app.get("/api/state")
    async def state(since: Optional[str] = None) -> JSONResponse:
        return JSONResponse(state_payload(topo, since), headers={"Cache-Control": "no-store"})

    @app.post("/api/scan")
    async def scan(req: Request) -> JSONResponse:
        try:
            body = await req.json()
        except Exception:
            body = {}
        return JSONResponse(mgr.start((body or {}).get("cidr")))

    @app.post("/api/cancel")
    async def cancel() -> JSONResponse:
        return JSONResponse(mgr.cancel())

    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning")


def serve_stdlib(topo: Topology, mgr: ScanManager, cfg: Config) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlparse, parse_qs

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj: Any) -> None:
            self._send(200, json.dumps(obj).encode(), "application/json")

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/":
                self._send(200, INDEX_HTML.encode(), "text/html; charset=utf-8")
            elif u.path == "/api/state":
                self._json(state_payload(topo, parse_qs(u.query).get("since", [None])[0]))
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}
            path = urlparse(self.path).path
            if path == "/api/scan":
                self._json(mgr.start((body or {}).get("cidr")))
            elif path == "/api/cancel":
                self._json(mgr.cancel())
            else:
                self._send(404, b"not found", "text/plain")

    srv = ThreadingHTTPServer((cfg.host, cfg.port), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


# --------------------------------------------------------------------------------------
# Point d'entrée CLI
# --------------------------------------------------------------------------------------
def parse_args() -> Config:
    p = argparse.ArgumentParser(prog="netmap_pro.py", description="NetMap Pro 2 : cartographie réseau explicable "
                                "multi-interfaces (à n'utiliser que sur vos propres réseaux).")
    p.add_argument("--subnet", help="CIDR à scanner (défaut : tous les sous-réseaux des interfaces actives)")
    p.add_argument("--port", type=int, default=8765, help="Port de l'interface web (défaut 8765)")
    p.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut 127.0.0.1, local uniquement)")
    p.add_argument("--no-browser", action="store_true", help="Ne pas ouvrir le navigateur automatiquement")
    p.add_argument("--snmp-community", action="append", help="Communauté SNMP (répétable, défaut : public)")
    p.add_argument("--safe-mode", action="store_true",
                   help="Mode discret : pas d'ARP actif, DHCP actif, écoute L2, BLE ni mDNS unicast; peu de ports ; SNMP système seul")
    p.add_argument("--demo", action="store_true", help="Mode démonstration avec un réseau simulé (AP, répéteur, Pi-hole DHCP...)")
    p.add_argument("--ports", help="Liste de ports TCP, ex. 22,80,443")
    p.add_argument("--no-ble", action="store_true", help="Désactiver la découverte Bluetooth (LE et classique)")
    p.add_argument("--ble-timeout", type=float, default=6.0, help="Durée d'écoute BLE en secondes (défaut 6)")
    p.add_argument("--max-hosts", type=int, default=1024, help="Taille maximale d'un CIDR passé en --subnet (défaut 1024)")
    p.add_argument("--oui-file", help="Fichier OUI additionnel (IEEE oui.txt ou CSV 'AA:BB:CC,Vendeur')")
    p.add_argument("--no-autoscan", action="store_true", help="Ne pas lancer de scan au démarrage")
    p.add_argument("--primary-only", action="store_true", help="Ne balayer que le réseau de l'interface principale")
    p.add_argument("--scan-virtual", action="store_true", help="Balayer aussi les réseaux des interfaces VPN/virtuelles")
    p.add_argument("--no-dhcp", action="store_true", help="Ne pas envoyer de DHCPDISCOVER actif")
    p.add_argument("--passive-l2", type=float, default=8.0, help="Durée d'écoute LLDP/CDP/STP en secondes (0 = désactivé)")
    p.add_argument("--no-traceroute", action="store_true", help="Ne pas lancer de traceroute (détection double NAT)")
    p.add_argument("--rtt-samples", type=int, default=5, help="Nombre de pings par hôte pour la latence/gigue (défaut 5)")
    a = p.parse_args()
    cfg = Config(subnet=a.subnet, port=a.port, host=a.host, open_browser=not a.no_browser,
                 snmp_communities=a.snmp_community or ["public"], safe_mode=a.safe_mode, demo=a.demo,
                 max_hosts=a.max_hosts, ble=not a.no_ble, ble_timeout=a.ble_timeout, oui_file=a.oui_file,
                 all_ifaces=not a.primary_only, dhcp=not a.no_dhcp, passive_l2=max(0.0, a.passive_l2),
                 traceroute=not a.no_traceroute, autoscan=not a.no_autoscan, rtt_samples=max(1, a.rtt_samples))
    if a.ports:
        cfg.tcp_ports = sorted({int(x) for x in a.ports.split(",") if x.strip().isdigit()})
    cfg.scan_virtual = a.scan_virtual  # type: ignore[attr-defined]
    return cfg


def main() -> None:
    global OUI
    cfg = parse_args()
    if cfg.oui_file:
        OUI = OUIDatabase(cfg.oui_file)
    topo = Topology()
    mgr: ScanManager = DemoScanManager(topo, cfg) if cfg.demo else ScanManager(topo, cfg)
    priv = detect_privileges(cfg.safe_mode)
    url = f"http://{'127.0.0.1' if cfg.host in ('0.0.0.0', '::') else cfg.host}:{cfg.port}/"
    print(f"NetMap Pro 2 : {url}")
    print(f"  Mode : {'démonstration' if cfg.demo else 'réel'} | privilèges : {priv['level']} | serveur : "
          f"{'FastAPI/Uvicorn' if HAS_FASTAPI else 'http.server (repli)'}")
    print(f"  Modules : psutil={HAS_PSUTIL} scapy={HAS_SCAPY} bleak={HAS_BLEAK}")
    if not cfg.demo:
        try:
            nets = scannable_networks(collect_interfaces(), primary_ip())
            for n in nets:
                skip = n["kind"] == "virtual" and not getattr(cfg, "scan_virtual", False)
                print(f"  Interface {n['iface']:<14} {n['kind']:<10} {n['network']:<18}"
                      f"{' (principale)' if n['primary'] else ''}{' [ignorée : --scan-virtual]' if skip else ''}")
        except Exception:
            pass
        if not priv["admin"]:
            print("  Sans droits root/admin : ARP actif, DHCPDISCOVER et écoute LLDP/CDP désactivés "
                  "(repli : ping, cache ARP, baux DHCP système).")
    if cfg.autoscan:
        r = mgr.start(cfg.subnet)
        if not r.get("ok"):
            print(f"  Scan non lancé : {r.get('error')}")
    if cfg.open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    try:
        (serve_fastapi if HAS_FASTAPI else serve_stdlib)(topo, mgr, cfg)
    except KeyboardInterrupt:
        pass
    except OSError as e:
        print(f"Impossible d'ouvrir le port {cfg.port} : {e}. Essayez --port 8766.")
        sys.exit(1)


if __name__ == "__main__":
    main()