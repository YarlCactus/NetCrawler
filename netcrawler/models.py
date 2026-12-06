"""Configuration et modèle de données (appareils, liaisons, topologie)."""
from __future__ import annotations

import collections
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .utils import norm_mac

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
    scan_virtual: bool = False
    # Découverte des autres réseaux privés (RFC 1918 uniquement)
    net_discovery: bool = True
    trace_hops: int = 4
    sweep_remote: bool = False
    trace_public: bool = False  # ancien traceroute vers 1.1.1.1 (désactivé : on ne sonde que du privé)
    # Analyse IA (voir netcrawler.ai) : fournisseur, modèle, clé, URL, lancement automatique en fin de scan
    ai_provider: str = "auto"
    ai_model: str = ""
    ai_key: str = ""
    ai_url: str = ""
    ai_auto: bool = True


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
    ai: Dict[str, Any] = field(default_factory=dict)  # verdict de l'analyse IA (voir netcrawler.ai)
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
            "synthetic": self.synthetic, "ai": _jsonable(self.ai),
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
        self.ai: Dict[str, Any] = {"state": "idle"}  # état de l'analyse IA (conservé entre les scans)

    def set_ai(self, **kw: Any) -> None:
        with self.lock:
            self.ai.update(kw)
            self.version += 1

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
                    "ai": _jsonable(self.ai),
                    "devices": [d.to_dict() for d in self.devices.values()],
                    "links": [l.to_dict() for l in self.links.values()], "log": list(self.log)[-60:]}
