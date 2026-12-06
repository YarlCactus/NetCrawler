"""Collecteurs Android (Python embarqué par Chaquopy, via l'API Java du téléphone).

Android interdit aux applications la lecture de /proc/net/arp (Android 10+), les sockets netlink (`ip`) et les
sockets brutes : l'inventaire passe donc par java.net.NetworkInterface, ConnectivityManager et WifiManager.
Chaque fonction renvoie le même format que son équivalent de system.py, et une valeur vide en cas d'échec.
"""
from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Any, Dict, List, Optional

from ..utils import norm_mac

_lock: Any = None  # MulticastLock maintenu pendant toute la vie de l'application
# Interfaces des données mobiles et NAT64 : réseau de l'opérateur, hors du réseau local
CELLULAR = ("rmnet", "ccmni", "seth", "v4-", "clat", "dummy", "ims", "wwan")


def _java() -> Any:
    from java import cast, jclass  # type: ignore  # fourni par Chaquopy
    return cast, jclass


def context() -> Any:
    """Contexte Android de l'application (Activity Briefcase, sinon Application Chaquopy)."""
    cast, jclass = _java()
    try:
        act = jclass("org.beeware.android.MainActivity").singletonThis
        if act is not None:
            return act
    except Exception:
        pass
    plat = jclass("com.chaquo.python.Python").getPlatform()
    return cast(jclass("com.chaquo.python.android.AndroidPlatform"), plat).getApplication()


def _service(name: str, cls: str) -> Any:
    cast, jclass = _java()
    ctx = context()
    svc = ctx.getApplicationContext().getSystemService(getattr(jclass("android.content.Context"), name))
    return cast(jclass(cls), svc) if svc is not None else None


def _wifi() -> Any:
    return _service("WIFI_SERVICE", "android.net.wifi.WifiManager")


def _int_ip(v: int) -> str:
    """Les entiers IPv4 de DhcpInfo sont en ordre petit-boutiste."""
    return socket.inet_ntoa(struct.pack("<I", v & 0xFFFFFFFF)) if v else ""


def device_name() -> str:
    try:
        _, jclass = _java()
        b = jclass("android.os.Build")
        man, model = str(b.MANUFACTURER or ""), str(b.MODEL or "")
        return model if model.lower().startswith(man.lower()) else f"{man.capitalize()} {model}".strip()
    except Exception:
        return "Android"


def android_version() -> str:
    try:
        _, jclass = _java()
        v = jclass("android.os.Build$VERSION")
        return f"Android {v.RELEASE} (API {v.SDK_INT})"
    except Exception:
        return "Android"


def acquire_multicast() -> bool:
    """Sans MulticastLock, le Wi-Fi d'Android filtre le multicast : mDNS et SSDP ne recevraient rien."""
    global _lock
    if _lock is not None:
        return True
    try:
        wm = _wifi()
        _lock = wm.createMulticastLock("netcrawler")
        _lock.setReferenceCounted(False)
        _lock.acquire()
        return True
    except Exception:
        _lock = None
        return False


def collect_interfaces() -> List[Dict[str, Any]]:
    _, jclass = _java()
    res: List[Dict[str, Any]] = []
    NI = jclass("java.net.NetworkInterface")
    en = NI.getNetworkInterfaces()
    while en is not None and en.hasMoreElements():
        ni = en.nextElement()
        name = str(ni.getName())
        it: Dict[str, Any] = {"name": name, "desc": str(ni.getDisplayName() or ""), "up": bool(ni.isUp()),
                              "speed": 0, "mtu": 0, "ipv4": [], "ipv6": [], "mac": ""}
        try:
            it["mtu"] = int(ni.getMTU())
        except Exception:
            pass
        try:
            hw = ni.getHardwareAddress()  # masquée (null) depuis Android 11
            if hw is not None:
                it["mac"] = norm_mac(":".join(f"{b & 0xFF:02x}" for b in hw))
        except Exception:
            pass
        for ia in ni.getInterfaceAddresses().toArray():
            a = ia.getAddress()
            if a is None:
                continue
            host = str(a.getHostAddress()).split("%")[0]
            if ":" in host:
                it["ipv6"].append(host)
            else:
                pl = int(ia.getNetworkPrefixLength())
                pl = pl if 0 < pl <= 32 else 24
                it["ipv4"].append({"addr": host,
                                   "netmask": str(ipaddress.ip_network(f"{host}/{pl}", strict=False).netmask)})
        n = name.lower()
        if ni.isLoopback() or n.startswith("lo"):
            it["kind"] = "loopback"
        elif n.startswith(("wlan", "swlan", "ap", "p2p")):
            it["kind"] = "wifi"
        elif n.startswith(CELLULAR):
            continue  # données mobiles (réseau de l'opérateur), NAT64 : hors du réseau local, ignorées
        elif n.startswith(("tun", "ipsec", "ppp")):
            it["kind"] = "virtual"  # VPN : jamais balayé par défaut
        elif n.startswith(("eth", "usb", "rndis")):
            it["kind"] = "ethernet"
        elif n.startswith(("bt", "bnep")):
            it["kind"] = "bluetooth"
        else:
            it["kind"] = "virtual"
        if it["kind"] != "loopback":
            it["ipv4"] = [x for x in it["ipv4"] if not x["addr"].startswith("127.")]
        res.append(it)
    return res


def collect_routes() -> Dict[str, Any]:
    """Routes de chaque réseau actif, écrites au format `ip route` de Linux."""
    gws: List[Dict[str, str]] = []
    lines: List[str] = []
    try:
        cm = _service("CONNECTIVITY_SERVICE", "android.net.ConnectivityManager")
        active = cm.getActiveNetwork()
        nets = [active] + [n for n in cm.getAllNetworks() if active is None or not n.equals(active)]
        for net in nets:
            if net is None:
                continue
            lp = cm.getLinkProperties(net)
            if lp is None:
                continue
            ifn = str(lp.getInterfaceName() or "")
            if ifn.startswith(CELLULAR):
                continue
            for r in lp.getRoutes().toArray():
                dest = str(r.getDestination())
                if ":" in dest:
                    continue
                gw = r.getGateway()
                gws_ip = str(gw.getHostAddress()) if gw is not None else ""
                has_gw = gws_ip and gws_ip not in ("0.0.0.0", "::")
                if dest == "0.0.0.0/0":
                    if has_gw:
                        lines.append(f"default via {gws_ip} dev {ifn}")
                        gws.append({"gateway": gws_ip, "iface": ifn})
                else:
                    lines.append(f"{dest} via {gws_ip} dev {ifn}" if has_gw else f"{dest} dev {ifn}")
    except Exception as e:
        lines.append(f"# routes indisponibles : {e}")
    gw = gws[0] if gws else {}
    return {"gateway": gw.get("gateway"), "gateway_iface": gw.get("iface"), "gateways": gws, "table": lines[:80]}


def primary_ip() -> str:
    """IPv4 du réseau actif (Wi-Fi en général). La méthode du PC (connect UDP vers 10.255.255.255) échoue sur
    Android : le routage par réseau refuse une destination hors des routes connues."""
    try:
        cm = _service("CONNECTIVITY_SERVICE", "android.net.ConnectivityManager")
        lp = cm.getLinkProperties(cm.getActiveNetwork())
        for la in lp.getLinkAddresses().toArray():
            host = str(la.getAddress().getHostAddress())
            if "." in host and not host.startswith("127."):
                return host
    except Exception:
        pass
    for it in collect_interfaces():
        if it.get("kind") == "wifi" and it.get("up"):
            for a in it.get("ipv4", []):
                return a["addr"]
    return "127.0.0.1"


def _freq_channel(f: int) -> str:
    if 2412 <= f <= 2472:
        return str((f - 2407) // 5)
    if f == 2484:
        return "14"
    if 5000 <= f <= 5900:
        return str((f - 5000) // 5)
    if 5925 <= f <= 7125:
        return str((f - 5950) // 5)
    return ""


def collect_wifi_info(ifname: str) -> Dict[str, Any]:
    try:
        wi = _wifi().getConnectionInfo()
    except Exception as e:
        return {"note": f"Wi-Fi illisible : {e}"}
    if wi is None:
        return {}
    info: Dict[str, Any] = {"tool": "WifiManager"}
    ssid = str(wi.getSSID() or "").strip('"')
    bssid = norm_mac(str(wi.getBSSID() or ""))
    if ssid and ssid != "<unknown ssid>":
        info["ssid"] = ssid
    if bssid and bssid != "02:00:00:00:00:00":
        info["bssid"] = bssid
    else:
        info["note"] = "SSID/BSSID masqués : autorisez la localisation (et activez-la) pour NetCrawler"
    rssi = int(wi.getRssi())
    if rssi > -127:
        info["signal"] = f"{rssi} dBm"
    f = int(wi.getFrequency())
    if f > 0:
        info["freq"] = f"{f} MHz"
        info["channel"] = _freq_channel(f)
    sp = int(wi.getLinkSpeed())
    if sp > 0:
        info["tx_bitrate"] = f"{sp} Mbit/s"
    return info


def scan_wifi_neighbors(ifname: str) -> List[Dict[str, Any]]:
    """Derniers résultats de scan connus du système (le déclenchement d'un scan est limité par Android)."""
    res: List[Dict[str, Any]] = []
    try:
        for r in _wifi().getScanResults().toArray():
            b = norm_mac(str(r.BSSID or ""))
            if b:
                res.append({"bssid": b, "ssid": str(r.SSID or ""), "signal": f"{int(r.level)} dBm",
                            "freq": f"{int(r.frequency)} MHz", "channel": _freq_channel(int(r.frequency))})
    except Exception:
        pass
    return res


def read_dhcp_leases(ifaces: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    try:
        d = _wifi().getDhcpInfo()
    except Exception:
        return {}
    if d is None or not d.ipAddress:
        return {}
    wifi_if = next((i["name"] for i in ifaces if i.get("kind") == "wifi" and i.get("ipv4")), "wlan0")
    dns = ", ".join(x for x in (_int_ip(d.dns1), _int_ip(d.dns2)) if x)
    return {wifi_if: {"server_id": _int_ip(d.serverAddress), "router": _int_ip(d.gateway), "dns": dns,
                      "domain": "", "lease_time": str(d.leaseDuration or ""), "vendor_class": "",
                      "source": "Android DhcpInfo"}}


def request_location_note() -> Optional[str]:
    """Message à afficher si l'autorisation de localisation manque (SSID/BSSID et voisins Wi-Fi masqués)."""
    try:
        _, jclass = _java()
        pm = jclass("android.content.pm.PackageManager")
        ok = context().checkSelfPermission("android.permission.ACCESS_FINE_LOCATION") == pm.PERMISSION_GRANTED
        return None if ok else "Localisation refusée : SSID, BSSID et réseaux Wi-Fi voisins seront masqués"
    except Exception:
        return None
