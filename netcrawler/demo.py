"""Mode démonstration : réseau simulé passant par le même moteur d'inférence."""
from __future__ import annotations

import asyncio
import random
from typing import Any, Dict, Optional

from .deps import HAS_BLEAK, HAS_FASTAPI, HAS_PSUTIL, HAS_SCAPY
from .inference import ENGINE
from .models import Device
from .scanner import ScanManager
from .utils import norm_mac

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

        # Autres réseaux privés : routeur d'atelier (SNMP) avec deux réseaux, dont un menant à un labo
        self.phase("[Démo] Découverte des autres réseaux privés (tables de routage, traceroute RFC 1918)", 87)
        await asyncio.sleep(0.6)
        with t.lock:
            r = t.get_ip("192.168.1.250")
            r.alive, r.mac, r.ttl = True, "4c:5e:0c:20:20:20", 64
            r.rtts = stable(0.9)
            r.names["dns"] = r.hostname = "routeur-atelier.lan"
            r.sources.update({"arp", "icmp", "snmp"})
            r.ports = {22: "SSH-2.0-ROSSSH", 8291: "", 80: "RouterOS"}
            r.snmp = {"community": "public", "version": "v2c", "sysDescr": "RouterOS RB4011iGS+", "sysName": "routeur-atelier",
                      "enterprise": 14988, "enterprise_name": "MikroTik", "enterprise_cat": "net", "ipForwarding": 1,
                      "ip_addrs": [{"ip": "192.168.1.250", "prefix": 24, "network": "192.168.1.0/24"},
                                   {"ip": "10.20.0.1", "prefix": 24, "network": "10.20.0.0/24"},
                                   {"ip": "10.30.0.1", "prefix": 30, "network": "10.30.0.0/30"}],
                      "routes": [{"network": "172.16.50.0/24", "next_hop": "10.30.0.2", "source": "ipCidrRouteTable"},
                                 {"network": "0.0.0.0/0", "next_hop": "192.168.1.1", "source": "ipCidrRouteTable"}],
                      "fdb": {}, "lldp": [], "cdp": [], "arp": {}}
            lab = t.get_ip("10.30.0.2")
            lab.alive, lab.hostname = True, "labo-gw"
            lab.names["dns"] = "labo-gw"
            lab.sources.add("traceroute")
            lab.raw["trace_router"] = {"hop": 2, "towards": ["172.16.50.0/24"]}
            lab.raw["remote_net"] = "10.30.0.0/30"
            for ip, name, ttl in (("10.20.0.15", "imprimante-atelier", 63), ("10.20.0.31", "pc-atelier", 127)):
                h = t.get_ip(ip)
                h.alive, h.hostname, h.ttl = True, name, ttl
                h.names["dns"] = name
                h.rtts = stable(1.4)
                h.sources.add("icmp-distant")
                h.raw["remote_net"] = "10.20.0.0/24"
                if "imprimante" in name:
                    h.ports = {9100: "", 631: "CUPS"}
            r.raw["trace_router"] = {"hop": 1, "towards": ["10.20.0.0/24", "172.16.50.0/24"]}
            t.context["remote_networks"] = [
                {"network": "10.20.0.0/24", "via": "192.168.1.250", "router_ip": "10.20.0.1", "probe": "10.20.0.1",
                 "reachable": True, "hops": 2, "rtt": 1.1, "path": ["192.168.1.250"],
                 "sources": ["DHCP option 121 (routes statiques)", "SNMP : interface 10.20.0.1 de 192.168.1.250",
                             "traceroute : 10.20.0.1 joignable en 2 saut(s)"]},
                {"network": "10.30.0.0/30", "via": "192.168.1.250", "router_ip": "10.30.0.1", "probe": "10.30.0.1",
                 "reachable": True, "hops": 2, "rtt": 1.0, "path": ["192.168.1.250"],
                 "sources": ["SNMP : interface 10.30.0.1 de 192.168.1.250", "traceroute : 10.30.0.1 joignable en 2 saut(s)"]},
                {"network": "172.16.50.0/24", "via": "10.30.0.2", "probe": "172.16.50.1", "next_hop": "10.30.0.2",
                 "reachable": True, "hops": 3, "rtt": 2.3, "path": ["192.168.1.250", "10.30.0.2"],
                 "sources": ["SNMP : table de routage de 192.168.1.250 (via 10.30.0.2)",
                             "traceroute : 172.16.50.1 joignable en 3 saut(s)"]},
                {"network": "192.168.50.0/24", "via": "192.168.1.1", "probe": "192.168.50.1", "reachable": False,
                 "path": ["192.168.1.1"], "sources": ["table de routage locale"]}]
        t.add_log("Réseau privé 10.20.0.0/24 : joignable via 192.168.1.250 · 172.16.50.0/24 : joignable via 10.30.0.2")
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
