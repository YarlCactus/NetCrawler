"""Base OUI embarquée (constructeurs par préfixe MAC)."""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .utils import is_random_mac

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
