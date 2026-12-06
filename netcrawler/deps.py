"""Dépendances optionnelles (repli gracieux) et détection de l'OS.

Chaque symbole optionnel vaut None si le paquet est absent : tester le drapeau HAS_* avant usage.
"""
from __future__ import annotations

import importlib.util
import logging
import platform
import sys
from typing import Any

psutil: Any = None
ARP = Ether = srp = sniff = scapy_conf = None  # type: Any
BleakScanner: Any = None

try:
    import psutil  # type: ignore  # noqa: F811
    HAS_PSUTIL = True
except Exception:
    HAS_PSUTIL = False

try:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import ARP, Ether, srp, sniff, conf as scapy_conf  # type: ignore  # noqa: F811
    HAS_SCAPY = True
except Exception:
    HAS_SCAPY = False

try:
    from bleak import BleakScanner  # type: ignore  # noqa: F811
    HAS_BLEAK = True
except Exception:
    HAS_BLEAK = False

# FastAPI/uvicorn ne sont importés qu'au démarrage du serveur (voir web/server.py)
HAS_FASTAPI = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("uvicorn"))

OS = platform.system().lower()  # 'linux', 'darwin', 'windows'
IS_WIN = OS == "windows"
# Android (Python embarqué par Chaquopy/Briefcase) : platform.system() y vaut 'linux' ou 'android'
IS_ANDROID = hasattr(sys, "getandroidapilevel") or OS == "android"
if IS_ANDROID:
    OS = "linux"  # mêmes binaires (ping, ip) et même /proc que Linux
