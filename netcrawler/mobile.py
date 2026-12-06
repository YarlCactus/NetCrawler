"""Démarrage embarqué (applications mobiles).

- `Bridge` : appelé directement par l'application Android native (Kotlin + Chaquopy), échanges en JSON.
- `start_embedded` : variante serveur HTTP local pour une WebView (ancienne app Briefcase).
"""
from __future__ import annotations

import json
import os
import threading
from typing import Any, Dict, Optional


def _prepare(data_dir: Optional[str]) -> None:
    if data_dir:
        os.makedirs(data_dir, exist_ok=True)
        os.environ.setdefault("NETCRAWLER_HOME", data_dir)  # clé IA : stockage privé de l'application
    # ping se trouve dans /system/bin, absent du PATH du Python embarqué
    path = os.environ.get("PATH", "")
    for p in ("/system/bin", "/system/xbin"):
        if os.path.isdir(p) and p not in path.split(os.pathsep):
            path = f"{path}{os.pathsep}{p}" if path else p
    os.environ["PATH"] = path


def _build(demo: bool) -> Any:
    from .ai import AIAnalyzer
    from .demo import DemoScanManager
    from .models import Config, Topology
    from .scanner import ScanManager

    # Pas de droits root sur un téléphone : BLE, DHCP actif et écoute L2 sont inutilisables
    cfg = Config(host="127.0.0.1", port=0, open_browser=False, demo=demo, ble=False, dhcp=False,
                 passive_l2=0.0, autoscan=False, all_ifaces=False, rtt_samples=3)
    topo = Topology()
    mgr = DemoScanManager(topo, cfg) if demo else ScanManager(topo, cfg)
    ai = AIAnalyzer(topo, cfg)
    mgr.after_scan = lambda: ai.start(force=False, auto=True)
    return topo, mgr, ai


class Bridge:
    """Façade appelée depuis Kotlin : chaque méthode renvoie une chaîne JSON."""

    def __init__(self, data_dir: str = "", demo: bool = False) -> None:
        _prepare(data_dir)
        self.topo, self.mgr, self.ai = _build(demo)

    @staticmethod
    def _j(o: Any) -> str:
        return json.dumps(o, ensure_ascii=False)

    def start_scan(self, cidr: str = "") -> str:
        return self._j(self.mgr.start(cidr or None))

    def cancel(self) -> str:
        return self._j(self.mgr.cancel())

    def state(self, since: int = -1) -> str:
        with self.topo.lock:
            if since == self.topo.version:
                return '{"changed": false}'
        return self._j(self.topo.snapshot())

    def ai_settings(self) -> str:
        return self._j(self.ai.public_settings())

    def set_ai_settings(self, payload: str) -> str:
        body: Dict[str, Any] = json.loads(payload or "{}")
        return self._j(self.ai.update_settings(body))

    def run_ai(self, force: bool = True) -> str:
        return self._j(self.ai.start(force=bool(force)))


_bridge: Optional[Bridge] = None


def get_bridge(data_dir: str = "", demo: bool = False) -> Bridge:
    global _bridge
    if _bridge is None:
        _bridge = Bridge(data_dir, demo)
    return _bridge


def start_embedded(data_dir: Optional[str] = None, port: int = 0, autoscan: bool = True, demo: bool = False) -> str:
    """Lance scanner + API HTTP sur 127.0.0.1 et renvoie l'URL de l'interface web."""
    from .web.server import Api, make_stdlib_server

    _prepare(data_dir)
    topo, mgr, ai = _build(demo)
    srv = make_stdlib_server(Api(topo, mgr, ai), "127.0.0.1", port)
    threading.Thread(target=srv.serve_forever, name="netcrawler-http", daemon=True).start()
    if autoscan:
        mgr.start(None)
    return f"http://127.0.0.1:{srv.server_address[1]}/"
