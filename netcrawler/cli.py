"""Point d'entrée CLI."""
from __future__ import annotations

import argparse
import sys
import threading
import webbrowser

from . import __version__
from .ai import PROVIDERS, AIAnalyzer
from .collectors.system import collect_interfaces, detect_privileges, primary_ip, scannable_networks
from .demo import DemoScanManager
from .deps import HAS_BLEAK, HAS_FASTAPI, HAS_PSUTIL, HAS_SCAPY
from .models import Config, Topology
from .oui import OUI
from .scanner import ScanManager
from .web.server import Api, serve_fastapi, serve_stdlib


def parse_args() -> Config:
    p = argparse.ArgumentParser(prog="netcrawler", description="NetCrawler : cartographie réseau explicable "
                                "multi-interfaces assistée par IA (à n'utiliser que sur vos propres réseaux).")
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
    n = p.add_argument_group("Autres réseaux privés (seules des adresses RFC 1918 sont sondées)")
    n.add_argument("--no-net-discovery", action="store_true",
                   help="Ne pas rechercher les autres réseaux privés (tables de routage SNMP/locale, traceroute)")
    n.add_argument("--trace-hops", type=int, default=4, help="Nombre maximal de sauts du traceroute privé (défaut 4)")
    n.add_argument("--sweep-remote", action="store_true",
                   help="Balayer aussi les hôtes des réseaux distants joignables (/24 ou plus petits, 4 réseaux max)")
    n.add_argument("--trace-public", action="store_true",
                   help="Réactiver l'ancien traceroute vers 1.1.1.1 (adresse publique) pour la détection CGNAT")
    p.add_argument("--rtt-samples", type=int, default=5, help="Nombre de pings par hôte pour la latence/gigue (défaut 5)")
    g = p.add_argument_group("Analyse IA")
    g.add_argument("--ai-provider", default="auto", choices=["auto", "off", *PROVIDERS],
                   help="Fournisseur LLM (défaut auto : première clé trouvée parmi GROQ_API_KEY, GEMINI_API_KEY, "
                        "OPENROUTER_API_KEY, CEREBRAS_API_KEY, puis Ollama local)")
    g.add_argument("--ai-model", default="", help="Modèle à utiliser (défaut : celui recommandé pour le fournisseur)")
    g.add_argument("--ai-key", default="", help="Clé API (préférez une variable d'environnement)")
    g.add_argument("--ai-url", default="", help="URL de base d'une API compatible OpenAI (fournisseur custom)")
    g.add_argument("--no-ai-auto", action="store_true", help="Ne pas lancer l'analyse IA automatiquement en fin de scan")
    a = p.parse_args()
    cfg = Config(subnet=a.subnet, port=a.port, host=a.host, open_browser=not a.no_browser,
                 snmp_communities=a.snmp_community or ["public"], safe_mode=a.safe_mode, demo=a.demo,
                 max_hosts=a.max_hosts, ble=not a.no_ble, ble_timeout=a.ble_timeout, oui_file=a.oui_file,
                 all_ifaces=not a.primary_only, dhcp=not a.no_dhcp, passive_l2=max(0.0, a.passive_l2),
                 traceroute=not a.no_traceroute, autoscan=not a.no_autoscan, rtt_samples=max(1, a.rtt_samples),
                 scan_virtual=a.scan_virtual, ai_provider=a.ai_provider, ai_model=a.ai_model, ai_key=a.ai_key,
                 ai_url=a.ai_url, ai_auto=not a.no_ai_auto, net_discovery=not a.no_net_discovery,
                 trace_hops=max(1, min(8, a.trace_hops)), sweep_remote=a.sweep_remote, trace_public=a.trace_public)
    if a.ports:
        cfg.tcp_ports = sorted({int(x) for x in a.ports.split(",") if x.strip().isdigit()})
    return cfg


def main() -> None:
    # Sortie ligne par ligne, et jamais d'erreur d'encodage (console Windows ou sortie redirigée en cp1252)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True, errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass
    cfg = parse_args()
    if cfg.oui_file:
        OUI._load(cfg.oui_file)
    topo = Topology()
    mgr: ScanManager = DemoScanManager(topo, cfg) if cfg.demo else ScanManager(topo, cfg)
    ai = AIAnalyzer(topo, cfg)
    mgr.after_scan = lambda: ai.start(force=False, auto=True)
    priv = detect_privileges(cfg.safe_mode)
    url = f"http://{'127.0.0.1' if cfg.host in ('0.0.0.0', '::') else cfg.host}:{cfg.port}/"
    print(f"NetCrawler {__version__} : {url}")
    print(f"  Mode : {'démonstration' if cfg.demo else 'réel'} | privilèges : {priv['level']} | serveur : "
          f"{'FastAPI/Uvicorn' if HAS_FASTAPI else 'http.server (repli)'}")
    print(f"  Modules : psutil={HAS_PSUTIL} scapy={HAS_SCAPY} bleak={HAS_BLEAK}")
    prov, _, _, model = ai.resolve(probe=True)
    print(f"  IA : {PROVIDERS[prov]['label'] + ' · ' + (model or 'modèle auto') if prov else 'non configurée (bouton ⚙ IA de l’interface)'}")
    if not cfg.demo:
        try:
            nets = scannable_networks(collect_interfaces(), primary_ip())
            for n in nets:
                skip = n["kind"] == "virtual" and not cfg.scan_virtual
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
        (serve_fastapi if HAS_FASTAPI else serve_stdlib)(Api(topo, mgr, ai), cfg)
    except KeyboardInterrupt:
        pass
    except OSError as e:
        print(f"Impossible d'ouvrir le port {cfg.port} : {e}. Essayez --port 8766.")
        sys.exit(1)


if __name__ == "__main__":
    main()
