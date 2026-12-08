<div align="center">

# NetCrawler

**Cartographie réseau explicable, assistée par IA, avec carte interactive dans le navigateur.**

Un scan suffit pour voir quels appareils se trouvent sur le réseau, comment ils sont reliés,
et *pourquoi* l'outil en est arrivé à cette conclusion.

![Version](https://img.shields.io/badge/version-3.1.0-22d3ee)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Kotlin](https://img.shields.io/badge/Android-Kotlin%20%2B%20Compose-7F52FF?logo=kotlin&logoColor=white)
![Plateformes](https://img.shields.io/badge/plateformes-Windows%20%7C%20Linux%20%7C%20Android-555)
![Dépendances](https://img.shields.io/badge/dépendances-0%20obligatoire-2ea44f)

![Carte interactive de NetCrawler (mode démo)](docs/img/carte.png)

</div>

> ⚠️ Ne scannez que des réseaux qui vous appartiennent ou pour lesquels vous avez une autorisation explicite.

## En bref

NetCrawler découvre les appareils d'un ou plusieurs sous-réseaux, en déduit la topologie (passerelles, routeurs,
switchs, points d'accès, liaisons Wi-Fi / Ethernet / Bluetooth / tunnels) et l'affiche sous forme de carte interactive.
Chaque rôle et chaque liaison est accompagné d'un **score de confiance** et des **preuves** qui l'expliquent.

| | |
|---|---|
| 🔍 **Découverte multi-sources** | ARP, ping, ports TCP, bannières HTTP/TLS, mDNS, SSDP, WS-Discovery, NetBIOS, LLDP/CDP, SNMP, DHCP, Bluetooth |
| 🧠 **Inférence explicable** | moteur de règles qui combine les indices et justifie chaque déduction (« pourquoi ce rôle ? ») |
| ✦ **Analyse IA** | un LLM affine le type d'appareil ; son avis est une preuve pondérée, jamais un verdict qui écrase les règles |
| 🗺️ **Au-delà du LAN** | réseaux privés distants via tables de routage (locale, DHCP, SNMP) et traceroute limité à la RFC 1918 |
| 🖥️ **Multi-plateforme** | Windows, Linux (exécutables autonomes via CI), Android natif (Kotlin + Compose + Python embarqué) |
| 🛡️ **Garde-fous** | mode discret `--safe-mode`, cibles privées uniquement, IA 100 % locale possible avec Ollama |

## Aperçu

Cliquer sur un appareil ou une liaison ouvre sa fiche : identité, latence, ports et services, puis les critères
qui justifient la déduction, chacun avec sa source et son poids.

![Fiche d'une liaison : type, confiance et critères retenus](docs/img/fiche-liaison.png)

*Captures réalisées en mode démonstration (`--demo`), sur un réseau simulé.*

## Démarrage rapide

```bash
git clone https://github.com/YarlCactus/netcrawler.git
cd netcrawler
python run.py --demo     # réseau simulé, aucun scan réel : idéal pour découvrir l'interface
python run.py            # scan réel des sous-réseaux locaux
```

L'interface s'ouvre sur `http://127.0.0.1:8765/`. Aucune dépendance n'est obligatoire : `fastapi`, `psutil`, `scapy`
et `bleak` ajoutent des capacités si elles sont installées (`pip install -r requirements.txt`).

## Architecture

```mermaid
flowchart LR
    subgraph Collecte
        S[system<br/>interfaces, ARP, DHCP, Wi-Fi]
        P[probes<br/>ping, ports, HTTP/TLS]
        D[discovery<br/>mDNS, SSDP, LLDP…]
        N[snmp + networks<br/>routes, traceroute privé]
        B[bluetooth]
    end
    Collecte --> SC[scanner<br/>orchestrateur asyncio]
    SC --> I[inference<br/>moteur explicable]
    AI[ai<br/>LLM compatible OpenAI] -->|preuve pondérée| I
    I --> T[(Topology)]
    T --> W[web/server<br/>API HTTP]
    W --> UI[Carte canvas<br/>HTML/CSS/JS]
    T --> M[mobile.py<br/>Bridge JSON] --> A[App Android<br/>Kotlin + Compose]
```

## Points techniques notables

- **Déduction probabiliste** : chaque indice est une preuve avec un poids ; les preuves sont combinées (OU bruité) en
  un score de confiance, affiché avec la liste des critères retenus.
- **Fonctionne sans droits admin** : replis automatiques (cache ARP, ping, baux DHCP système) quand l'ARP actif,
  le DHCPDISCOVER ou l'écoute L2 ne sont pas disponibles.
- **Android sans accès ARP** : les appareils muets sont détectés en déduisant la résolution ARP du comportement du ping
  (« Destination Host Unreachable » = adresse libre, silence confirmé = hôte derrière un pare-feu).
- **IA sans dépendance** : appels HTTP en bibliothèque standard vers Groq, Gemini, OpenRouter, Cerebras ou Ollama,
  avec bascule automatique si le modèle par défaut est retiré.
- **CI/CD** : GitHub Actions construit les exécutables Windows et Linux à chaque tag `v*`.

## Stack

`Python 3.9+` · `asyncio` · `FastAPI / http.server` · `scapy` · `psutil` · `bleak` · `SNMP` ·
`HTML/CSS/JS (canvas)` · `Kotlin` · `Jetpack Compose` · `Chaquopy` · `PyInstaller` · `GitHub Actions`

---

## Lancement en détail

```powershell
python run.py              # ou : python -m netcrawler
python run.py --demo       # réseau simulé, sans scan réel
```

Dépendances optionnelles (chaque absence a un repli) : `pip install -r requirements.txt`.
Lancez le programme en administrateur pour l'ARP actif, le DHCPDISCOVER et l'écoute LLDP/CDP.

## Exécutables PC (Windows, Linux)

```powershell
python -m venv .venv-build
.venv-build\Scripts\pip install pyinstaller psutil pillow
.venv-build\Scripts\python packaging\build.py
```

Résultat dans `dist/` :

| Fichier | Système | Lancement |
|---------|---------|-----------|
| `NetCrawler.exe` | Windows, autonome (Python et psutil inclus) | double-clic, ou clic droit › Exécuter en tant qu'administrateur pour l'ARP actif |
| `netcrawler-linux-x86_64` | Linux, autonome | `chmod +x` puis `sudo ./netcrawler-linux-x86_64` (ou sans sudo, mode standard) |
| `netcrawler.pyz` | tout système avec Python 3.9+ | Linux : `chmod +x netcrawler.pyz && ./netcrawler.pyz` ; Windows : `python netcrawler.pyz` |

PyInstaller ne compile pas d'un système vers un autre : l'exécutable Linux se construit en lançant le même script
sur Linux, ou avec le workflow GitHub Actions `.github/workflows/build.yml` (onglet Actions › « Exécutables PC »,
ou automatiquement à chaque tag `v*`), qui produit les deux exécutables.
Les options habituelles s'appliquent (`NetCrawler.exe --demo`, `--port 8766`…).

## Analyse IA

En fin de scan, un modèle de langage relit les indices collectés pour chaque appareil : constructeur, noms, ports,
services mDNS/SSDP/WSD, bannières HTTP, SNMP, DHCP, TTL et latence. Il propose alors :
un **rôle**, un **type précis** (portable, enceinte, console, prise…), le **médium** (Wi-Fi ou filaire), l'OS et le modèle.
Son avis n'écrase pas le moteur de règles : il s'ajoute comme une preuve, pondérée par la confiance du modèle.
Les fiches indiquent ces appareils par ✦.

Fournisseurs gratuits pris en charge (API compatible OpenAI, aucune dépendance) :

| Fournisseur | Clé                                     | Variable d'environnement |
|-------------|-----------------------------------------|--------------------------|
| Groq        | https://console.groq.com/keys           | `GROQ_API_KEY`           |
| Gemini      | https://aistudio.google.com/apikey      | `GEMINI_API_KEY`         |
| OpenRouter  | https://openrouter.ai/keys (modèles `:free`) | `OPENROUTER_API_KEY` |
| Cerebras    | https://cloud.cerebras.ai/              | `CEREBRAS_API_KEY`       |
| Ollama      | aucune : 100 % local                    | —                        |

Configurez la clé depuis le bouton **⚙** de l'interface (enregistrée dans `~/.netcrawler/ai.json`), ou via une
variable d'environnement, ou en ligne de commande (`--ai-provider`, `--ai-model`, `--ai-key`, `--ai-url`, `--no-ai-auto`).
Si le modèle par défaut a été retiré par le fournisseur, NetCrawler en choisit automatiquement un autre parmi ceux disponibles.

Données envoyées au fournisseur : noms d'hôte, constructeurs, préfixe MAC (OUI uniquement), ports et services.
Choisissez Ollama pour que rien ne sorte de la machine.

## Autres réseaux privés

En fin de scan, NetCrawler cherche les réseaux privés situés au-delà des sous-réseaux locaux :

- **Tables de routage** : la table locale, les routes DHCP (option 121) et, pour les routeurs qui répondent en SNMP,
  leurs adresses d'interfaces (`ipAddrTable`, qui donne les réseaux directement connectés) et leur table de routage
  (`ipCidrRouteTable` / `ipRouteTable`).
- **Traceroute privé** : des pings à TTL limité (aucun droit admin requis) vers ces réseaux et vers des adresses de
  passerelle usuelles (192.168.0.1, 10.0.0.1…). Chaque routeur intermédiaire est révélé.
  Ceux qui répondent en SNMP sont interrogés à leur tour.
- **Double NAT** : un traceroute vers une adresse privée inexistante révèle les routeurs en amont de la box.

**Garde-fou** : seules des adresses RFC 1918 (10/8, 172.16/12, 192.168/16) sont ciblées. Toute autre cible est
refusée, et un traceroute s'arrête dès qu'un saut sort de l'espace privé. L'ancien traceroute vers 1.1.1.1
n'est plus lancé par défaut (`--trace-public` pour le réactiver).

Options : `--no-net-discovery`, `--trace-hops N` (4 par défaut), `--sweep-remote` (balaie aussi les hôtes des réseaux
distants joignables, /24 maximum, 4 réseaux au plus).

## Version Android

Application native (dossier `android/`, à ouvrir dans Android Studio) : interface Kotlin + Jetpack Compose
(Material 3, carte interactive, liste, fiches, réglages IA), moteur Python NetCrawler embarqué par Chaquopy et appelé
directement (`netcrawler/mobile.py`, classe `Bridge`). Le téléphone scanne son propre réseau Wi-Fi.

```powershell
cd android
.\gradlew.bat assembleDebug    # APK : android\app\build\outputs\apk\debug\app-debug.apk
.\gradlew.bat installDebug     # installe sur le téléphone branché en USB (débogage USB activé)
```

Le code Python est recopié depuis `netcrawler/` à chaque build : aucune copie à maintenir.

Ce qui fonctionne sur Android : ping, ports TCP, HTTP/TLS, mDNS, SSDP, WS-Discovery, NetBIOS, SNMP, traceroute privé,
analyse IA. Android interdit aux applications la table ARP (donc pas d'adresses MAC des voisins), les sockets brutes,
le Bluetooth sans root et l'écoute LLDP/CDP. Pour retrouver les appareils qui ignorent le ping, NetCrawler sonde
chaque adresse muette en TCP/NetBIOS, puis déduit la résolution ARP du ping : « Destination Host Unreachable » =
adresse libre, silence confirmé deux fois = appareil présent derrière un pare-feu.
Interfaces, routes, Wi-Fi et bail DHCP passent par l'API Java (`collectors/android.py`).
Accordez la localisation : sans elle, Android masque le SSID, le BSSID et les réseaux voisins.

L'ancienne version WebView (BeeWare/Briefcase : `netcrawler_app/`, `pyproject.toml`) reste utilisable via
`briefcase build android`.

## Structure

```
run.py                     lanceur
netcrawler/
  cli.py                   options et démarrage
  models.py                Config, Device, Link, Topology
  deps.py / utils.py / oui.py
  collectors/              system (interfaces, Wi-Fi, ARP, DHCP), probes (ping, ports, HTTP),
                           discovery (mDNS, SSDP, WSD, LLDP…), snmp (dont routes), bluetooth,
                           networks (autres réseaux privés : routes + traceroute RFC 1918)
  inference.py             moteur de déduction explicable (intègre le verdict IA)
  ai.py                    analyse IA (fournisseurs, requêtes, application des résultats)
  scanner.py / demo.py     orchestrateur de scan réel / simulé
  web/server.py            API HTTP (FastAPI ou http.server)
  web/static/              index.html, app.css, app.js, icons.js (icônes des appareils)
  mobile.py                pont pour l'application Android (Bridge JSON) et démarrage embarqué
android/                   application Android native (Kotlin + Compose + Chaquopy), projet Android Studio
netcrawler_app/            ancienne application Android (Toga + WebView)
pyproject.toml             configuration Briefcase (Android)
archive/                   ancienne version mono-fichier
```

---

## Auteur

**Lucas Gagosz** : étudiant en BUT Réseaux et Télécommunications (parcours Cybersécurité) à l'IUT de La Roche-sur-Yon,
en alternance.

[LinkedIn](https://www.linkedin.com/in/lucas-gagosz-a58440357) · [Portfolio](https://lucas-gagosz-webfolio.netlify.app) · [GitHub](https://github.com/YarlCactus)
