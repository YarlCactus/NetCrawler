# NetCrawler

Cartographie de sous-réseaux, déduction de topologie explicable **assistée par IA**, et carte interactive dans le navigateur.

> Ne scannez que des réseaux qui vous appartiennent ou pour lesquels vous avez une autorisation explicite.

## Lancement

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
