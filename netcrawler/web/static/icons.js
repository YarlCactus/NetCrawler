// Icônes d'appareils (grille 24×24, tracés au trait) : partagées entre le canvas (Path2D) et le HTML (SVG).
const ICONS={
 internet:"M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20",
 gateway:"M3 13h18v7H3zM7 16.5h.01M10.5 16.5h.01M14.5 16.5h3M8.5 9.5a5 5 0 0 1 7 0M5.5 6.5a9.5 9.5 0 0 1 13 0",
 router:"M3 14h18v6H3zM7 17h.01M10.5 17h.01M14.5 17h3M6 14l-1.5-9M18 14l1.5-9",
 switch:"M2 8h20v8H2zM5 11h2v2H5zM9 11h2v2H9zM13 11h2v2h-2zM17 11h2v2h-2z",
 ap:"M4 16h16a2 2 0 0 1 0 4H4a2 2 0 0 1 0-4zM8.5 11.5a5 5 0 0 1 7 0M5.5 8.5a9.5 9.5 0 0 1 13 0M12 18h.01",
 mesh:"M10 5a2 2 0 1 0 4 0a2 2 0 1 0-4 0M3 18a2 2 0 1 0 4 0a2 2 0 1 0-4 0M17 18a2 2 0 1 0 4 0a2 2 0 1 0-4 0M11 7l-5 9M13 7l5 9M7 18h10",
 server:"M4 3h16v7H4zM4 14h16v7H4zM8 6.5h.01M8 17.5h.01M12 6.5h4M12 17.5h4",
 nas:"M6 2h12v20H6zM9 6h6M9 10h6M9 14h6M12 18h.01",
 desktop:"M3 4h18v12H3zM8 20h8M12 16v4",
 laptop:"M5 5h14v10H5zM2 19h20l-2-4H4z",
 phone:"M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM11 18h2",
 tablet:"M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM11 18h2",
 tv:"M2 5h20v13H2zM8 21h8M12 18v3",
 streamer:"M4 9h13l3 3-3 3H4zM8 12h.01M11 12h3",
 speaker:"M6 2h12v20H6zM9 14a3 3 0 1 0 6 0a3 3 0 1 0-6 0M12 6h.01",
 console:"M6 8h12a4 4 0 0 1 4 4v1a3.5 3.5 0 0 1-6.3 2.1L15 14H9l-.7 1.1A3.5 3.5 0 0 1 2 13v-1a4 4 0 0 1 4-4zM6.5 10.5v3M5 12h3M15.5 11.5h.01M17.5 13h.01",
 printer:"M6 9V2h12v7M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v8H6z",
 camera:"M3 7h4l2-3h6l2 3h4v13H3zM8 13a4 4 0 1 0 8 0a4 4 0 1 0-8 0",
 iot:"M7 7h10v10H7zM10 10h4v4h-4zM10 2v5M14 2v5M10 17v5M14 17v5M2 10h5M2 14h5M17 10h5M17 14h5",
 plug:"M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5",
 bulb:"M9 18h6M10 22h4M12 2a7 7 0 0 0-4 12.7V17h8v-2.3A7 7 0 0 0 12 2z",
 thermostat:"M14 14.8V4.5a2 2 0 0 0-4 0v10.3a4.5 4.5 0 1 0 4 0zM12 9v8",
 watch:"M7 6h10v12H7zM9 6l1-4h4l1 4M9 18l1 4h4l1-4M12 10v2l1.5 1",
 headphones:"M3 18v-6a9 9 0 0 1 18 0v6M3 14h3v7H3zM18 14h3v7h-3z",
 bluetooth:"M7 7l10 10-5 5V2l5 5L7 17",
 vm:"M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7",
 shield:"M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5zM9 12l2 2 4-4",
 network:"M9 2h6v5H9zM12 7v4M4 11h16M4 11v3M12 11v3M20 11v3M2 14h4v5H2zM10 14h4v5h-4zM18 14h4v5h-4z",
 unknown:"M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"
};
const TYPE_LABELS={internet:"Internet",gateway:"Box / passerelle",router:"Routeur",switch:"Switch",ap:"Point d'accès",mesh:"Wi-Fi maillé / répéteur",
 server:"Serveur",nas:"NAS",desktop:"Ordinateur fixe",laptop:"Ordinateur portable",phone:"Smartphone",tablet:"Tablette",tv:"Téléviseur",
 streamer:"Box TV / clé multimédia",speaker:"Enceinte connectée",console:"Console de jeu",printer:"Imprimante",camera:"Caméra",iot:"Objet connecté",
 plug:"Prise connectée",bulb:"Ampoule connectée",thermostat:"Thermostat",watch:"Montre / bracelet",headphones:"Casque / écouteurs",
 bluetooth:"Bluetooth",vm:"Machine virtuelle",shield:"VPN / tunnel",network:"Réseau privé distant",unknown:"Inconnu"};
const ROLE_ICON={internet:'internet',gateway:'gateway',router:'router',switch:'switch',switch_presumed:'switch',ap:'ap',local:'desktop',
 host:'desktop',server:'server',nas:'nas',printer:'printer',phone:'phone',media:'tv',iot:'iot',camera:'camera',ble:'bluetooth',virtual:'vm',network:'network'};
const INFRA_ICONS=['gateway','router','switch','ap','mesh'];
const PATHS={};for(const k in ICONS)PATHS[k]=new Path2D(ICONS[k]);

// Choix de l'icône : type précisé par l'IA, sinon rôle affiné par quelques indices textuels.
function iconOf(d){
 if(d.role==='local'&&d.raw&&ICONS[d.raw.device_type])return d.raw.device_type; // ex. : l'application Android
 const t=d.ai&&d.ai.device_type;
 if(t&&t!=='unknown'&&ICONS[t]){
  const infraRole=['gateway','router','switch','switch_presumed','ap','internet'].includes(d.role);
  if(infraRole===INFRA_ICONS.includes(t)||d.role==='local'||d.role==='ble')return t; // cohérent avec le rôle retenu
 }
 const h=[d.label,d.hostname,d.model,d.os_guess,d.vendor,...Object.values(d.names||{})].join(' ').toLowerCase();
 if(d.role==='host'||d.role==='local'){if(/macbook|laptop|notebook|portable|thinkpad|latitude|xps|zenbook|vivobook|ideapad|surface|elitebook|probook|chromebook/.test(h))return 'laptop'}
 if(d.role==='phone'&&/ipad|tablet|tablette|galaxy tab|\btab\b/.test(h))return 'tablet';
 if(d.role==='media'){
  if(/sonos|homepod|echo|speaker|enceinte|nest audio|nest mini|bose|jbl/.test(h))return 'speaker';
  if(/playstation|ps[345]\b|xbox|nintendo/.test(h)||d.vendor_cat==='console')return 'console';
  if(/chromecast|fire ?tv|roku|apple ?tv|shield|player|d[ée]codeur/.test(h))return 'streamer'}
 if(d.role==='iot'){if(/plug|prise|shelly|tapo p1|meross/.test(h))return 'plug';if(/hue|bulb|ampoule|lifx|yeelight/.test(h))return 'bulb';if(/nest|thermostat|netatmo|ecobee|tado/.test(h))return 'thermostat'}
 if(d.role==='ble'){
  if(/watch|band|fitbit|garmin|amazfit/.test(h))return 'watch';
  if(/airpods|buds|headphone|casque|wh-|wf-|jbl|bose|beats/.test(h))return 'headphones';
  if(/iphone|galaxy|pixel|phone/.test(h))return 'phone';
  if(/macbook|laptop/.test(h))return 'laptop'}
 if(d.role==='ap'&&/deco|orbi|velop|eero|mesh|satellite|repeater|r[ée]p[ée]teur|extender/.test(h))return 'mesh';
 if(d.role==='virtual'&&/vpn|tun|wg|wireguard|tailscale|zerotier|openvpn/.test(h))return 'shield';
 return ROLE_ICON[d.role]||'unknown'}

function svgIcon(name,color,size){return `<svg class="ico" viewBox="0 0 24 24" width="${size||14}" height="${size||14}" fill="none" stroke="${color||'currentColor'}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="${ICONS[name]||ICONS.unknown}"/></svg>`}
