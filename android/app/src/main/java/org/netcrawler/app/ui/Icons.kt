package org.netcrawler.app.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp
import org.netcrawler.app.Device

/** Icônes au trait (grille 24×24), identiques à celles de l'interface web (web/static/icons.js). */
val DEVICE_PATHS = mapOf(
    "internet" to "M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20",
    "gateway" to "M3 13h18v7H3zM7 16.5h.01M10.5 16.5h.01M14.5 16.5h3M8.5 9.5a5 5 0 0 1 7 0M5.5 6.5a9.5 9.5 0 0 1 13 0",
    "router" to "M3 14h18v6H3zM7 17h.01M10.5 17h.01M14.5 17h3M6 14l-1.5-9M18 14l1.5-9",
    "switch" to "M2 8h20v8H2zM5 11h2v2H5zM9 11h2v2H9zM13 11h2v2h-2zM17 11h2v2h-2z",
    "ap" to "M4 16h16a2 2 0 0 1 0 4H4a2 2 0 0 1 0-4zM8.5 11.5a5 5 0 0 1 7 0M5.5 8.5a9.5 9.5 0 0 1 13 0M12 18h.01",
    "mesh" to "M10 5a2 2 0 1 0 4 0a2 2 0 1 0-4 0M3 18a2 2 0 1 0 4 0a2 2 0 1 0-4 0M17 18a2 2 0 1 0 4 0a2 2 0 1 0-4 0M11 7l-5 9M13 7l5 9M7 18h10",
    "server" to "M4 3h16v7H4zM4 14h16v7H4zM8 6.5h.01M8 17.5h.01M12 6.5h4M12 17.5h4",
    "nas" to "M6 2h12v20H6zM9 6h6M9 10h6M9 14h6M12 18h.01",
    "desktop" to "M3 4h18v12H3zM8 20h8M12 16v4",
    "laptop" to "M5 5h14v10H5zM2 19h20l-2-4H4z",
    "phone" to "M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM11 18h2",
    "tablet" to "M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM11 18h2",
    "tv" to "M2 5h20v13H2zM8 21h8M12 18v3",
    "streamer" to "M4 9h13l3 3-3 3H4zM8 12h.01M11 12h3",
    "speaker" to "M6 2h12v20H6zM9 14a3 3 0 1 0 6 0a3 3 0 1 0-6 0M12 6h.01",
    "console" to "M6 8h12a4 4 0 0 1 4 4v1a3.5 3.5 0 0 1-6.3 2.1L15 14H9l-.7 1.1A3.5 3.5 0 0 1 2 13v-1a4 4 0 0 1 4-4zM6.5 10.5v3M5 12h3M15.5 11.5h.01M17.5 13h.01",
    "printer" to "M6 9V2h12v7M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v8H6z",
    "camera" to "M3 7h4l2-3h6l2 3h4v13H3zM8 13a4 4 0 1 0 8 0a4 4 0 1 0-8 0",
    "iot" to "M7 7h10v10H7zM10 10h4v4h-4zM10 2v5M14 2v5M10 17v5M14 17v5M2 10h5M2 14h5M17 10h5M17 14h5",
    "plug" to "M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5",
    "bulb" to "M9 18h6M10 22h4M12 2a7 7 0 0 0-4 12.7V17h8v-2.3A7 7 0 0 0 12 2z",
    "thermostat" to "M14 14.8V4.5a2 2 0 0 0-4 0v10.3a4.5 4.5 0 1 0 4 0zM12 9v8",
    "watch" to "M7 6h10v12H7zM9 6l1-4h4l1 4M9 18l1 4h4l1-4M12 10v2l1.5 1",
    "headphones" to "M3 18v-6a9 9 0 0 1 18 0v6M3 14h3v7H3zM18 14h3v7h-3z",
    "bluetooth" to "M7 7l10 10-5 5V2l5 5L7 17",
    "vm" to "M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7",
    "shield" to "M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5zM9 12l2 2 4-4",
    "network" to "M9 2h6v5H9zM12 7v4M4 11h16M4 11v3M12 11v3M20 11v3M2 14h4v5H2zM10 14h4v5h-4zM18 14h4v5h-4z",
    "unknown" to "M12 12m-10 0a10 10 0 1 0 20 0a10 10 0 1 0-20 0M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01",
)

/** Icônes d'interface (même style). */
val UI_PATHS = mapOf(
    "scan" to "M12 12m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M4.9 19.1a10 10 0 1 1 14.2 0M7.8 16.2a6 6 0 1 1 8.4 0",
    "stop" to "M7 7h10v10H7z",
    "sparkle" to "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9zM19 15l.8 2.2 2.2.8-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z",
    "settings" to "M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6",
    "map" to "M18 5m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0M6 12m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0M18 19m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0M8.6 13.5l6.8 4M15.4 6.5l-6.8 4",
    "list" to "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
    "wifi" to "M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0M2 9a15 15 0 0 1 20 0M12 20h.01",
    "search" to "M11 11m-8 0a8 8 0 1 0 16 0a8 8 0 1 0-16 0M21 21l-4.3-4.3",
    "fit" to "M8 3H5a2 2 0 0 0-2 2v3M21 8V5a2 2 0 0 0-2-2h-3M3 16v3a2 2 0 0 0 2 2h3M16 21h3a2 2 0 0 0 2-2v-3",
    "close" to "M18 6L6 18M6 6l12 12",
    "chevron" to "M6 9l6 6 6-6",
)

private val cache = HashMap<String, ImageVector>()

/** ImageVector au trait (teinte appliquée par Icon(tint) ou ColorFilter). */
fun strokeIcon(name: String): ImageVector = cache.getOrPut(name) {
    val d = DEVICE_PATHS[name] ?: UI_PATHS[name] ?: DEVICE_PATHS.getValue("unknown")
    ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).addPath(
        pathData = addPathNodes(d), fill = null, stroke = SolidColor(Color.Black), strokeLineWidth = 2f,
        strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
    ).build()
}

// ---- Rôles, types et liaisons (mêmes libellés et couleurs que la carte web) ----
data class RoleStyle(val label: String, val color: Color)

val ROLES = mapOf(
    "internet" to RoleStyle("Internet", Color(0xFF94A3B8)),
    "gateway" to RoleStyle("Passerelle", Color(0xFFF59E0B)),
    "router" to RoleStyle("Routeur", Color(0xFFFB923C)),
    "switch" to RoleStyle("Switch", Color(0xFF22D3EE)),
    "switch_presumed" to RoleStyle("Switch présumé", Color(0xFF0E7490)),
    "ap" to RoleStyle("Point d'accès", Color(0xFFA78BFA)),
    "local" to RoleStyle("Ce téléphone", Color(0xFF34D399)),
    "host" to RoleStyle("Hôte", Color(0xFF60A5FA)),
    "server" to RoleStyle("Serveur", Color(0xFF38BDF8)),
    "nas" to RoleStyle("NAS", Color(0xFF2DD4BF)),
    "printer" to RoleStyle("Imprimante", Color(0xFFE879F9)),
    "phone" to RoleStyle("Mobile", Color(0xFFF472B6)),
    "media" to RoleStyle("Multimédia", Color(0xFFFB7185)),
    "iot" to RoleStyle("IoT", Color(0xFFFACC15)),
    "camera" to RoleStyle("Caméra", Color(0xFFF97316)),
    "ble" to RoleStyle("Bluetooth", Color(0xFF3B82F6)),
    "virtual" to RoleStyle("Virtuel / VPN", Color(0xFFC084FC)),
    "network" to RoleStyle("Réseau distant", Color(0xFF2DD4BF)),
)

fun roleStyle(role: String) = ROLES[role] ?: ROLES.getValue("host")

val INFRA_ROLES = listOf("internet", "gateway", "router", "switch", "switch_presumed", "ap", "network")

val TYPE_LABELS = mapOf(
    "internet" to "Internet", "gateway" to "Box / passerelle", "router" to "Routeur", "switch" to "Switch",
    "ap" to "Point d'accès", "mesh" to "Wi-Fi maillé / répéteur", "server" to "Serveur", "nas" to "NAS",
    "desktop" to "Ordinateur fixe", "laptop" to "Ordinateur portable", "phone" to "Smartphone",
    "tablet" to "Tablette", "tv" to "Téléviseur", "streamer" to "Box TV / clé multimédia",
    "speaker" to "Enceinte connectée", "console" to "Console de jeu", "printer" to "Imprimante",
    "camera" to "Caméra", "iot" to "Objet connecté", "plug" to "Prise connectée", "bulb" to "Ampoule connectée",
    "thermostat" to "Thermostat", "watch" to "Montre / bracelet", "headphones" to "Casque / écouteurs",
    "bluetooth" to "Bluetooth", "vm" to "Machine virtuelle", "shield" to "VPN / tunnel",
    "network" to "Réseau privé distant", "unknown" to "Inconnu",
)

data class KindStyle(val label: String, val color: Color)

val KINDS = mapOf(
    "ethernet" to KindStyle("Ethernet", Color(0xFF22D3EE)),
    "wifi" to KindStyle("Wi-Fi", Color(0xFFA78BFA)),
    "bluetooth" to KindStyle("Bluetooth", Color(0xFF3B82F6)),
    "routed" to KindStyle("Routée / passerelle", Color(0xFFF59E0B)),
    "virtual" to KindStyle("Virtuelle / tunnel", Color(0xFFF472B6)),
    "unknown" to KindStyle("Inconnue / déduite", Color(0xFF64748B)),
)

fun kindStyle(kind: String) = KINDS[kind] ?: KINDS.getValue("unknown")

private val ROLE_ICON = mapOf(
    "internet" to "internet", "gateway" to "gateway", "router" to "router", "switch" to "switch",
    "switch_presumed" to "switch", "ap" to "ap", "local" to "phone", "host" to "desktop", "server" to "server",
    "nas" to "nas", "printer" to "printer", "phone" to "phone", "media" to "tv", "iot" to "iot",
    "camera" to "camera", "ble" to "bluetooth", "virtual" to "vm", "network" to "network",
)
private val INFRA_ICONS = setOf("gateway", "router", "switch", "ap", "mesh")

/** Même logique que iconOf() de la carte web : type donné par l'IA, sinon rôle affiné par des indices textuels. */
fun iconOf(d: Device): String {
    if (d.role == "local" && d.deviceTypeHint in DEVICE_PATHS) return d.deviceTypeHint
    val t = d.ai?.deviceType
    if (!t.isNullOrEmpty() && t != "unknown" && t in DEVICE_PATHS) {
        val infraRole = d.role in setOf("gateway", "router", "switch", "switch_presumed", "ap", "internet")
        if (infraRole == (t in INFRA_ICONS) || d.role == "local" || d.role == "ble") return t
    }
    val h = d.haystack + " " + d.vendor.lowercase()
    fun has(re: String) = Regex(re).containsMatchIn(h)
    if (d.role != "local" && has("homepod|sonos|echo dot|nest mini|nest audio")) return "speaker"
    when (d.role) {
        "host", "local" -> if (has("macbook|laptop|notebook|portable|thinkpad|latitude|xps|zenbook|vivobook|ideapad|surface|elitebook|probook|chromebook")) return "laptop"
        "phone" -> if (has("ipad|tablet|tablette|galaxy tab|\\btab\\b")) return "tablet"
        "media" -> {
            if (has("sonos|homepod|echo|speaker|enceinte|nest audio|nest mini|bose|jbl")) return "speaker"
            if (has("playstation|ps[345]\\b|xbox|nintendo") || d.vendorCat == "console") return "console"
            if (has("chromecast|fire ?tv|roku|apple ?tv|shield|player|d[ée]codeur")) return "streamer"
        }
        "iot" -> {
            if (has("plug|prise|shelly|tapo p1|meross")) return "plug"
            if (has("hue|bulb|ampoule|lifx|yeelight")) return "bulb"
            if (has("nest|thermostat|netatmo|ecobee|tado")) return "thermostat"
        }
        "ap" -> if (has("deco|orbi|velop|eero|mesh|satellite|repeater|r[ée]p[ée]teur|extender|re\\d{3}")) return "mesh"
        "virtual" -> if (has("vpn|tun|wg|wireguard|tailscale|zerotier|openvpn")) return "shield"
    }
    return ROLE_ICON[d.role] ?: "unknown"
}

fun typeLabel(d: Device): String = TYPE_LABELS[iconOf(d)] ?: roleStyle(d.role).label
