package org.netcrawler.app

import org.json.JSONArray
import org.json.JSONObject

/** Instantané du moteur Python (`Topology.snapshot()`), converti en objets Kotlin immuables. */
data class Evidence(val source: String, val detail: String, val weight: Double)

data class AiVerdict(
    val role: String, val deviceType: String, val confidence: Double, val os: String,
    val vendor: String, val model: String, val reason: String, val llm: String,
)

data class Device(
    val id: String, val ip: String, val mac: String, val label: String, val hostname: String,
    val vendor: String, val vendorCat: String, val model: String, val osGuess: String,
    val role: String, val roleConf: Double, val evidence: List<Evidence>,
    val alive: Boolean, val rttAvg: Double?, val jitter: Double?, val ttl: Int?,
    val ports: Map<String, String>, val names: Map<String, String>, val sources: List<String>,
    val isLocal: Boolean, val isGateway: Boolean, val synthetic: Boolean, val randomMac: Boolean,
    val ai: AiVerdict?, val deviceTypeHint: String, val services: List<String>,
    val remote: JSONObject?, val raw: JSONObject,
) {
    /** Texte utilisé pour la recherche et le choix de l'icône. */
    val haystack: String by lazy {
        (listOf(label, hostname, model, osGuess, vendor, ip, mac) + names.values).joinToString(" ").lowercase()
    }
}

data class Link(
    val id: String, val a: String, val b: String, val kind: String, val status: String,
    val confidence: Double, val explanation: String,
)

data class ScanInfo(
    val running: Boolean, val phase: String, val progress: Double, val cidr: String, val error: String?,
)

data class AiState(
    val state: String, val message: String, val summary: String, val provider: String,
    val model: String, val progress: Double, val configured: Boolean,
)

data class WifiInfo(val ssid: String, val bssid: String, val signal: String, val channel: String, val note: String)

data class RemoteNet(val network: String, val via: String, val source: String, val reachable: Boolean)

data class LogLine(val t: Double, val msg: String)

data class Snapshot(
    val version: Int,
    val scan: ScanInfo,
    val devices: List<Device>,
    val links: List<Link>,
    val ai: AiState,
    val wifi: WifiInfo?,
    val platform: String,
    val localIp: String,
    val gateway: String,
    val network: String,
    val remoteNets: List<RemoteNet>,
    val log: List<LogLine>,
) {
    val byId: Map<String, Device> by lazy { devices.associateBy { it.id } }

    companion object {
        fun parse(o: JSONObject): Snapshot {
            val ctx = o.optJSONObject("context") ?: JSONObject()
            val s = o.optJSONObject("scan") ?: JSONObject()
            val ai = o.optJSONObject("ai") ?: JSONObject()
            val w = ctx.optJSONObject("wifi")
            return Snapshot(
                version = o.optInt("version", -1),
                scan = ScanInfo(
                    s.optBoolean("running"), s.str("phase"), s.optDouble("progress", 0.0),
                    s.str("cidr"), s.str("error").ifEmpty { null },
                ),
                devices = o.optJSONArray("devices").objects().map(::parseDevice),
                links = o.optJSONArray("links").objects().map {
                    Link(it.str("id"), it.str("a"), it.str("b"), it.str("kind", "unknown"), it.str("status"),
                        it.optDouble("confidence", 0.0), it.str("explanation"))
                },
                ai = AiState(
                    ai.str("state", "idle"), ai.str("message"), ai.str("summary"), ai.str("provider"),
                    ai.str("model"), ai.optDouble("progress", 0.0), ai.optBoolean("configured", false),
                ),
                wifi = w?.let { WifiInfo(it.str("ssid"), it.str("bssid"), it.str("signal"), it.str("channel"), it.str("note")) },
                platform = ctx.str("platform"),
                localIp = ctx.str("local_ip"),
                gateway = ctx.str("gateway"),
                network = ctx.str("network"),
                remoteNets = ctx.optJSONArray("remote_networks").objects().map {
                    RemoteNet(it.str("network"), it.str("via").ifEmpty { it.str("router_ip") },
                        it.optJSONArray("sources").strings().joinToString(", "), it.optBoolean("reachable", false))
                },
                log = o.optJSONArray("log").objects().map { LogLine(it.optDouble("t", 0.0), it.str("msg")) },
            )
        }

        private fun parseDevice(d: JSONObject): Device {
            val ai = d.optJSONObject("ai")?.takeIf { it.has("role") || it.has("device_type") }
            val raw = d.optJSONObject("raw") ?: JSONObject()
            val services = buildList {
                d.optJSONObject("mdns")?.optJSONArray("services")?.let { a -> for (i in 0 until a.length()) add(a.optString(i)) }
                d.optJSONObject("ssdp")?.let { s -> s.str("friendlyName").takeIf { it.isNotEmpty() }?.let { add("UPnP : $it") } }
                d.optJSONArray("services")?.let { a -> for (i in 0 until a.length()) add(a.opt(i).toString()) }
            }.distinct()
            return Device(
                id = d.str("id"), ip = d.str("ip"), mac = d.str("mac"), label = d.str("label").ifEmpty { d.str("ip") },
                hostname = d.str("hostname"), vendor = d.str("vendor"), vendorCat = d.str("vendor_cat"),
                model = d.str("model"), osGuess = d.str("os_guess"), role = d.str("role", "host"),
                roleConf = d.optDouble("role_conf", 0.0),
                evidence = d.optJSONArray("role_evidence").objects().map {
                    Evidence(it.str("source"), it.str("detail"), it.optDouble("weight", 0.0))
                },
                alive = d.optBoolean("alive"),
                rttAvg = d.optNum("rtt_avg"), jitter = d.optNum("jitter"), ttl = d.optNum("ttl")?.toInt(),
                ports = d.optJSONObject("ports").strMap(), names = d.optJSONObject("names").strMap(),
                sources = d.optJSONArray("sources").strings(),
                isLocal = d.optBoolean("is_local"), isGateway = d.optBoolean("is_gateway"),
                synthetic = d.optBoolean("synthetic"), randomMac = d.optBoolean("random_mac"),
                ai = ai?.let {
                    AiVerdict(it.str("role"), it.str("device_type"), it.optDouble("confidence", 0.0), it.str("os"),
                        it.str("vendor"), it.str("device_model"), it.str("reason"), it.str("llm"))
                },
                deviceTypeHint = raw.str("device_type"),
                services = services,
                remote = raw.optJSONObject("remote"),
                raw = raw,
            )
        }
    }
}

// ---- Petits utilitaires JSON tolérants (null, types inattendus) ----
fun JSONObject.str(key: String, def: String = ""): String =
    if (!has(key) || isNull(key)) def else opt(key)?.toString() ?: def

fun JSONObject.optNum(key: String): Double? =
    if (!has(key) || isNull(key)) null else optDouble(key).takeIf { !it.isNaN() }

fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).map { optString(it) }

fun JSONObject?.strMap(): Map<String, String> =
    if (this == null) emptyMap() else keys().asSequence().associateWith { str(it) }
