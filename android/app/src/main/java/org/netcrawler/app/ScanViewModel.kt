package org.netcrawler.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Réglages IA tels qu'exposés par le moteur (clé jamais renvoyée en clair). */
data class AiProvider(val id: String, val label: String, val model: String, val keyUrl: String, val local: Boolean)
data class AiSettings(
    val provider: String, val model: String, val url: String, val auto: Boolean,
    val keySet: Boolean, val keyHint: String, val providers: List<AiProvider>, val resolved: String,
)

class ScanViewModel(app: Application) : AndroidViewModel(app) {
    private var bridge: NetBridge? = null
    private val _snap = MutableStateFlow<Snapshot?>(null)
    val snapshot: StateFlow<Snapshot?> = _snap.asStateFlow()
    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()
    private val _ai = MutableStateFlow<AiSettings?>(null)
    val aiSettings: StateFlow<AiSettings?> = _ai.asStateFlow()

    private val ready = CompletableDeferred<NetBridge>()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                bridge = NetBridge(app).also { ready.complete(it) }
            } catch (e: Throwable) {
                _error.value = "Moteur Python indisponible : ${e.message}"
                ready.completeExceptionally(e)
                return@launch
            }
            loadAiSettings()
            poll()
        }
    }

    /** Interroge le moteur ; il ne renvoie un instantané complet que si sa version a changé. */
    private suspend fun poll() {
        var version = -1
        while (viewModelScope.isActive) {
            val b = bridge ?: return
            try {
                val o = b.state(version)
                if (o.optBoolean("changed", true)) {
                    val s = Snapshot.parse(o)
                    version = s.version
                    _snap.value = s
                }
            } catch (e: Throwable) {
                _error.value = "Lecture de l'état : ${e.message}"
            }
            delay(if (_snap.value?.scan?.running == true || _snap.value?.ai?.state == "running") 600 else 1500)
        }
    }

    private fun io(block: suspend (NetBridge) -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            val b = try {
                ready.await()
            } catch (e: Throwable) {
                return@launch
            }
            try {
                block(b)
            } catch (e: Throwable) {
                _error.value = e.message
            }
        }
    }

    fun scan(cidr: String = "") = io { b ->
        val r = b.startScan(cidr)
        if (!r.optBoolean("ok", true)) _error.value = r.str("error").ifEmpty { "Scan impossible" }
    }

    fun cancel() = io { it.cancel() }
    fun analyze() = io { b ->
        val r = b.runAi(true)
        if (r.has("error")) _error.value = r.str("error")
    }

    fun dismissError() {
        _error.value = null
    }

    /** Message bref affiché dans la barre de notification de l'application. */
    fun toast(msg: String) {
        _error.value = msg
    }

    private fun loadAiSettings() {
        val b = bridge ?: return
        _ai.value = parseAi(b.aiSettings())
    }

    fun saveAi(provider: String, key: String?, model: String, auto: Boolean, onDone: (String) -> Unit) = io { b ->
        val p = JSONObject().put("provider", provider).put("model", model).put("auto", auto)
        if (!key.isNullOrBlank()) p.put("key", key.trim())
        val r = b.setAiSettings(p)
        _ai.value = parseAi(b.aiSettings())
        withContext(Dispatchers.Main) { onDone(r.str("message").ifEmpty { if (r.has("error")) r.str("error") else "Enregistré" }) }
    }

    private fun parseAi(o: JSONObject): AiSettings {
        val provs = o.optJSONObject("providers") ?: JSONObject()
        val list = provs.keys().asSequence().map { id ->
            val p = provs.getJSONObject(id)
            AiProvider(id, p.str("label", id), p.str("model"), p.str("key_url"), p.optBoolean("local"))
        }.toList()
        val res = o.optJSONObject("resolved")
        return AiSettings(
            o.str("provider", "auto"), o.str("model"), o.str("url"), o.optBoolean("auto", true),
            o.optBoolean("key_set"), o.str("key_hint"), list,
            res?.let { r -> listOf(r.str("provider"), r.str("model")).filter { it.isNotEmpty() }.joinToString(" · ") } ?: "",
        )
    }
}
