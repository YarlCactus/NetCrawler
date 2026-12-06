package org.netcrawler.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.Device
import org.netcrawler.app.Snapshot
import org.netcrawler.app.str

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceSheet(d: Device, snap: Snapshot, onDismiss: () -> Unit, onSelect: (Device) -> Unit) {
    ModalBottomSheet(
        onDismissRequest = onDismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = false),
        containerColor = NC.surface,
    ) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 32.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                DeviceTile(d, 56)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(d.label, style = androidx.compose.material3.MaterialTheme.typography.titleLarge)
                    Text(typeLabel(d), color = roleStyle(d.role).color, fontSize = 14.sp)
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                RolePill(d.role)
                Spacer(Modifier.width(10.dp))
                Text("Confiance ${(d.roleConf * 100).toInt()} %", color = NC.muted, fontSize = 13.sp)
            }
            LinearProgressIndicator(
                progress = { d.roleConf.toFloat() }, color = roleStyle(d.role).color, trackColor = NC.surface2,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp).height(5.dp).clip(RoundedCornerShape(3.dp)),
            )

            d.remote?.let { rn ->
                Section("Réseau privé distant")
                Info("Réseau", rn.str("network"))
                Info("Joignable via", rn.str("via"))
                Info("Sources", rn.optJSONArray("sources")?.let { a -> (0 until a.length()).joinToString { a.optString(it) } } ?: "")
            }

            Section("Identité")
            Info("Adresse IP", d.ip, mono = true)
            Info("Adresse MAC", d.mac.ifEmpty { if (d.isLocal) "masquée par Android" else "inaccessible sur Android" }, mono = d.mac.isNotEmpty())
            Info("Fabricant", d.vendor)
            Info("Modèle", d.model)
            Info("Système", d.osGuess)
            d.names.filterValues { it.isNotEmpty() && it != d.label }.forEach { (k, v) -> Info("Nom $k", v) }
            d.rttAvg?.let { Info("Latence", "${"%.1f".format(it)} ms" + (d.jitter?.let { j -> " ± ${"%.1f".format(j)}" } ?: "")) }
            d.ttl?.let { Info("TTL", it.toString()) }
            d.raw.str("alive_proof").takeIf { it.isNotEmpty() }?.let { Info("Détecté par", it) }
            if (d.sources.isNotEmpty()) Info("Sources", d.sources.joinToString(", "))

            d.ai?.let { ai ->
                Section("✦ Analyse IA")
                Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(NC.violet.copy(alpha = 0.1f)).padding(12.dp)) {
                    Column {
                        Text(TYPE_LABELS[ai.deviceType] ?: ai.deviceType.ifEmpty { roleStyle(ai.role).label },
                            color = NC.violet, fontWeight = FontWeight.SemiBold)
                        if (ai.reason.isNotEmpty()) Text(ai.reason, color = NC.text, fontSize = 13.sp, modifier = Modifier.padding(top = 4.dp))
                        Text(listOf(ai.os, ai.model, "confiance ${(ai.confidence * 100).toInt()} %", ai.llm)
                            .filter { it.isNotEmpty() }.joinToString(" · "), color = NC.muted, fontSize = 12.sp,
                            modifier = Modifier.padding(top = 6.dp))
                    }
                }
            }

            if (d.evidence.isNotEmpty()) {
                Section("Pourquoi ce rôle")
                d.evidence.sortedByDescending { it.weight }.forEach { e ->
                    Row(Modifier.padding(vertical = 5.dp), verticalAlignment = Alignment.Top) {
                        Box(Modifier.padding(top = 6.dp).width(28.dp).height(5.dp).clip(RoundedCornerShape(3.dp)).background(NC.surface2)) {
                            Box(Modifier.fillMaxWidth(e.weight.toFloat().coerceIn(0.05f, 1f)).height(5.dp).background(NC.cyan))
                        }
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(e.source, color = NC.cyan, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                            Text(e.detail, color = NC.text, fontSize = 13.sp)
                        }
                    }
                }
            }

            if (d.ports.isNotEmpty() || d.services.isNotEmpty()) {
                Section("Ports et services")
                Chips(d.ports.entries.sortedBy { it.key.toIntOrNull() ?: 0 }.map { (p, b) -> if (b.isEmpty()) p else "$p · $b" } + d.services)
            }

            val links = snap.links.filter { it.a == d.id || it.b == d.id }
            if (links.isNotEmpty()) {
                Section("Liaisons")
                links.forEach { l ->
                    val other = snap.byId[if (l.a == d.id) l.b else l.a] ?: return@forEach
                    val k = kindStyle(l.kind)
                    androidx.compose.material3.Surface(
                        onClick = { onSelect(other) }, color = NC.surface2, shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                    ) {
                        Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                            DeviceTile(other, 32)
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(other.label, fontSize = 14.sp)
                                Text("${k.label} · ${if (l.status == "confirmed") "confirmée" else "déduite"} · ${(l.confidence * 100).toInt()} %",
                                    color = k.color, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun Section(title: String) {
    Text(title.uppercase(), color = NC.muted, fontSize = 11.sp, letterSpacing = 1.2.sp, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 22.dp, bottom = 8.dp))
}

@Composable
fun Info(k: String, v: String, mono: Boolean = false) {
    if (v.isEmpty()) return
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(k, color = NC.muted, fontSize = 13.sp, modifier = Modifier.width(118.dp))
        Text(v, color = NC.text, fontSize = 13.sp, fontFamily = if (mono) Mono else null)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Chips(items: List<String>) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        items.forEach {
            Box(Modifier.clip(RoundedCornerShape(8.dp)).background(NC.surface2).padding(horizontal = 9.dp, vertical = 5.dp)) {
                Text(it, fontSize = 12.sp, fontFamily = Mono, color = NC.text)
            }
        }
    }
}
