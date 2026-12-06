package org.netcrawler.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.Snapshot
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun Card(title: String, icon: String? = null, accent: Color = NC.cyan, content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(NC.surface)
            .border(1.dp, NC.line, RoundedCornerShape(18.dp)).padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (icon != null) {
                Icon(strokeIcon(icon), null, tint = accent, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
            }
            Text(title, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
        }
        Spacer(Modifier.size(10.dp))
        content()
    }
}

@Composable
fun NetworkScreen(snap: Snapshot?, onAnalyze: () -> Unit, onAiSettings: () -> Unit, modifier: Modifier = Modifier) {
    val fmt = SimpleDateFormat("HH:mm:ss", Locale.FRANCE)
    LazyColumn(
        modifier.fillMaxSize(), contentPadding = PaddingValues(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card("Wi-Fi", "wifi", NC.violet) {
                val w = snap?.wifi
                if (w == null || (w.ssid.isEmpty() && w.bssid.isEmpty())) {
                    Text(w?.note?.ifEmpty { null } ?: "Informations Wi-Fi indisponibles", color = NC.muted, fontSize = 13.sp)
                } else {
                    Text(w.ssid.ifEmpty { "SSID masqué" }, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.size(6.dp))
                    Info("Borne (BSSID)", w.bssid, mono = true)
                    Info("Signal", w.signal)
                    Info("Canal", w.channel)
                }
            }
        }
        item {
            Card("Ce réseau", "network") {
                Info("Réseau", snap?.network ?: "", mono = true)
                Info("Mon adresse", snap?.localIp ?: "", mono = true)
                Info("Passerelle", snap?.gateway ?: "", mono = true)
                Info("Appareils", snap?.devices?.count { !it.synthetic && it.role != "internet" }?.toString() ?: "")
                Info("Système", snap?.platform ?: "")
            }
        }
        item {
            val ai = snap?.ai
            Card("Analyse IA", "sparkle", NC.violet) {
                Text(ai?.message?.ifEmpty { null } ?: "L'IA relit les indices collectés pour préciser le type de chaque appareil.",
                    color = NC.text, fontSize = 13.sp)
                if (ai?.state == "running") {
                    LinearProgressIndicator(progress = { ai.progress.toFloat() }, color = NC.violet,
                        trackColor = NC.surface2, modifier = Modifier.fillMaxWidth().padding(top = 10.dp))
                }
                if (!ai?.summary.isNullOrEmpty()) {
                    Text(ai!!.summary, color = NC.muted, fontSize = 13.sp, modifier = Modifier.padding(top = 10.dp))
                }
                Row(Modifier.padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onAnalyze, enabled = ai?.state != "running" && (snap?.devices?.isNotEmpty() == true),
                        colors = ButtonDefaults.buttonColors(containerColor = NC.violet, contentColor = Color(0xFF1B1038)),
                    ) { Text("✦ Analyser") }
                    OutlinedButton(onClick = onAiSettings) { Text("Réglages") }
                }
            }
        }
        val rn = snap?.remoteNets ?: emptyList()
        item {
            Card("Autres réseaux privés", "network", NC.green) {
                if (rn.isEmpty()) Text("Aucun réseau privé détecté au-delà de celui-ci.", color = NC.muted, fontSize = 13.sp)
                rn.forEach { n ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(if (n.reachable) NC.green else NC.muted))
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(n.network, fontFamily = Mono, fontSize = 14.sp)
                            Text(listOf(n.via.takeIf { it.isNotEmpty() }?.let { "via $it" }, n.source.ifEmpty { null })
                                .filterNotNull().joinToString(" · "), color = NC.muted, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
        item { Text("JOURNAL", color = NC.muted, fontSize = 11.sp, letterSpacing = 1.2.sp, modifier = Modifier.padding(top = 6.dp)) }
        items(snap?.log?.reversed()?.take(80) ?: emptyList()) { l ->
            Row(Modifier.fillMaxWidth()) {
                Text(fmt.format(Date((l.t * 1000).toLong())), style = monoSmall, modifier = Modifier.width(70.dp))
                Text(l.msg, color = NC.text, fontSize = 12.sp)
            }
        }
    }
}
