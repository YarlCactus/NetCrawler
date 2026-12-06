package org.netcrawler.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.Device
import org.netcrawler.app.Snapshot

private fun ipKey(ip: String): Long =
    ip.split(".").takeIf { it.size == 4 }?.fold(0L) { acc, p -> acc * 256 + (p.toLongOrNull() ?: 0) } ?: Long.MAX_VALUE

fun sortDevices(list: List<Device>): List<Device> = list.sortedWith(
    compareBy<Device>({ if (it.isLocal) 0 else 1 }, { INFRA_ROLES.indexOf(it.role).let { i -> if (i < 0) 99 else i } }, { ipKey(it.ip) }),
)

@Composable
fun DevicesScreen(snap: Snapshot?, onSelect: (Device) -> Unit, modifier: Modifier = Modifier) {
    var query by rememberSaveable { mutableStateOf("") }
    var roleFilter by rememberSaveable { mutableStateOf<String?>(null) }
    val all = remember(snap?.version) { sortDevices(snap?.devices?.filter { it.role != "internet" } ?: emptyList()) }
    val counts = remember(all) { all.groupingBy { it.role }.eachCount() }
    val q = query.trim().lowercase()
    val shown = all.filter { (roleFilter == null || it.role == roleFilter) && (q.isEmpty() || q in it.haystack) }

    Column(modifier.fillMaxSize()) {
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            placeholder = { Text("IP, nom, fabricant, modèle…") },
            leadingIcon = { Icon(strokeIcon("search"), null, Modifier.size(18.dp)) },
            singleLine = true, shape = RoundedCornerShape(14.dp),
            colors = OutlinedTextFieldDefaults.colors(unfocusedBorderColor = NC.line, unfocusedContainerColor = NC.surface,
                focusedContainerColor = NC.surface),
        )
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            FilterChip(selected = roleFilter == null, onClick = { roleFilter = null },
                label = { Text("Tous · ${all.size}") })
            ROLES.keys.filter { it in counts }.forEach { r ->
                val st = roleStyle(r)
                FilterChip(
                    selected = roleFilter == r, onClick = { roleFilter = if (roleFilter == r) null else r },
                    label = { Text("${st.label} · ${counts[r]}") },
                    leadingIcon = { Box(Modifier.size(8.dp).clip(RoundedCornerShape(4.dp)).background(st.color)) },
                    colors = FilterChipDefaults.filterChipColors(selectedContainerColor = st.color.copy(alpha = 0.22f)),
                )
            }
        }
        LazyColumn(
            contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(shown, key = { it.id }) { d -> DeviceRow(d) { onSelect(d) } }
            if (shown.isEmpty()) item {
                Text(if (all.isEmpty()) "Aucun appareil pour l'instant" else "Aucun résultat",
                    color = NC.muted, modifier = Modifier.padding(24.dp))
            }
        }
    }
}

@Composable
fun DeviceTile(d: Device, size: Int = 44) {
    val c = roleStyle(d.role).color
    Box(
        Modifier.size(size.dp).clip(RoundedCornerShape((size * 0.28f).dp)).background(c.copy(alpha = 0.14f))
            .border(1.5.dp, c.copy(alpha = 0.9f), RoundedCornerShape((size * 0.28f).dp)),
        contentAlignment = Alignment.Center,
    ) { Icon(strokeIcon(iconOf(d)), null, tint = c, modifier = Modifier.size((size * 0.55f).dp)) }
}

@Composable
private fun DeviceRow(d: Device, onClick: () -> Unit) {
    val st = roleStyle(d.role)
    Surface(
        onClick = onClick, shape = RoundedCornerShape(16.dp), color = NC.surface,
        modifier = Modifier.fillMaxWidth().border(1.dp, NC.line, RoundedCornerShape(16.dp)),
    ) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            DeviceTile(d)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(d.label, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false))
                    if (d.ai != null) Text("  ✦", color = NC.violet, fontSize = 13.sp)
                }
                Text(
                    listOf(d.ip, d.vendor.ifEmpty { d.model }).filter { it.isNotEmpty() }.joinToString(" · "),
                    style = monoSmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                Text(typeLabel(d), color = st.color, fontSize = 12.sp)
            }
            Column(horizontalAlignment = Alignment.End) {
                Text("${(d.roleConf * 100).toInt()} %", color = NC.text, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                d.rttAvg?.let { Text("${"%.1f".format(it)} ms", style = monoSmall) }
            }
        }
    }
}

/** Pastille de rôle cliquable réutilisée dans la fiche. */
@Composable
fun RolePill(role: String, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    val st = roleStyle(role)
    Box(
        modifier.clip(RoundedCornerShape(50)).background(st.color.copy(alpha = 0.18f))
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) { Text(st.label, color = st.color, fontSize = 12.sp, fontWeight = FontWeight.Medium) }
}
