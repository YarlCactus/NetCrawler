package org.netcrawler.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.ScanViewModel

private data class Tab(val title: String, val icon: String)

private val TABS = listOf(Tab("Carte", "map"), Tab("Appareils", "list"), Tab("Réseau", "wifi"))

@Composable
fun NetCrawlerApp(vm: ScanViewModel) {
    val snap by vm.snapshot.collectAsState()
    val error by vm.error.collectAsState()
    val aiSettings by vm.aiSettings.collectAsState()
    var tab by rememberSaveable { mutableStateOf(0) }
    var selectedId by rememberSaveable { mutableStateOf<String?>(null) }
    var showAi by remember { mutableStateOf(false) }
    val snackbar = remember { SnackbarHostState() }

    LaunchedEffect(error) {
        error?.let { snackbar.showSnackbar(it); vm.dismissError() }
    }

    val running = snap?.scan?.running == true
    Scaffold(
        containerColor = NC.bg,
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            Surface(color = NC.bg) {
                Column(Modifier.statusBarsPadding()) {
                    Row(Modifier.fillMaxWidth().padding(start = 18.dp, end = 10.dp, top = 8.dp, bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(buildAnnotatedString {
                                append("Net")
                                withStyle(SpanStyle(color = NC.cyan)) { append("Crawler") }
                            }, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                            val sub = listOfNotNull(
                                snap?.wifi?.ssid?.takeIf { it.isNotEmpty() },
                                snap?.network?.takeIf { it.isNotEmpty() },
                            ).joinToString(" · ")
                            if (sub.isNotEmpty()) Text(sub, color = NC.muted, fontSize = 12.sp, maxLines = 1)
                        }
                        IconButton(onClick = { showAi = true }) {
                            Icon(strokeIcon("sparkle"), "Analyse IA", tint = NC.violet)
                        }
                        Button(
                            onClick = { if (running) vm.cancel() else vm.scan() },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (running) NC.surface2 else NC.cyan,
                                contentColor = if (running) NC.text else Color(0xFF04131A),
                            ),
                        ) {
                            Icon(strokeIcon(if (running) "stop" else "scan"), null, Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (running) "Arrêter" else "Scanner")
                        }
                    }
                    AnimatedVisibility(running) {
                        Column(Modifier.padding(horizontal = 18.dp).padding(bottom = 8.dp)) {
                            LinearProgressIndicator(
                                progress = { ((snap?.scan?.progress ?: 0.0) / 100.0).toFloat().coerceIn(0f, 1f) },
                                color = NC.cyan, trackColor = NC.surface2, modifier = Modifier.fillMaxWidth(),
                            )
                            Text(snap?.scan?.phase ?: "", color = NC.muted, fontSize = 12.sp, maxLines = 1,
                                overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 4.dp))
                        }
                    }
                }
            }
        },
        bottomBar = {
            NavigationBar(containerColor = NC.surface) {
                TABS.forEachIndexed { i, t ->
                    NavigationBarItem(
                        selected = tab == i, onClick = { tab = i },
                        icon = { Icon(strokeIcon(t.icon), t.title, Modifier.size(22.dp)) },
                        label = { Text(t.title) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = NC.cyan, selectedTextColor = NC.cyan, indicatorColor = NC.cyan.copy(alpha = 0.14f),
                            unselectedIconColor = NC.muted, unselectedTextColor = NC.muted,
                        ),
                    )
                }
            }
        },
    ) { pad ->
        val m = Modifier.padding(pad)
        when (tab) {
            0 -> MapScreen(snap, selectedId, { selectedId = it?.id }, m)
            1 -> DevicesScreen(snap, { selectedId = it.id }, m)
            else -> NetworkScreen(snap, vm::analyze, { showAi = true }, m)
        }
    }

    val s = snap
    val sel = selectedId?.let { s?.byId?.get(it) }
    if (s != null && sel != null) {
        DeviceSheet(sel, s, onDismiss = { selectedId = null }, onSelect = { selectedId = it.id })
    }
    val ai = aiSettings
    if (showAi && ai != null) {
        AiDialog(ai, onSave = { p, k, mdl, a ->
            vm.saveAi(p, k, mdl, a) { msg -> showAi = false; vm.toast(msg) }
        }, onDismiss = { showAi = false })
    }
}
