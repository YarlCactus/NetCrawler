package org.netcrawler.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.vector.VectorPainter
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.Device
import org.netcrawler.app.Snapshot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt
import kotlin.random.Random

/** Simulation de forces (répulsion entre nœuds, ressorts sur les liaisons, gravité vers le centre). */
private class SimNode(val id: String, var x: Float, var y: Float) {
    var vx = 0f
    var vy = 0f
}

private class Edge(val a: String, val b: String, val len: Float)

private class GraphSim(private val unit: Float) {
    val nodes = LinkedHashMap<String, SimNode>()
    var edges: List<Edge> = emptyList()
    var alpha = 1f
    private var signature = ""

    fun sync(s: Snapshot) {
        val ids = s.devices.map { it.id }
        val sig = ids.sorted().joinToString() + "|" + s.links.joinToString { it.id + it.kind }
        if (sig == signature) return
        signature = sig
        val neighbors = HashMap<String, MutableList<String>>()
        for (l in s.links) {
            neighbors.getOrPut(l.a) { mutableListOf() }.add(l.b)
            neighbors.getOrPut(l.b) { mutableListOf() }.add(l.a)
        }
        nodes.keys.retainAll(ids.toSet())
        for (d in s.devices) {
            if (d.id in nodes) continue
            // Nouveau nœud : près d'un voisin déjà placé (sinon autour du centre) pour une arrivée douce
            val anchor = neighbors[d.id]?.firstNotNullOfOrNull { nodes[it] }
            val r = unit * (if (anchor != null) 1.2f else 3f)
            val ang = Random.nextFloat() * 6.283f
            nodes[d.id] = SimNode(
                d.id, (anchor?.x ?: 0f) + r * kotlin.math.cos(ang), (anchor?.y ?: 0f) + r * kotlin.math.sin(ang),
            )
        }
        edges = s.links.filter { it.a in nodes && it.b in nodes }.map {
            val l = when (it.kind) {
                "ethernet" -> 2.4f; "wifi" -> 2.9f; "bluetooth" -> 1.8f; "routed" -> 3.2f
                "virtual" -> 2.2f; else -> 3.0f
            }
            Edge(it.a, it.b, l * unit)
        }
        alpha = max(alpha, 0.7f)
    }

    /** Un pas de simulation ; renvoie false quand la carte est stabilisée. */
    fun step(): Boolean {
        if (alpha < 0.004f) return false
        val list = nodes.values.toList()
        val rep = unit * unit * 9f
        for (i in list.indices) {
            val a = list[i]
            for (j in i + 1 until list.size) {
                val b = list[j]
                var dx = a.x - b.x
                var dy = a.y - b.y
                var d2 = dx * dx + dy * dy
                if (d2 < 1f) {
                    dx = Random.nextFloat() - 0.5f; dy = Random.nextFloat() - 0.5f; d2 = 1f
                }
                if (d2 > rep * 16) continue
                val f = rep / d2 * alpha
                val d = sqrt(d2)
                a.vx += dx / d * f; a.vy += dy / d * f
                b.vx -= dx / d * f; b.vy -= dy / d * f
            }
        }
        for (e in edges) {
            val a = nodes[e.a] ?: continue
            val b = nodes[e.b] ?: continue
            val dx = b.x - a.x
            val dy = b.y - a.y
            val d = max(1f, sqrt(dx * dx + dy * dy))
            val f = (d - e.len) * 0.08f * alpha
            a.vx += dx / d * f; a.vy += dy / d * f
            b.vx -= dx / d * f; b.vy -= dy / d * f
        }
        for (n in list) {
            n.vx -= n.x * 0.012f * alpha
            n.vy -= n.y * 0.012f * alpha
            n.vx *= 0.62f; n.vy *= 0.62f
            n.x += n.vx.coerceIn(-unit, unit)
            n.y += n.vy.coerceIn(-unit, unit)
        }
        alpha *= 0.985f
        return true
    }

    fun bounds(): FloatArray? {
        if (nodes.isEmpty()) return null
        var x0 = Float.MAX_VALUE; var y0 = Float.MAX_VALUE; var x1 = -Float.MAX_VALUE; var y1 = -Float.MAX_VALUE
        for (n in nodes.values) {
            x0 = min(x0, n.x); y0 = min(y0, n.y); x1 = max(x1, n.x); y1 = max(y1, n.y)
        }
        return floatArrayOf(x0, y0, x1, y1)
    }
}

@Composable
fun MapScreen(snap: Snapshot?, selected: String?, onSelect: (Device?) -> Unit, modifier: Modifier = Modifier) {
    val density = LocalDensity.current
    val unit = with(density) { 46.dp.toPx() }
    val tile = with(density) { 44.dp.toPx() }
    val sim = remember { GraphSim(unit) }
    var tick by remember { mutableIntStateOf(0) }
    var zoom by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    var canvasSize by remember { mutableStateOf(Size.Zero) }
    var userMoved by remember { mutableStateOf(false) }
    val measurer = rememberTextMeasurer()
    val painters: Map<String, VectorPainter> = DEVICE_PATHS.keys.associateWith { rememberVectorPainter(strokeIcon(it)) }

    fun fit() {
        val b = sim.bounds() ?: return
        if (canvasSize.width <= 0f) return
        val pad = tile * 1.6f
        val w = max(b[2] - b[0] + pad * 2, 1f)
        val h = max(b[3] - b[1] + pad * 2, 1f)
        zoom = min(canvasSize.width / w, canvasSize.height / h).coerceIn(0.25f, 1.6f)
        offset = Offset(
            canvasSize.width / 2 - (b[0] + b[2]) / 2 * zoom,
            canvasSize.height / 2 - (b[1] + b[3]) / 2 * zoom,
        )
    }

    LaunchedEffect(snap?.version) { snap?.let { sim.sync(it); tick++ } }
    LaunchedEffect(Unit) {
        var frames = 0
        while (true) {
            withFrameNanos { }
            if (sim.step()) {
                frames++
                // Tant que l'utilisateur n'a pas touché la vue, elle suit la mise en place du graphe
                if (!userMoved && frames % 6 == 0) fit()
                tick++
            }
        }
    }

    val byId = snap?.byId ?: emptyMap()
    Box(modifier.fillMaxSize()) {
        Canvas(
            Modifier
                .fillMaxSize()
                .pointerInput(Unit) {
                    detectTransformGestures { centroid, pan, gz, _ ->
                        userMoved = true
                        val nz = (zoom * gz).coerceIn(0.2f, 4f)
                        offset = centroid - (centroid - offset) * (nz / zoom) + pan
                        zoom = nz
                    }
                }
                .pointerInput(snap?.version) {
                    detectTapGestures(
                        onTap = { p ->
                            val w = (p - offset) / zoom
                            val hit = sim.nodes.values.minByOrNull { (it.x - w.x) * (it.x - w.x) + (it.y - w.y) * (it.y - w.y) }
                            val ok = hit != null && kotlin.math.abs(hit.x - w.x) < tile * 0.75f &&
                                kotlin.math.abs(hit.y - w.y) < tile * 0.95f
                            onSelect(if (ok) byId[hit!!.id] else null)
                        },
                        onDoubleTap = { userMoved = false; fit() },
                    )
                },
        ) {
            canvasSize = size
            if (tick < 0) return@Canvas // lecture de tick : redessine à chaque pas de la simulation
            drawGrid(offset, zoom)
            withTransform({
                translate(offset.x, offset.y)
                scale(zoom, zoom, Offset.Zero)
            }) {
                // Liaisons : couleur par type, pointillés si déduites
                for (l in snap?.links ?: emptyList()) {
                    val a = sim.nodes[l.a] ?: continue
                    val b = sim.nodes[l.b] ?: continue
                    val st = kindStyle(l.kind)
                    val hot = selected != null && (l.a == selected || l.b == selected)
                    drawLine(
                        color = st.color.copy(alpha = if (hot) 0.95f else 0.25f + 0.45f * l.confidence.toFloat()),
                        start = Offset(a.x, a.y), end = Offset(b.x, b.y),
                        strokeWidth = (if (hot) 3.2f else 2f) * density.density / zoom.coerceAtLeast(0.6f),
                        cap = StrokeCap.Round,
                        pathEffect = if (l.status == "confirmed") null else PathEffect.dashPathEffect(floatArrayOf(10f, 9f)),
                    )
                }
                // Nœuds : tuile arrondie, bordure à la couleur du rôle, icône du type d'appareil
                for (n in sim.nodes.values) {
                    val d = byId[n.id] ?: continue
                    val c = roleStyle(d.role).color
                    val sel = n.id == selected
                    val tl = Offset(n.x - tile / 2, n.y - tile / 2)
                    if (sel || d.isLocal) {
                        drawRoundRect(c.copy(alpha = 0.22f), tl - Offset(tile * 0.18f, tile * 0.18f),
                            Size(tile * 1.36f, tile * 1.36f), CornerRadius(tile * 0.36f))
                    }
                    drawRoundRect(NC.surface, tl, Size(tile, tile), CornerRadius(tile * 0.28f))
                    drawRoundRect(c.copy(alpha = 0.16f), tl, Size(tile, tile), CornerRadius(tile * 0.28f))
                    drawRoundRect(c.copy(alpha = if (d.alive || d.synthetic) 1f else 0.45f), tl, Size(tile, tile),
                        CornerRadius(tile * 0.28f), style = Stroke(width = if (sel) 3.5f * density.density else 1.6f * density.density))
                    val p = painters[iconOf(d)] ?: painters.getValue("unknown")
                    val isz = tile * 0.56f
                    translate(n.x - isz / 2, n.y - isz / 2) {
                        with(p) { draw(Size(isz, isz), colorFilter = ColorFilter.tint(c)) }
                    }
                    if (d.ai != null) {
                        drawCircle(NC.violet, tile * 0.11f, Offset(n.x + tile / 2 - 2f, n.y - tile / 2 + 2f))
                    }
                }
            }
            // Libellés en coordonnées écran : taille de texte constante quel que soit le zoom
            if (zoom > 0.45f) {
                val nameStyle = TextStyle(color = NC.text, fontSize = 11.sp)
                val ipStyle = TextStyle(color = NC.muted, fontSize = 9.5.sp, fontFamily = Mono)
                val maxW = (tile * 2.6f * max(zoom, 0.8f)).toInt()
                for (n in sim.nodes.values) {
                    val d = byId[n.id] ?: continue
                    val sx = n.x * zoom + offset.x
                    val sy = (n.y + tile / 2) * zoom + offset.y + 4f
                    if (sx < -200 || sx > size.width + 200 || sy < -60 || sy > size.height + 60) continue
                    val name = measurer.measure(d.label, nameStyle, overflow = TextOverflow.Ellipsis, maxLines = 1,
                        constraints = Constraints(maxWidth = maxW))
                    drawText(name, topLeft = Offset(sx - name.size.width / 2, sy))
                    if (zoom > 0.7f && d.ip.isNotEmpty() && !d.synthetic) {
                        val ip = measurer.measure(d.ip, ipStyle)
                        drawText(ip, topLeft = Offset(sx - ip.size.width / 2, sy + name.size.height))
                    }
                }
            }
        }

        if (snap == null || snap.devices.isEmpty()) {
            Column(Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(if (snap?.scan?.running == true) "Exploration du réseau…" else "Lancez un scan",
                    color = NC.muted)
            }
        }
        SmallFloatingActionButton(
            onClick = { userMoved = false; fit() },
            modifier = Modifier.align(Alignment.BottomEnd).padding(16.dp),
            containerColor = NC.surface2, contentColor = NC.text,
        ) { Icon(strokeIcon("fit"), "Ajuster", Modifier.size(20.dp)) }
        Legend(Modifier.align(Alignment.BottomStart).padding(12.dp))
    }
}

private fun DrawScope.drawGrid(offset: Offset, zoom: Float) {
    val step = 34f * density * zoom
    if (step < 8f) return
    val c = Color(0xFF1A2540)
    var x = offset.x % step
    while (x < size.width) {
        var y = offset.y % step
        while (y < size.height) {
            drawCircle(c, 1.3f * density, Offset(x, y))
            y += step
        }
        x += step
    }
}

@Composable
private fun Legend(modifier: Modifier) {
    Column(modifier) {
        listOf("ethernet", "wifi", "routed").forEach { k ->
            val st = kindStyle(k)
            Text("━ ${st.label}", color = st.color.copy(alpha = 0.85f), fontSize = 10.sp)
        }
        Text("┄ déduite", color = NC.muted, fontSize = 10.sp)
    }
}
