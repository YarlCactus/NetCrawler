package org.netcrawler.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.netcrawler.app.AiSettings

@Composable
fun AiDialog(s: AiSettings, onSave: (provider: String, key: String?, model: String, auto: Boolean) -> Unit, onDismiss: () -> Unit) {
    var provider by remember { mutableStateOf(s.provider) }
    var key by remember { mutableStateOf("") }
    var model by remember { mutableStateOf(s.model) }
    var auto by remember { mutableStateOf(s.auto) }
    var menu by remember { mutableStateOf(false) }
    val uri = LocalUriHandler.current
    val labels = mapOf("auto" to "Automatique", "off" to "Désactivée") + s.providers.associate { it.id to it.label }
    val p = s.providers.firstOrNull { it.id == provider }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = NC.surface,
        title = { Text("✦ Analyse IA") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("Un modèle de langage gratuit relit les indices collectés pour préciser le type de chaque appareil.",
                    color = NC.muted, fontSize = 13.sp)
                Spacer(Modifier.size(14.dp))
                Box {
                    OutlinedButton(onClick = { menu = true }, modifier = Modifier.fillMaxWidth()) {
                        Text(labels[provider] ?: provider, Modifier.weight(1f))
                        Icon(strokeIcon("chevron"), null, Modifier.size(18.dp))
                    }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        labels.forEach { (id, label) ->
                            DropdownMenuItem(text = { Text(label) }, onClick = { provider = id; menu = false })
                        }
                    }
                }
                if (p != null && !p.local) {
                    Spacer(Modifier.size(10.dp))
                    OutlinedTextField(
                        value = key, onValueChange = { key = it }, singleLine = true,
                        label = { Text(if (s.keySet && provider == s.provider) "Clé API (${s.keyHint})" else "Clé API gratuite") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (p.keyUrl.isNotEmpty()) {
                        TextButton(onClick = { uri.openUri(p.keyUrl) }) { Text("Obtenir une clé : ${p.keyUrl.removePrefix("https://")}", fontSize = 12.sp) }
                    }
                }
                if (provider != "off") {
                    Spacer(Modifier.size(6.dp))
                    OutlinedTextField(
                        value = model, onValueChange = { model = it }, singleLine = true,
                        label = { Text("Modèle (vide = ${p?.model?.ifEmpty { null } ?: "recommandé"})") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(Modifier.fillMaxWidth().padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("Lancer après chaque scan", Modifier.weight(1f), fontSize = 14.sp)
                        Switch(checked = auto, onCheckedChange = { auto = it })
                    }
                }
                Spacer(Modifier.size(10.dp))
                Text("Envoyé au fournisseur : noms d'hôte, fabricants, préfixe MAC, ports et services. La clé reste sur ce téléphone.",
                    color = NC.muted, fontSize = 12.sp)
                if (s.resolved.isNotEmpty()) Text("Actif : ${s.resolved}", color = NC.violet, fontSize = 12.sp,
                    modifier = Modifier.padding(top = 6.dp))
            }
        },
        confirmButton = {
            Button(onClick = { onSave(provider, key.ifBlank { null }, model, auto) }) { Text("Enregistrer") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Fermer") } },
    )
}
