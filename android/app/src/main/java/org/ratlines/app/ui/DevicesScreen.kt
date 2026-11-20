package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.ratlines.app.RatVM

@Composable
fun DevicesScreen(vm: RatVM) {
    val devs by vm.devices.collectAsState()
    val admin by vm.isAdmin.collectAsState()
    val lost by vm.lost.collectAsState()
    val alerts by vm.alerts.collectAsState()
    val status by vm.status.collectAsState()
    val community = status?.communityAlerts == true
    var confirm by remember { mutableStateOf<String?>(null) }
    var lostConfirm by remember { mutableStateOf<String?>(null) }
    var lines by remember { mutableStateOf<Pair<String, List<String>>?>(null) }
    var ask by remember { mutableStateOf<String?>(null) }
    var replyTo by remember { mutableStateOf<org.ratlines.app.AlertItem?>(null) }
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val myOwner = devs.firstOrNull { it.self }?.owner.orEmpty()
    val lostNames = lost.map { it.name }.toSet()
    LaunchedEffect(Unit) { vm.loadDevices() }

    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Devices", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp))
            Dim("Everything in the network this device can see. Admins can quarantine, restore or revoke from here.")
        }
        val others = alerts.filter { !it.mine }
        if (others.isNotEmpty()) {
            item { Text("Asking around", style = MaterialTheme.typography.titleLarge) }
            items(others, key = { "alert-" + it.id }) { a ->
                BfCard {
                    Text("${a.ownerName.ifEmpty { "Someone" }} lost “${a.device}”", fontWeight = FontWeight.SemiBold)
                    Text(a.message)
                    Secondary("I know something…", { replyTo = a })
                }
            }
        }
        if (lost.isNotEmpty()) {
            item { Text("Lost", style = MaterialTheme.typography.titleLarge) }
            items(lost, key = { "lost-" + it.name }) { l ->
                val mine = alerts.firstOrNull { it.mine && it.device == l.name }
                BfCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Dot(false)
                        Column(Modifier.weight(1f)) {
                            Text(l.name, fontWeight = FontWeight.SemiBold)
                            Dim("reported by ${l.reportedBy}" + if (l.reporting) " · reporting" else "")
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Secondary("Where is it?", { scope.launch { runCatching { vm.lostReports(l.name) }.onSuccess { lines = "Where ${l.name} reported from" to it }.onFailure { vm.notify(it.message) } } })
                        if (mine == null) Secondary("Ask around…", { ask = l.name })
                        else Secondary("Replies", { scope.launch { runCatching { vm.alertReplies(mine.id) }.onSuccess { lines = "Replies about ${l.name}" to it }.onFailure { vm.notify(it.message) } } })
                        Secondary("Found it", { vm.found(l.name) })
                    }
                }
            }
        }
        items(devs, key = { it.name }) { d ->
            BfCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Dot(if (d.revoked || d.quarantined) false else true)
                    Column(Modifier.weight(1f)) {
                        Text(d.name + if (d.self) "  (this phone)" else "", fontWeight = FontWeight.SemiBold)
                        Dim(listOf(d.meshIp, d.roles.joinToString(", "), d.owner).filter { it.isNotEmpty() }.joinToString(" · "))
                    }
                    if (d.revoked) Chip("revoked", danger = true) else if (d.quarantined) Chip("quarantined", danger = true)
                    if (!d.self && myOwner.isNotEmpty() && d.owner == myOwner && d.name !in lostNames) Secondary("Lost…", { lostConfirm = d.name })
                    if (admin && !d.self && !d.revoked) {
                        Box {
                            var open by remember { mutableStateOf(false) }
                            IconButton({ open = true }) { Icon(Icons.Default.MoreVert, "Actions") }
                            DropdownMenu(open, { open = false }) {
                                if (d.quarantined) DropdownMenuItem({ Text("Restore") }, { open = false; vm.deviceAction(d.name, "restore") })
                                else DropdownMenuItem({ Text("Quarantine") }, { open = false; vm.deviceAction(d.name, "quarantine") })
                                DropdownMenuItem({ Text("Revoke…", color = LocalPalette.current.red) }, { open = false; confirm = d.name })
                            }
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.padding(8.dp)) }
    }
    lostConfirm?.let { name ->
        AlertDialog(
            onDismissRequest = { lostConfirm = null },
            title = { Text("Report $name lost?") },
            text = { Text("It's cut off at once. When it's next online it wipes its keys and from then on reports where it is, readable only with your identity.") },
            confirmButton = { Secondary("Report it lost", { lostConfirm = null; vm.reportLost(name) }, danger = true) },
            dismissButton = { Secondary("Cancel", { lostConfirm = null }) },
        )
    }
    lines?.let { (title, ls) ->
        AlertDialog(
            onDismissRequest = { lines = null },
            title = { Text(title) },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (ls.isEmpty()) item { Dim("Nothing yet.") }
                    items(ls) { androidx.compose.foundation.text.selection.SelectionContainer { Text(it) } }
                }
            },
            confirmButton = { Secondary("Close", { lines = null }) },
        )
    }
    ask?.let { name ->
        var text by remember { mutableStateOf("") }
        var everyone by remember { mutableStateOf(community) }
        AlertDialog(
            onDismissRequest = { ask = null },
            title = { Text("Ask about $name") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Dim("Say what happened and what might help someone recognise it. Replies come only to you.")
                    Field(text, { text = it }, "Message", singleLine = false, minLines = 3)
                    if (community) Row(verticalAlignment = Alignment.CenterVertically) {
                        androidx.compose.material3.Checkbox(everyone, { everyone = it })
                        Text("The whole network")
                    }
                }
            },
            confirmButton = { Secondary("Send", { ask = null; vm.raiseAlert(name, text, everyone) }) },
            dismissButton = { Secondary("Cancel", { ask = null }) },
        )
    }
    replyTo?.let { a ->
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { replyTo = null },
            title = { Text("About “${a.device}”") },
            text = { Column { Dim("Only its owner can read this."); Field(text, { text = it }, "What you know", singleLine = false, minLines = 3) } },
            confirmButton = { Secondary("Send", { replyTo = null; vm.replyAlert(a.id, text) }) },
            dismissButton = { Secondary("Cancel", { replyTo = null }) },
        )
    }
    confirm?.let { name ->
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Revoke $name?") },
            text = { Text("It loses access everywhere, for good. It would have to be enrolled again.") },
            confirmButton = { Secondary("Revoke", { confirm = null; vm.deviceAction(name, "revoke") }, danger = true) },
            dismissButton = { Secondary("Cancel", { confirm = null }) },
        )
    }
}
