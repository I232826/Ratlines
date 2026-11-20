package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.ratlines.app.RatVM
import org.ratlines.app.objects

/** What others share with this phone: credit, jobs on their machines, hidden services. */
@Composable
fun ShareScreen(vm: RatVM) {
    val credits by vm.credits.collectAsState()
    val jobs by vm.jobs.collectAsState()
    val ports by vm.onionPorts.collectAsState()
    val busy by vm.busy.collectAsState()
    val scope = rememberCoroutineScope()
    var logs by remember { mutableStateOf<String?>(null) }
    var host by rememberSaveable { mutableStateOf("") }
    var image by rememberSaveable { mutableStateOf("") }
    var cmd by rememberSaveable { mutableStateOf("") }
    var minutes by rememberSaveable { mutableStateOf("30") }
    var onionAddr by rememberSaveable { mutableStateOf("") }
    var onionPort by rememberSaveable { mutableStateOf("9000") }
    var tokens by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) { vm.loadSharing() }

    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("Sharing", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp)) }

        // Credit with hosts
        credits?.let { cr ->
            val me = cr.optString("me")
            val bal = cr.optJSONArray("balances").objects().filter { it.optString("guest") == me }
            val pending = cr.optJSONArray("entries").objects().filter { it.optString("guest") == me && it.optString("kind") == "charge" && it.optString("state") == "pending" }
            if (bal.isNotEmpty() || pending.isNotEmpty()) item {
                BfCard {
                    Text("Credit", style = MaterialTheme.typography.titleLarge)
                    Dim("You pay hosts ahead; using their machines draws it down.")
                    bal.forEach { b -> Text("${b.optString("host")}: %.2f %s".format(b.optLong("cents") / 100.0, b.optString("currency"))) }
                    pending.forEach { e ->
                        Text("${e.optString("host")} charges %.2f %s for %s".format(e.optLong("cents") / 100.0, e.optString("currency"), e.optString("month")))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Primary("Accept", { vm.decideCharge(e.optString("id"), true) })
                            Secondary("Refuse", { vm.decideCharge(e.optString("id"), false) })
                        }
                    }
                }
            }
        }

        // Jobs
        item {
            BfCard {
                Text("Jobs", style = MaterialTheme.typography.titleLarge)
                Dim("Run a container on a machine that offers compute to you. It has no network of its own (a phone can't be its way out).")
                if (jobs.isEmpty()) Dim("No jobs running.")
                jobs.forEach { j ->
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Dot(j.optBoolean("running"))
                        Column(Modifier.weight(1f)) {
                            Text(j.optString("image"), fontWeight = FontWeight.SemiBold)
                            Dim("on ${j.optString("host")} · until ${j.optString("until").take(16).replace('T', ' ')}")
                        }
                        Secondary("Logs", { scope.launch { runCatching { vm.jobLogs(j.optString("host"), j.optString("id")) }.onSuccess { logs = it.ifEmpty { "(no output yet)" } }.onFailure { vm.notify(it.message) } } })
                        if (j.optBoolean("running")) Secondary("Stop", { vm.stopJob(j.optString("host"), j.optString("id")) }, danger = true)
                    }
                }
                Spacer(Modifier.padding(4.dp))
                Field(host, { host = it }, "Machine")
                Field(image, { image = it }, "Image, e.g. docker.io/library/alpine")
                Field(cmd, { cmd = it }, "Command (optional)", mono = true)
                Field(minutes, { minutes = it.filter(Char::isDigit) }, "Minutes")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Primary("Run", { vm.runJob(host, image, cmd, minutes.toIntOrNull() ?: 30) }, enabled = !busy && host.isNotBlank() && image.isNotBlank())
                    Secondary("Refresh", { vm.loadSharing() })
                }
            }
        }

        // Hidden services
        item {
            BfCard {
                Text("Hidden services", style = MaterialTheme.typography.titleLarge)
                Dim("Reach a service by its address through the network's relays: neither side learns where the other is. It opens on a port of this phone.")
                Field(onionAddr, { onionAddr = it }, "Service address", mono = true)
                Field(onionPort, { onionPort = it.filter(Char::isDigit) }, "Local port")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(tokens, { tokens = it })
                    Text("The service asks for tokens")
                }
                Primary("Open", { vm.openOnion(onionAddr, onionPort.toIntOrNull() ?: 9000, tokens) }, enabled = !busy && onionAddr.length == 64)
                ports.forEach { SelectionContainer { Text(it, fontSize = 13.sp) } }
            }
        }
        item { Spacer(Modifier.padding(8.dp)) }
    }
    logs?.let { text ->
        AlertDialog(
            onDismissRequest = { logs = null },
            title = { Text("Logs") },
            text = { LazyColumn { item { SelectionContainer { Text(text, fontSize = 12.sp, fontFamily = Fonts.Mono) } } } },
            confirmButton = { Secondary("Close", { logs = null }) },
        )
    }
}
