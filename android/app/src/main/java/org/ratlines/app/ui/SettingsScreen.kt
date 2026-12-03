package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.foundation.layout.Row
import androidx.compose.ui.Alignment
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.ratlines.app.RatVM
import org.ratlines.app.RatlinesVpn

@Composable
fun SettingsScreen(vm: RatVM) {
    val id by vm.identity.collectAsState()
    val vpn by vm.vpn.collectAsState()
    var coord by remember(id.coordinator) { mutableStateOf(id.coordinator) }
    var p2p by remember { mutableStateOf("") }
    var logs by remember { mutableStateOf<String?>(null) }
    var panic by remember { mutableStateOf(false) }
    var reset by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val p = LocalPalette.current
    val ctx = androidx.compose.ui.platform.LocalContext.current

    Column(
        Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("Settings", style = MaterialTheme.typography.headlineMedium)
        BfCard {
            Text("This phone", style = MaterialTheme.typography.titleLarge)
            Fact("Name", id.certName ?: "—")
            Fact("Roles", id.certRoles.joinToString(", ").ifEmpty { "—" })
            if (id.certExpires > 0) Fact("Valid until", java.text.DateFormat.getDateInstance().format(java.util.Date(id.certExpires * 1000)))
            Eyebrow("WireGuard key")
            SelectionContainer { Text(id.wgKey, fontFamily = Fonts.Mono, fontSize = 12.sp) }
            Fact("Keys sealed by", remember { if (vm.strongBox) "StrongBox (secure chip)" else "Android Keystore" })
        }
        BfCard {
            Text("Network", style = MaterialTheme.typography.titleLarge)
            Dim("Changes apply on the next connect.")
            Field(coord, { coord = it }, "Coordinator address")
            Secondary("Use this coordinator", { vm.saveJoin(coord, null) })
            Field(p2p, { p2p = it }, "…or a decentralized config (JSON)", singleLine = false, minLines = 3, mono = true)
            Secondary("Use decentralized mode", { vm.saveJoin("", p2p) }, enabled = p2p.isNotBlank())
            Dim(if (id.decentralized) "Now: decentralized" else "Now: ${id.coordinator.ifEmpty { "nothing set" }}")
        }
        NetworksCard(vm)
        QuietCard(vm, id.certName ?: "")
        ExitCard(vm)
        AutopanicCard(vm)
        OwnerKeyCard(vm)
        BfCard {
            Text("Bluetooth", style = MaterialTheme.typography.titleLarge)
            val askBt = androidx.activity.compose.rememberLauncherForActivityResult(androidx.activity.result.contract.ActivityResultContracts.RequestPermission()) { ok ->
                if (ok) vm.setBluetooth(true) else vm.notify("Without “Nearby devices”, Ratlines can't use Bluetooth")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Keep in touch over Bluetooth")
                    Dim("When there's no internet, swap network state, revocations and chat with Ratlines devices in range. Decentralized networks only; applies on the next connect.")
                }
                Switch(id.bluetooth, { on ->
                    if (on && android.os.Build.VERSION.SDK_INT >= 31 &&
                        ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) != android.content.pm.PackageManager.PERMISSION_GRANTED
                    ) askBt.launch(android.Manifest.permission.BLUETOOTH_CONNECT) else vm.setBluetooth(on)
                }, colors = SwitchDefaults.colors(checkedTrackColor = p.accent, checkedThumbColor = p.onAccent, uncheckedBorderColor = p.line))
            }
            if (!id.decentralized) Dim("This network has a coordinator, so Bluetooth isn't used.")
            else Dim("This phone connects to nearby Linux devices; they can't call it. Pair them once if they're desktops.")
        }
        BfCard {
            Text("Staying connected", style = MaterialTheme.typography.titleLarge)
            var auto by remember { mutableStateOf(org.ratlines.app.Prefs.autoReconnect(ctx)) }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Reconnect automatically")
                    Dim("After a restart or an app update, and when the network comes back — if you were connected.")
                }
                Switch(auto, { auto = it; org.ratlines.app.Prefs.setAutoReconnect(ctx, it) },
                    colors = SwitchDefaults.colors(checkedTrackColor = p.accent, checkedThumbColor = p.onAccent, uncheckedBorderColor = p.line))
            }
            Dim("If the app itself crashes, Android doesn't restart it until you open it again — unless Always-on VPN is on for Ratlines in Android's VPN settings. Then Android restarts it right away, and at boot.")
            Secondary("Open Android's VPN settings", { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_VPN_SETTINGS)) })
        }
        BfCard {
            Text("Log", style = MaterialTheme.typography.titleLarge)
            if (logs == null) Secondary("Show the engine's log", { scope.launch { logs = vm.logs() } })
            else {
                SelectionContainer { Text(logs!!.takeLast(6000), fontFamily = Fonts.Mono, fontSize = 10.sp, color = p.muted) }
                Secondary("Refresh", { scope.launch { logs = vm.logs() } })
            }
        }
        BfCard {
            Text("Lost control of this phone?", style = MaterialTheme.typography.titleLarge)
            Dim("Panic revokes this phone across the whole network and destroys its keys, certificate and chat. It can't be undone: the phone has to be enrolled again.")
            Secondary("Panic: revoke this phone…", { panic = true }, danger = true, enabled = vpn is RatlinesVpn.State.On)
            if (vpn !is RatlinesVpn.State.On) Dim("Connect first, so the revocation reaches the network.")
            Secondary("Start over with new keys…", { reset = true }, danger = true)
        }
    }
    if (reset) {
        AlertDialog(
            onDismissRequest = { reset = false },
            title = { Text("Start over?") },
            text = { Text("This phone forgets its keys and certificate and gets new ones; it has to join the network again. Unlike Panic, the network isn't told — revoke the old identity from an admin device.") },
            confirmButton = { Secondary("Start over", { reset = false; vm.reset() }, danger = true) },
            dismissButton = { Secondary("Cancel", { reset = false }) },
        )
    }
    if (panic) {
        var typed by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { panic = false },
            title = { Text("Revoke this phone everywhere?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Type this phone's name (${id.certName}) to confirm.")
                    Field(typed, { typed = it }, "Name")
                }
            },
            confirmButton = { Secondary("Panic", { panic = false; vm.panic() }, danger = true, enabled = typed.trim() == id.certName) },
            dismissButton = { Secondary("Cancel", { panic = false }) },
        )
    }
}


/** What a network is called: the private one, or its letter. */
fun networkName(n: org.json.JSONObject) = if (n.optBoolean("private")) "Private network" else "Network ${n.optString("network")}"

/** The networks this phone is in: the same person in each, kept apart. */
@Composable
private fun NetworksCard(vm: RatVM) {
    val nets by vm.networks.collectAsState()
    KeepCurrent(4000) { vm.loadNetworks() }
    if (nets.size < 2) return
    BfCard {
        Text("Your networks", style = MaterialTheme.typography.titleLarge)
        Dim("The same you in each, with the same cloud. They stay apart: nothing passes between them.")
        var leaving by remember { mutableStateOf<org.json.JSONObject?>(null) }
        for (n in nets) {
            val where = n.optString("mesh_ip").ifEmpty { "not connected" }
            val range = n.optString("range").let { if (it.isEmpty()) "" else " · reached here at $it" }
            Fact(networkName(n), "$where · ${n.optInt("online")}/${n.optInt("peers")} online$range")
            if (n.optString("id") != "a" && !n.optBoolean("private")) Secondary("Leave network ${n.optString("network")}", { leaving = n })
        }
        leaving?.let { n ->
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { leaving = null },
                title = { Text("Leave network ${n.optString("network")}?") },
                text = { Text("This phone revokes itself there, and what it kept for that network is deleted. Coming back takes a new invite.") },
                confirmButton = { androidx.compose.material3.TextButton({ vm.leaveNetwork(n.optString("id"), n.optString("network")); leaving = null }) { Text("Leave", color = LocalPalette.current.red) } },
                dismissButton = { androidx.compose.material3.TextButton({ leaving = null }) { Text("Stay") } },
            )
        }
    }
}


/** This phone holds the owner key (its owner's only device): it's locked,
 *  and unlocks with fingerprint or the screen lock for a few minutes. */
@Composable
fun OwnerKeyCard(vm: RatVM) {
    val state by vm.ownerKey.collectAsState()
    val ctx = androidx.compose.ui.platform.LocalContext.current
    KeepCurrent(3000) { vm.loadOwnerKey() }
    if (state.isEmpty()) return
    BfCard {
        Text("Your key", style = MaterialTheme.typography.titleLarge)
        Dim(if (state == "open") "Unlocked for a few minutes." else "Locked. It signs only after you unlock it.")
        if (state == "open") {
            Secondary("Lock it now", { vm.lockOwnerKey() })
        } else {
            Secondary("Unlock", {
                val a = ctx as? android.app.Activity ?: return@Secondary
                org.ratlines.app.KeyUnlock.ask(a, { vm.openOwnerKey() }, { vm.notify(it) })
            })
        }
    }
}

/** Whether others see that this phone is on: like your other devices, or its own way. */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun QuietCard(vm: RatVM, name: String) {
    val st by vm.ownerSettings.collectAsState()
    KeepCurrent(10000) { vm.loadOwnerSettings() }
    val s = st ?: return
    if (name.isEmpty()) return
    val way = s.optJSONObject("quiet_devices")?.optString(name).orEmpty()
    val all = if (s.optBoolean("quiet")) "hidden" else "shown"
    BfCard {
        Text("Whether this phone is on", style = MaterialTheme.typography.titleLarge)
        Dim("Others see it, or they don't. Your own devices always do.")
        androidx.compose.foundation.layout.FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            for ((k, t) in listOf("" to "Like the rest ($all)", "hide" to "Hidden", "show" to "Shown")) {
                androidx.compose.material3.FilterChip(way == k, { if (way != k) vm.setQuiet(name, k) }, { Text(t) })
            }
        }
    }
}
