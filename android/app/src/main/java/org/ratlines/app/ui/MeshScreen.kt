package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.ratlines.app.RatVM
import org.ratlines.app.RatlinesVpn

@Composable
fun MeshScreen(vm: RatVM, onConnect: () -> Unit) {
    val vpn by vm.vpn.collectAsState()
    val st by vm.status.collectAsState()
    val id by vm.identity.collectAsState()

    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                SwarmMark(36.dp)
                Column(Modifier.weight(1f)) {
                    Text("ratlines", fontFamily = Fonts.Display, fontWeight = FontWeight.Bold, fontSize = 24.sp)
                    Eyebrow("safe not secret")
                }
            }
        }
        item {
            BfCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(id.certName ?: "?", style = MaterialTheme.typography.titleLarge)
                    id.certRoles.forEach { Chip(it) }
                }
                when (val v = vpn) {
                    is RatlinesVpn.State.On -> {
                        Row(verticalAlignment = Alignment.CenterVertically) { Dot(true); Spacer(Modifier.width(8.dp)); Text("Connected") }
                        Fact("Mesh address", v.meshIp)
                        Fact("Mode", if (v.mode == "p2p") "Decentralized" else "Coordinator")
                        st?.let { s ->
                            Fact("Last sync", ago(s.lastSync))
                            s.cutOff?.let { Notice("This device is $it. It has no tunnels until an admin " + if (it == "quarantined") "restores it." else "re-enrolls it.") }
                            if (s.cutOff == null) s.lastError?.let { Notice("Last sync failed: $it") }
                        }
                        Secondary("Disconnect", { vm.disconnect() })
                    }
                    is RatlinesVpn.State.Waiting -> {
                        Row(verticalAlignment = Alignment.CenterVertically) { Dot(null); Spacer(Modifier.width(8.dp)); Text("Not connected yet") }
                        Dim("${v.message} — trying again by itself.")
                        Secondary("Stop trying", { vm.disconnect() })
                    }
                    RatlinesVpn.State.Connecting -> {
                        Row(verticalAlignment = Alignment.CenterVertically) { Dot(null); Spacer(Modifier.width(8.dp)); Text("Connecting…") }
                        Secondary("Cancel", { vm.disconnect() })
                    }
                    else -> {
                        Row(verticalAlignment = Alignment.CenterVertically) { Dot(false); Spacer(Modifier.width(8.dp)); Text("Not connected") }
                        if (v is RatlinesVpn.State.Failed) Notice(v.message)
                        Dim(if (id.decentralized) "Decentralized network" else id.coordinator.ifEmpty { "No coordinator set — see Settings" })
                        Primary("Connect", onConnect)
                    }
                }
            }
        }
        if (vpn is RatlinesVpn.State.On) item { SharesCard(vm) }
        if (vpn is RatlinesVpn.State.On) item { OwesCard(vm) }
        if (vpn is RatlinesVpn.State.On) item { ResourcesCard(vm) }
        val peers = st?.peers.orEmpty().sortedWith(compareBy({ !it.online }, { it.name }))
        if (vpn is RatlinesVpn.State.On) {
            item { Text("Peers · ${peers.count { it.online }} of ${peers.size} connected", style = MaterialTheme.typography.titleMedium) }
            if (peers.isEmpty()) item { Dim("No peers yet. Devices appear here once your roles give you a tunnel to them.") }
            items(peers, key = { it.name }) { peer ->
                BfCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Dot(peer.online)
                        Column(Modifier.weight(1f)) {
                            Text(peer.name, fontWeight = FontWeight.SemiBold)
                            Dim(listOf(peer.meshIp, if (peer.relayed) "" else peer.endpoint).filter { it.isNotEmpty() }.joinToString(" · "))
                        }
                        if (peer.relayed) Chip("relayed")
                    }
                    Dim(if (peer.online) "↓ ${size(peer.rx)}   ↑ ${size(peer.tx)}" else if (peer.lastHandshake != null) "last seen ${ago(peer.lastHandshake)}" else "never connected")
                }
            }
        }
        item { Spacer(Modifier.padding(8.dp)) }
    }
}
