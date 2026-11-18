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
import org.ratlines.app.RatVM

@Composable
fun DevicesScreen(vm: RatVM) {
    val devs by vm.devices.collectAsState()
    val admin by vm.isAdmin.collectAsState()
    var confirm by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { vm.loadDevices() }

    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Devices", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp))
            Dim("Everything in the network this device can see. Admins can quarantine, restore or revoke from here.")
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
