package org.ratlines.app

import android.Manifest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import org.ratlines.app.ui.ChatScreen
import org.ratlines.app.ui.LockedScreen
import org.ratlines.app.ui.DevicesScreen
import org.ratlines.app.ui.LocalPalette
import org.ratlines.app.ui.MeshScreen
import org.ratlines.app.ui.RatlinesTheme
import org.ratlines.app.ui.SettingsScreen
import org.ratlines.app.ui.SetupScreen

class MainActivity : ComponentActivity() {
    companion object { const val ENABLE_BT = "enable_bluetooth" }

    private val vm: RatVM by viewModels()

    private val enableBt = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {}

    /** From the "Turn on Bluetooth?" notification: Android's own dialog. */
    private fun maybeEnableBt(intent: android.content.Intent?) {
        if (intent?.getBooleanExtra(ENABLE_BT, false) == true) {
            intent.removeExtra(ENABLE_BT)
            runCatching { enableBt.launch(android.content.Intent(android.bluetooth.BluetoothAdapter.ACTION_REQUEST_ENABLE)) }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        maybeEnableBt(intent)
        maybePairCode(intent)
    }

    /** A pairing code (ratlines-pair:…) or a friend's invite (ratlines-invite:…), from a QR code or a link. */
    private fun maybePairCode(intent: android.content.Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "ratlines-pair" || data.scheme == "ratlines-invite") {
            vm.setPairCode(data.toString())
            intent.data = null
        }
    }

    /** Android's "allow this app to set up a VPN" dialog. */
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (VpnService.prepare(this) == null) vm.connect() else vm.notify("Ratlines needs permission to set up the VPN")
    }

    private val perms = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        if (res[Manifest.permission.ACCESS_LOCAL_NETWORK] == false) vm.notify("Without “Nearby devices”, peers on this Wi-Fi can't be reached directly")
    }

    private fun connect() {
        val intent = VpnService.prepare(this)
        if (intent != null) vpnConsent.launch(intent) else vm.connect()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        maybeEnableBt(intent)
        maybePairCode(intent)
        perms.launch(buildList {
            if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
            if (Build.VERSION.SDK_INT >= 37) add(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }.toTypedArray())

        setContent {
            RatlinesTheme {
                val p = LocalPalette.current
                val id by vm.identity.collectAsState()
                val locked by vm.locked.collectAsState()
                val toast by vm.toast.collectAsState()
                LaunchedEffect(toast) {
                    toast?.let { Toast.makeText(this@MainActivity, it, Toast.LENGTH_LONG).show(); vm.notify(null) }
                }
                val playing by vm.playing.collectAsState()
                Box(Modifier.fillMaxSize().background(p.bg)) {
                    if (playing != null && !locked) {
                        val (host, res) = playing!!
                        org.ratlines.app.play.PlayScreen(host, res) { vm.stopPlaying() }
                    } else if (locked) {
                        LockedScreen(vm)
                    } else if (id.wgKey.isNotEmpty() && id.certName == null) {
                        SetupScreen(vm)
                    } else if (id.wgKey.isNotEmpty()) {
                        var tab by rememberSaveable { mutableIntStateOf(0) }
                        Column(Modifier.fillMaxSize()) {
                            Box(Modifier.weight(1f).statusBarsPadding()) {
                                when (tab) {
                                    0 -> MeshScreen(vm, ::connect)
                                    1 -> DevicesScreen(vm)
                                    2 -> org.ratlines.app.ui.ShareScreen(vm)
                                    3 -> ChatScreen(vm)
                                    else -> SettingsScreen(vm)
                                }
                            }
                            NavigationBar(containerColor = p.bg) {
                                listOf(
                                    Triple("Mesh", Icons.Default.Hub, 0), Triple("Devices", Icons.Default.Devices, 1),
                                    Triple("Sharing", Icons.Default.Share, 2),
                                    Triple("Chat", Icons.AutoMirrored.Filled.Chat, 3), Triple("Settings", Icons.Default.Settings, 4),
                                ).forEach { (label, icon, i) ->
                                    NavigationBarItem(
                                        selected = tab == i, onClick = { tab = i }, icon = { Icon(icon, label) }, label = { Text(label) },
                                        colors = NavigationBarItemDefaults.colors(
                                            selectedIconColor = p.text, indicatorColor = p.well,
                                            unselectedIconColor = p.muted, unselectedTextColor = p.muted, selectedTextColor = p.text,
                                        ),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
