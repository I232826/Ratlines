package org.ratlines.app

import android.app.Application
import android.net.VpnService

/**
 * Whenever this app's process starts — opened by the user, woken for boot
 * or an update, or anything else — reconnect if the user had left the mesh
 * connected. (After a crash Android doesn't restart a VPN service on its
 * own; only Always-on VPN does that.)
 */
class RatlinesApp : Application() {
    override fun onCreate() {
        super.onCreate()
        if (Prefs.autoReconnect(this) && Prefs.wantConnected(this) &&
            RatlinesVpn.state.value is RatlinesVpn.State.Off && VpnService.prepare(this) == null
        ) {
            runCatching { RatlinesVpn.start(this) }
        }
    }
}
