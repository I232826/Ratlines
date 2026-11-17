package org.ratlines.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** Wanting to be connected survives reboots and app updates. */
object Prefs {
    private fun p(ctx: Context) = ctx.getSharedPreferences("ratlines", Context.MODE_PRIVATE)

    /** The user's last choice: connected or not. */
    fun wantConnected(ctx: Context) = p(ctx).getBoolean("want_connected", false)
    fun setWantConnected(ctx: Context, v: Boolean) = p(ctx).edit().putBoolean("want_connected", v).apply()

    /** Reconnect by itself (after reboot, app update, or losing the network). */
    fun autoReconnect(ctx: Context) = p(ctx).getBoolean("auto_reconnect", true)
    fun setAutoReconnect(ctx: Context, v: Boolean) = p(ctx).edit().putBoolean("auto_reconnect", v).apply()
}

class AutoStart : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> {
                // Only if the user was connected, wants it automatic, and the
                // VPN permission is still granted (prepare() == null).
                if (Prefs.autoReconnect(ctx) && Prefs.wantConnected(ctx) && VpnService.prepare(ctx) == null) {
                    RatlinesVpn.start(ctx)
                }
            }
        }
    }
}
