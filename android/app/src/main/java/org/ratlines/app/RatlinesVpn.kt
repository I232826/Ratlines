package org.ratlines.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * The mesh as an Android VPN. Only the mesh network is routed into it,
 * so the phone's other traffic (WireGuard's own packets included) never
 * goes through it.
 */
class RatlinesVpn : VpnService() {

    sealed interface State {
        data object Off : State
        data object Connecting : State
        data class On(val name: String, val meshIp: String, val mode: String) : State
        data class Failed(val message: String) : State
    }

    companion object {
        private const val ACTION_START = "org.ratlines.app.START"
        private const val ACTION_STOP = "org.ratlines.app.STOP"
        private const val CHANNEL = "mesh"
        private const val NOTE = 1

        private val _state = MutableStateFlow<State>(State.Off)
        val state: StateFlow<State> = _state

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, RatlinesVpn::class.java).setAction(ACTION_START))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, RatlinesVpn::class.java).setAction(ACTION_STOP))
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                disconnect()
                return START_NOT_STICKY
            }
            else -> connect()
        }
        return START_STICKY
    }

    private fun connect() {
        foreground(getString(R.string.app_name), "Connecting…")
        if (job?.isActive == true) return
        _state.value = State.Connecting
        job = scope.launch {
            try {
                Core.ensure(this@RatlinesVpn)
                val p = Core.op("prepare") as JSONObject
                val ip = p.getString("mesh_ip")
                val (net, prefix) = p.getString("route").split("/").let { it[0] to it[1].toInt() }
                val pfd = Builder()
                    .setSession("Ratlines")
                    .addAddress(ip, p.getInt("prefix"))
                    .addRoute(net, prefix)
                    .setMtu(p.getInt("mtu"))
                    .setBlocking(false)
                    .setConfigureIntent(openApp())
                    .establish() ?: throw Core.Error("Android didn't allow the VPN (permission withdrawn?)")
                // Go owns the fd from here and closes it on stop.
                val fd = pfd.detachFd()
                Core.op("start") { put("fd", fd) }
                val on = State.On(p.getString("name"), ip, p.getString("mode"))
                _state.value = on
                foreground("Connected as ${on.name}", "$ip · ${if (on.mode == "p2p") "decentralized" else "coordinator"}")
            } catch (e: Exception) {
                runCatching { Core.op("stop") }
                _state.value = State.Failed(e.message ?: e.toString())
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun disconnect() {
        job?.cancel()
        scope.launch {
            runCatching { Core.op("stop") }
            _state.value = State.Off
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        // Another VPN took over, or the user switched us off in Settings.
        disconnect()
    }

    override fun onDestroy() {
        runCatching { Core.op("stop") }
        if (_state.value !is State.Failed) _state.value = State.Off
        scope.cancel()
        super.onDestroy()
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )

    private fun foreground(title: String, text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Mesh connection", NotificationManager.IMPORTANCE_LOW))
        }
        val stop = PendingIntent.getService(
            this, 1, Intent(this, RatlinesVpn::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        val n = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openApp())
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTE, n)
        }
    }
}
