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
import kotlinx.coroutines.delay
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
        /** Couldn't connect; trying again by itself. */
        data class Waiting(val message: String, val retryInSeconds: Int) : State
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
    private val bt by lazy { BtBridge(this) }
    private var unlocks: android.content.BroadcastReceiver? = null
    private var watcher: Job? = null
    private var job: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                Prefs.setWantConnected(this, false)
                disconnect()
                return START_NOT_STICKY
            }
            // ACTION_START from the app, "android.net.VpnService" from Always-on
            // VPN, or null when Android restarts us after the process died.
            else -> {
                Prefs.setWantConnected(this, true)
                connect()
            }
        }
        return START_STICKY
    }

    private fun connect() {
        foreground(getString(R.string.app_name), "Connecting…")
        if (job?.isActive == true) return
        _state.value = State.Connecting
        job = scope.launch {
            var wait = 5
            while (true) {
                val err = attempt() ?: return@launch
                if (!Prefs.autoReconnect(this@RatlinesVpn) || !Prefs.wantConnected(this@RatlinesVpn) || isFatal(err)) {
                    _state.value = State.Failed(err)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                    return@launch
                }
                // No network yet (just booted), coordinator down…: keep trying.
                _state.value = State.Waiting(err, wait)
                foreground("Not connected yet", "Trying again in ${wait}s · $err")
                delay(wait * 1000L)
                wait = (wait * 2).coerceAtMost(300)
                _state.value = State.Connecting
                foreground(getString(R.string.app_name), "Connecting…")
            }
        }
    }

    /** Errors that retrying won't fix. */
    private fun isFatal(err: String) = listOf("revoked", "no name", "enroll", "certificate", "sealed", "permission").any { err.contains(it, ignoreCase = true) }

    /** One try; null on success, else the error. */
    private suspend fun attempt(): String? {
            try {
                Core.ensure(this@RatlinesVpn)
                val p = Core.op("prepare") as JSONObject
                val ip = p.getString("mesh_ip")
                val (net, prefix) = p.getString("route").split("/").let { it[0] to it[1].toInt() }
                val b = Builder()
                    .setSession("Ratlines")
                    .addAddress(ip, p.getInt("prefix"))
                    .addRoute(net, prefix)
                    .setMtu(p.getInt("mtu"))
                    .setBlocking(false)
                    .setConfigureIntent(openApp())
                // Split tunnel: the mesh and the shares this phone uses, and
                // only with an exit chosen, everything.
                p.optJSONArray("routes")?.let { rs ->
                    for (i in 0 until rs.length()) {
                        val (rn, rp) = rs.getString(i).split("/").let { it[0] to it[1].toInt() }
                        runCatching { b.addRoute(rn, rp) }
                    }
                }
                // With an exit, this app's own traffic (WireGuard, the
                // coordinator) must not loop into its own VPN.
                if (p.optBoolean("exit")) {
                    b.addDisallowedApplication(packageName)
                    // IPv6 stays blocked: it would otherwise leak around the exit.
                } else {
                    // Split tunnel: without this, Android blocks all IPv6 for
                    // every app, since the VPN configures none.
                    b.allowFamily(android.system.OsConstants.AF_INET6)
                }
                val pfd = b.establish() ?: throw Core.Error("Android didn't allow the VPN (permission withdrawn?)")
                // Go owns the fd from here and closes it on stop.
                val fd = pfd.detachFd()
                Core.op("start") { put("fd", fd) }
                val cfg = Core.op("config.get") as? JSONObject
                if (p.getString("mode") == "p2p" && cfg?.optBoolean("bluetooth") == true && hasBtPermission()) bt.start()
                startAutopanic()
                val on = State.On(p.getString("name"), ip, p.getString("mode"))
                _state.value = on
                foreground("Connected as ${on.name}", "$ip · ${if (on.mode == "p2p") "decentralized" else "coordinator"}")
                return null
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                runCatching { Core.op("stop") }
                return e.message ?: e.toString()
            }
    }

    private fun hasBtPermission() = Build.VERSION.SDK_INT < 31 ||
        checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) == android.content.pm.PackageManager.PERMISSION_GRANTED

    /** Autopanic: unlock events, SIM watching, and the engine's decisions. */
    private fun startAutopanic() {
        if (unlocks == null) {
            unlocks = Autopanic.unlockReceiver().also { registerReceiver(it, Autopanic.unlockFilter(), RECEIVER_NOT_EXPORTED) }
        }
        watcher?.cancel()
        val sim = Autopanic.SimWatch(this)
        var ticks = 0
        watcher = scope.launch {
            while (true) {
                sim.check()
                val st = runCatching { Core.op("state") as JSONObject }.getOrNull()
                if (st != null) {
                    Autopanic.handle(this@RatlinesVpn, st)
                    if (++ticks % 3 == 0) runCatching { SealAlerts.check(this@RatlinesVpn) }
                    if (st.optBoolean("routes_changed")) {
                        // New shares (or an exit gone): the VPN needs new routes.
                        reconnect()
                        break
                    }
                    if (st.optBoolean("panicked")) {
                        // The engine wiped the keys; the Keystore key goes too, and a
                        // fresh one seals whatever identity comes next.
                        Vault.destroy(this@RatlinesVpn)
                        runCatching {
                            val key = Vault.dataKey(this@RatlinesVpn)
                            Core.op("unlock") { put("key", android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)) }
                            key.fill(0)
                        }
                        Prefs.setWantConnected(this@RatlinesVpn, false)
                        _state.value = State.Failed("Autopanic: this phone's keys were destroyed")
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        break
                    }
                }
                delay(10_000)
            }
        }
    }

    /** Re-runs connect: Android only takes new routes with a new VPN interface. */
    private fun reconnect() {
        scope.launch {
            runCatching { Core.op("stop") }
            job = null
            connect()
        }
    }

    private fun stopAutopanic() {
        watcher?.cancel()
        unlocks?.let { runCatching { unregisterReceiver(it) } }
        unlocks = null
    }

    private fun disconnect() {
        stopAutopanic()
        bt.stop()
        job?.cancel()
        scope.launch {
            runCatching { Core.op("stop") }
            _state.value = State.Off
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        // Another VPN took over, or the user switched us off in Settings:
        // don't fight it by reconnecting.
        Prefs.setWantConnected(this, false)
        disconnect()
    }

    override fun onDestroy() {
        stopAutopanic()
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
