package org.ratlines.app

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Build
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import kotlin.concurrent.thread
import org.json.JSONObject

/**
 * The Bluetooth half of the engine's Bluetooth gossip (Go's
 * bluetooth.Bridge). Go asks for connections to nearby devices; this
 * opens Android LE L2CAP channels to them (PSM 0xAB, no pairing — the
 * engine's own Noise channel runs on top) and splices each into the
 * engine's local socket. Only dials: Android can't listen on a fixed PSM.
 */
class BtBridge(private val ctx: Context) {
    @Volatile private var running = false
    private var loop: Thread? = null

    fun start() {
        if (running) return
        running = true
        loop = thread(name = "ratlines-bt", isDaemon = true) {
            while (running) {
                val req = runCatching { Core.op("bt.next") { put("wait_ms", 20000) } as? JSONObject }.getOrNull()
                if (req == null) {
                    if (running) Thread.sleep(500)
                    continue
                }
                thread(name = "ratlines-bt-dial", isDaemon = true) { serve(req) }
            }
        }
    }

    fun stop() {
        running = false
    }

    @SuppressLint("MissingPermission") // checked by the caller (BLUETOOTH_CONNECT)
    private fun serve(req: JSONObject) {
        val token = req.getString("token")
        var bt: BluetoothSocket? = null
        var local: LocalSocket? = null
        try {
            val adapter = ctx.getSystemService(BluetoothManager::class.java)?.adapter ?: throw Exception("no Bluetooth")
            if (!adapter.isEnabled) {
                askForBluetooth()
                throw Exception("Bluetooth is off")
            }
            asked = false
            val addr = req.getString("addr")
            val device: BluetoothDevice = if (Build.VERSION.SDK_INT >= 33) adapter.getRemoteLeDevice(addr, BluetoothDevice.ADDRESS_TYPE_PUBLIC) else adapter.getRemoteDevice(addr)
            bt = device.createInsecureL2capChannel(PSM)
            bt.connect() // blocks; fails after Android's own timeout
            local = LocalSocket().apply {
                connect(LocalSocketAddress(req.getString("socket").removePrefix("@"), LocalSocketAddress.Namespace.ABSTRACT))
            }
            local.outputStream.write(token.toByteArray())
            local.outputStream.flush()
            val a = bt; val b = local
            val up = thread(isDaemon = true) { pump(a.inputStream, b.outputStream, a, b) }
            pump(b.inputStream, a.outputStream, a, b)
            up.join(1000)
        } catch (e: Exception) {
            runCatching { Core.op("bt.fail") { put("token", token); put("reason", e.message ?: e.toString()) } }
            closeAll(bt, local)
        }
    }

    private fun pump(from: InputStream, to: OutputStream, vararg both: Closeable?) {
        val buf = ByteArray(8192)
        try {
            while (true) {
                val n = from.read(buf)
                if (n < 0) break
                to.write(buf, 0, n)
                to.flush()
            }
        } catch (_: Exception) {
        } finally {
            closeAll(*both)
        }
    }

    private fun closeAll(vararg cs: Closeable?) = cs.forEach { runCatching { it?.close() } }

    /** Go wants a nearby device but Bluetooth is off (GrapheneOS switches it off
     *  when unused): one notification, until Bluetooth is seen on again. Apps
     *  can't switch it on themselves; the tap opens Android's own dialog. */
    @Volatile private var asked = false

    private fun askForBluetooth() {
        if (asked) return
        asked = true
        val nm = ctx.getSystemService(android.app.NotificationManager::class.java)
        if (nm.getNotificationChannel("bluetooth") == null) {
            nm.createNotificationChannel(android.app.NotificationChannel("bluetooth", "Bluetooth needed", android.app.NotificationManager.IMPORTANCE_DEFAULT))
        }
        val open = android.app.PendingIntent.getActivity(
            ctx, 2, android.content.Intent(ctx, MainActivity::class.java).putExtra(MainActivity.ENABLE_BT, true)
                .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_SINGLE_TOP),
            android.app.PendingIntent.FLAG_IMMUTABLE,
        )
        nm.notify(2, android.app.Notification.Builder(ctx, "bluetooth")
            .setSmallIcon(R.drawable.ic_notify)
            .setContentTitle("Turn on Bluetooth?")
            .setContentText("Ratlines can't reach the network over the internet; nearby devices could relay it over Bluetooth.")
            .setContentIntent(open)
            .setAutoCancel(true)
            .build())
    }

    companion object {
        /** The fixed LE L2CAP channel Linux devices listen on (pkg/bluetooth.PSM). */
        const val PSM = 0xAB
    }
}
