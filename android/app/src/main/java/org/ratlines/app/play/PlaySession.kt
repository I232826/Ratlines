package org.ratlines.app.play

import org.json.JSONArray
import org.json.JSONObject
import org.ratlines.app.Core
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.Socket
import java.util.concurrent.Executors

/**
 * One play session: the engine opens it on the host (only the holder of
 * the booking gets in) and hands the stream over on a loopback port.
 * Protocol: cmd/ratlines-play.
 */
class PlaySession(private val host: String, private val resource: String) {
    class Header(val codec: String, val width: Int, val height: Int, val audio: Boolean)

    private var socket: Socket? = null
    private var out: OutputStream? = null
    private val sender = Executors.newSingleThreadExecutor()
    @Volatile var closed = false

    /** Blocks: opens the session and reads its header. */
    fun open(): Pair<Header, DataInputStream> {
        val codecs = playCodecs()
        if (codecs.isEmpty()) throw Core.Error("This phone decodes neither AV1 nor H.264")
        val r = Core.op("play") {
            put("body", JSONObject().put("host", host).put("resource", resource).put("codecs", JSONArray(codecs)))
        } as JSONObject
        val s = Socket("127.0.0.1", r.getInt("port"))
        s.tcpNoDelay = true
        socket = s
        out = s.getOutputStream().also { it.write((r.getString("token") + "\n").toByteArray()); it.flush() }
        val input = DataInputStream(BufferedInputStream(s.getInputStream(), 1 shl 20))
        val line = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) throw Core.Error("The session closed before it started")
            if (c == '\n'.code) break
            line.append(c.toChar())
        }
        val h = JSONObject(line.toString())
        if (h.has("error")) throw Core.Error(h.getString("error"))
        return Header(h.getString("codec"), h.getInt("width"), h.getInt("height"), h.optBoolean("audio")) to input
    }

    /** Reads frames until the session ends: (flags, payload). */
    fun frames(input: DataInputStream, each: (Int, ByteArray) -> Unit) {
        while (!closed) {
            val len = input.readInt()
            val flags = input.readUnsignedByte()
            if (len < 0 || len > (64 shl 20)) throw Core.Error("bad frame")
            val data = ByteArray(len)
            input.readFully(data)
            each(flags, data)
        }
    }

    /** One input event (JSON line), from any thread (sent off the UI thread). */
    fun send(ev: JSONObject) {
        if (closed) return
        val line = (ev.toString() + "\n").toByteArray()
        sender.execute { runCatching { out?.write(line); out?.flush() } }
    }

    fun close() {
        closed = true
        sender.shutdownNow()
        Thread { runCatching { socket?.close() } }.start()
    }
}
