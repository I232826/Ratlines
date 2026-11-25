package org.ratlines.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject
import org.ratlines.app.Core
import java.io.DataInputStream
import java.io.OutputStream
import java.net.Socket
import java.util.concurrent.Executors

/**
 * A shell in a container (rali ssh, on the phone): the engine opens it on
 * the host and hands it over on a loopback port; frames as in pkg/rshell.
 * A simple console: what the shell prints, and a line to type, plus the
 * keys a phone keyboard lacks.
 */
class TerminalSession(private val host: String, private val id: String) {
    private var socket: Socket? = null
    private var out: OutputStream? = null
    private val sender = Executors.newSingleThreadExecutor()
    @Volatile var closed = false

    fun open(onText: (String) -> Unit, onEnd: (Int?) -> Unit) {
        val r = Core.op("shell") { put("body", JSONObject().put("host", host).put("id", id)) } as JSONObject
        val s = Socket("127.0.0.1", r.getInt("port"))
        socket = s
        out = s.getOutputStream().also { it.write((r.getString("token") + "\n").toByteArray()); it.flush() }
        resize(80, 30)
        val input = DataInputStream(s.getInputStream())
        Thread {
            var code: Int? = null
            try {
                while (!closed) {
                    val t = input.readUnsignedByte()
                    val n = input.readUnsignedShort()
                    val p = ByteArray(n).also { input.readFully(it) }
                    when (t) {
                        0 -> onText(String(p, Charsets.UTF_8))
                        2 -> { code = if (n > 0) p[0].toInt() and 0xff else 0; break }
                    }
                }
            } catch (_: Exception) {
            }
            closed = true
            onEnd(code)
        }.start()
    }

    private fun frame(t: Int, p: ByteArray) = sender.execute {
        runCatching {
            out?.apply { write(byteArrayOf(t.toByte(), (p.size shr 8).toByte(), p.size.toByte())); write(p); flush() }
        }
    }

    fun send(text: String) = frame(0, text.toByteArray(Charsets.UTF_8))
    fun resize(cols: Int, rows: Int) = frame(1, byteArrayOf((cols shr 8).toByte(), cols.toByte(), (rows shr 8).toByte(), rows.toByte()))
    fun close() { closed = true; runCatching { socket?.close() }; sender.shutdown() }
}

private val ansi = Regex("\u001B\\[[0-9;?]*[ -/]*[@-~]|\u001B\\][^\u0007\u001B]*(\u0007|\u001B\\\\)|\u001B[()][0-9A-Za-z]|\u001B[=>78]")

/** Turns what a shell prints into plain lines (no colours, no cursor games). */
fun plain(buf: StringBuilder, chunk: String) {
    for (ch in ansi.replace(chunk, "")) {
        when (ch) {
            '\r' -> {}
            '\b' -> if (buf.isNotEmpty() && buf.last() != '\n') buf.setLength(buf.length - 1)
            '\u0007' -> {}
            else -> buf.append(ch)
        }
    }
    if (buf.length > 200_000) buf.delete(0, buf.length - 150_000)
}

@Composable
fun TerminalScreen(host: String, id: String, name: String, close: () -> Unit) {
    val p = LocalPalette.current
    var text by remember { mutableStateOf("Connecting…\n") }
    var line by remember { mutableStateOf("") }
    var ended by remember { mutableStateOf<String?>(null) }
    val session = remember { TerminalSession(host, id) }
    val buf = remember { StringBuilder() }
    val scroll = rememberScrollState()
    BackHandler { session.close(); close() }
    DisposableEffect(Unit) {
        Thread {
            try {
                session.open({ chunk -> synchronized(buf) { plain(buf, chunk); text = buf.toString() } },
                    { code -> ended = if (code != null) "The shell ended ($code)." else "The connection ended." })
            } catch (e: Exception) {
                ended = e.message ?: "Couldn't connect"
            }
        }.start()
        onDispose { session.close() }
    }
    LaunchedEffect(text) { scroll.scrollTo(scroll.maxValue) }
    Column(Modifier.fillMaxSize().background(p.bg).imePadding().padding(top = 8.dp)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
            Back("$name on $host") { session.close(); close() }
        }
        SelectionContainer(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp).verticalScroll(scroll)) {
            Text(text + (ended?.let { "\n$it\n" } ?: ""), fontFamily = Fonts.Mono, fontSize = 12.sp, color = p.body)
        }
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
            listOf("Ctrl-C" to "\u0003", "Ctrl-D" to "\u0004", "Tab" to "\t", "Esc" to "\u001B", "↑" to "\u001B[A", "↓" to "\u001B[B",
                "←" to "\u001B[D", "→" to "\u001B[C", "Ctrl-Z" to "\u001A", "Ctrl-L" to "\u000C").forEach { (k, v) ->
                TextButton({ session.send(v) }) { Text(k, fontSize = 13.sp, color = p.muted) }
            }
        }
        OutlinedTextField(line, { line = it }, Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            placeholder = { Text("Type, then Enter") }, singleLine = true,
            textStyle = androidx.compose.ui.text.TextStyle(fontFamily = Fonts.Mono, fontSize = 14.sp, color = p.text),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send, autoCorrectEnabled = false),
            keyboardActions = KeyboardActions(onSend = { session.send(line + "\r"); line = "" }))
    }
}
