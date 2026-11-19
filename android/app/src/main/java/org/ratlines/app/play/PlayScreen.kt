package org.ratlines.app.play

import android.app.Activity
import android.content.pm.ActivityInfo
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import org.json.JSONObject

/**
 * A play session, full screen, landscape. The screen is a touchpad: drag
 * moves the pointer, tap clicks, long press right-clicks. A row of keys and
 * a text field cover what a touchscreen can't.
 */
@Composable
fun PlayScreen(host: String, resource: String, onClose: () -> Unit) {
    val activity = LocalContext.current as Activity
    var status by remember { mutableStateOf("Connecting to $resource…") }
    var aspect by remember { mutableStateOf(16f / 9f) }
    var showKeys by remember { mutableStateOf(false) }
    var showPad by remember { mutableStateOf(false) }
    var text by remember { mutableStateOf("") }
    val session = remember { PlaySession(host, resource) }

    DisposableEffect(Unit) {
        val before = activity.requestedOrientation
        activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
        onDispose {
            session.close()
            activity.requestedOrientation = before
        }
    }
    BackHandler { onClose() }

    fun ev(vararg kv: Pair<String, Any>) = session.send(JSONObject().apply { kv.forEach { (k, v) -> put(k, v) } })
    val pad = remember { PadState { session.send(it) } }
    fun click(b: Int) { ev("t" to "btn", "b" to b, "down" to true); ev("t" to "btn", "b" to b, "down" to false) }
    fun key(k: String) { ev("t" to "key", "k" to k, "down" to true); ev("t" to "key", "k" to k, "down" to false) }

    Box(Modifier.fillMaxSize().background(Color.Black)) {
        AndroidView(
            factory = { ctx ->
                SurfaceView(ctx).apply {
                    // A physical controller's buttons and sticks go to the session's pad.
                    isFocusable = true
                    isFocusableInTouchMode = true
                    setOnKeyListener { _, _, e -> pad.key(e) }
                    setOnGenericMotionListener { _, e -> pad.motion(e) }
                    post { requestFocus() }
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(h: SurfaceHolder) {
                            Thread {
                                var video: VideoDecoder? = null
                                var audio: AudioPlayer? = null
                                try {
                                    val (hdr, input) = session.open()
                                    post { aspect = hdr.width.toFloat() / hdr.height }
                                    video = VideoDecoder(h.surface, hdr.codec, hdr.width, hdr.height)
                                    if (hdr.audio) audio = runCatching { AudioPlayer() }.getOrNull()
                                    post { status = "" }
                                    session.frames(input) { flags, data ->
                                        if (flags and 2 != 0) audio?.feed(data) else video.feed(data, flags and 1 != 0)
                                    }
                                } catch (e: Exception) {
                                    if (!session.closed) post { status = e.message ?: "The session ended" }
                                } finally {
                                    video?.release()
                                    audio?.release()
                                }
                            }.start()
                        }
                        override fun surfaceChanged(h: SurfaceHolder, f: Int, w: Int, ht: Int) {}
                        override fun surfaceDestroyed(h: SurfaceHolder) { session.close() }
                    })
                }
            },
            // The picture keeps its shape (letterboxed), whatever the screen's.
            modifier = Modifier.align(Alignment.Center).aspectRatio(aspect).fillMaxSize()
                .pointerInput(Unit) {
                    detectTapGestures(onTap = { click(1) }, onLongPress = { click(3) })
                }
                .pointerInput(Unit) {
                    detectDragGestures { change, drag ->
                        change.consume()
                        ev("t" to "rel", "dx" to drag.x * 1.4, "dy" to drag.y * 1.4)
                    }
                },
        )
        if (showPad) OnScreenPad(pad, Modifier.fillMaxSize())
        if (status.isNotEmpty()) {
            Text(status, color = Color.White, modifier = Modifier.align(Alignment.Center).padding(24.dp))
        }
        // Clear of the system bars: the status bar's gesture area takes touches.
        Row(Modifier.align(Alignment.TopEnd).systemBarsPadding().padding(top = 8.dp, end = 8.dp).background(Color(0x66000000)), verticalAlignment = Alignment.CenterVertically) {
            if (showKeys) {
                OutlinedTextField(
                    value = text, onValueChange = { text = it }, singleLine = true,
                    modifier = Modifier.padding(4.dp),
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { if (text.isNotEmpty()) ev("t" to "text", "s" to text); text = ""; key("Return") }),
                )
                TextButton({ key("Escape") }) { Text("Esc", color = Color.White) }
                TextButton({ key("Tab") }) { Text("Tab", color = Color.White) }
                TextButton({ key("BackSpace") }) { Text("⌫", color = Color.White) }
                TextButton({ key("Return") }) { Text("⏎", color = Color.White) }
            }
            TextButton({ showPad = !showPad }) { Text(if (showPad) "Hide pad" else "Pad", color = Color.White) }
            TextButton({ showKeys = !showKeys }) { Text(if (showKeys) "Hide keys" else "Keys", color = Color.White) }
            TextButton(onClose) { Text("Close", color = Color.White) }
        }
    }
}
