package org.ratlines.app.play

import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import kotlin.math.roundToInt
import kotlin.math.sqrt

/** Buttons, as bits in the session protocol (cmd/ratlines-play). */
object PadBit {
    const val A = 1; const val B = 2; const val X = 4; const val Y = 8
    const val LB = 16; const val RB = 32; const val VIEW = 64; const val MENU = 128
    const val HOME = 256; const val L3 = 512; const val R3 = 1024
}

/** The pad's state, sent whenever it changes (physical and on-screen alike). */
class PadState(private val send: (JSONObject) -> Unit) {
    var buttons = 0; var lx = 0f; var ly = 0f; var rx = 0f; var ry = 0f
    var lt = 0f; var rt = 0f; var hx = 0; var hy = 0
    private var last = ""

    fun push() {
        val j = JSONObject().put("t", "pad").put("buttons", buttons)
            .put("lx", lx.toDouble()).put("ly", ly.toDouble()).put("rx", rx.toDouble()).put("ry", ry.toDouble())
            .put("lt", lt.toDouble()).put("rt", rt.toDouble()).put("hx", hx).put("hy", hy)
        val s = j.toString()
        if (s != last) { last = s; send(j) }
    }

    fun button(bit: Int, down: Boolean) {
        buttons = if (down) buttons or bit else buttons and bit.inv()
        push()
    }

    /** A physical controller's buttons; true if handled. */
    fun key(e: KeyEvent): Boolean {
        val down = e.action == KeyEvent.ACTION_DOWN
        val bit = when (e.keyCode) {
            KeyEvent.KEYCODE_BUTTON_A -> PadBit.A
            KeyEvent.KEYCODE_BUTTON_B -> PadBit.B
            KeyEvent.KEYCODE_BUTTON_X -> PadBit.X
            KeyEvent.KEYCODE_BUTTON_Y -> PadBit.Y
            KeyEvent.KEYCODE_BUTTON_L1 -> PadBit.LB
            KeyEvent.KEYCODE_BUTTON_R1 -> PadBit.RB
            KeyEvent.KEYCODE_BUTTON_SELECT -> PadBit.VIEW
            KeyEvent.KEYCODE_BUTTON_START -> PadBit.MENU
            KeyEvent.KEYCODE_BUTTON_MODE -> PadBit.HOME
            KeyEvent.KEYCODE_BUTTON_THUMBL -> PadBit.L3
            KeyEvent.KEYCODE_BUTTON_THUMBR -> PadBit.R3
            else -> 0
        }
        if (bit != 0) { button(bit, down); return true }
        when (e.keyCode) { // d-pads that come as keys
            KeyEvent.KEYCODE_DPAD_UP -> { hy = if (down) -1 else 0; push(); return true }
            KeyEvent.KEYCODE_DPAD_DOWN -> { hy = if (down) 1 else 0; push(); return true }
            KeyEvent.KEYCODE_DPAD_LEFT -> { hx = if (down) -1 else 0; push(); return true }
            KeyEvent.KEYCODE_DPAD_RIGHT -> { hx = if (down) 1 else 0; push(); return true }
        }
        return false
    }

    /** A physical controller's sticks, triggers and hat; true if handled. */
    fun motion(e: MotionEvent): Boolean {
        if (e.source and InputDevice.SOURCE_JOYSTICK != InputDevice.SOURCE_JOYSTICK || e.action != MotionEvent.ACTION_MOVE) return false
        lx = e.getAxisValue(MotionEvent.AXIS_X); ly = e.getAxisValue(MotionEvent.AXIS_Y)
        rx = e.getAxisValue(MotionEvent.AXIS_Z); ry = e.getAxisValue(MotionEvent.AXIS_RZ)
        lt = maxOf(e.getAxisValue(MotionEvent.AXIS_LTRIGGER), e.getAxisValue(MotionEvent.AXIS_BRAKE))
        rt = maxOf(e.getAxisValue(MotionEvent.AXIS_RTRIGGER), e.getAxisValue(MotionEvent.AXIS_GAS))
        hx = e.getAxisValue(MotionEvent.AXIS_HAT_X).roundToInt(); hy = e.getAxisValue(MotionEvent.AXIS_HAT_Y).roundToInt()
        push()
        return true
    }
}

/** An on-screen pad: left stick, A/B/X/Y, shoulders, View/Menu. */
@Composable
fun OnScreenPad(pad: PadState, modifier: Modifier = Modifier) {
    Box(modifier.systemBarsPadding()) {
        Stick(pad, Modifier.align(Alignment.BottomStart).padding(28.dp))
        Column(Modifier.align(Alignment.BottomEnd).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            PadButton("Y", Color(0xFFE0B020), pad, PadBit.Y)
            Row {
                PadButton("X", Color(0xFF2F6FDB), pad, PadBit.X)
                Box(Modifier.size(56.dp))
                PadButton("B", Color(0xFFD03A2F), pad, PadBit.B)
            }
            PadButton("A", Color(0xFF3BA55C), pad, PadBit.A)
        }
        Row(Modifier.align(Alignment.TopStart).padding(top = 72.dp, start = 24.dp)) {
            PadButton("LB", Color.DarkGray, pad, PadBit.LB, wide = true)
        }
        Row(Modifier.align(Alignment.TopEnd).padding(top = 72.dp, end = 24.dp)) {
            PadButton("RB", Color.DarkGray, pad, PadBit.RB, wide = true)
        }
        Row(Modifier.align(Alignment.BottomCenter).padding(bottom = 24.dp)) {
            PadButton("View", Color.DarkGray, pad, PadBit.VIEW, wide = true)
            Box(Modifier.size(16.dp))
            PadButton("Menu", Color.DarkGray, pad, PadBit.MENU, wide = true)
        }
    }
}

@Composable
private fun PadButton(label: String, color: Color, pad: PadState, bit: Int, wide: Boolean = false) {
    var held by remember { mutableStateOf(false) }
    Box(
        Modifier.padding(4.dp)
            .size(if (wide) 72.dp else 52.dp, if (wide) 40.dp else 52.dp)
            .background(color.copy(alpha = if (held) 0.9f else 0.45f), if (wide) RoundedCornerShape(12.dp) else CircleShape)
            .pointerInput(bit) {
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    held = true; pad.button(bit, true)
                    do {
                        val ev = awaitPointerEvent()
                    } while (ev.changes.any { it.pressed })
                    held = false; pad.button(bit, false)
                }
            },
        contentAlignment = Alignment.Center,
    ) { Text(label, color = Color.White) }
}

@Composable
private fun Stick(pad: PadState, modifier: Modifier) {
    val radius = 60f
    var knob by remember { mutableStateOf(IntOffset.Zero) }
    Box(
        modifier.size(150.dp).border(2.dp, Color(0x88FFFFFF), CircleShape).background(Color(0x33000000), CircleShape)
            .pointerInput(Unit) {
                val r = radius * density
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    var x = 0f; var y = 0f
                    do {
                        val ev = awaitPointerEvent()
                        ev.changes.forEach { x += it.positionChange().x; y += it.positionChange().y; it.consume() }
                        val len = sqrt(x * x + y * y)
                        if (len > r) { x = x / len * r; y = y / len * r }
                        knob = IntOffset(x.roundToInt(), y.roundToInt())
                        pad.lx = x / r; pad.ly = y / r; pad.push()
                    } while (ev.changes.any { it.pressed })
                    knob = IntOffset.Zero; pad.lx = 0f; pad.ly = 0f; pad.push()
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Box(Modifier.offset { knob }.size(56.dp).background(Color(0xBBFFFFFF), CircleShape))
    }
}
