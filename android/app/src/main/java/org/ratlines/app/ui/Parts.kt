package org.ratlines.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.cos
import kotlin.math.sin

/** The Burrowkin swarm ring: a dotted circle around a red centre. */
@Composable
fun SwarmMark(size: Dp = 34.dp) {
    val p = LocalPalette.current
    Canvas(Modifier.size(size)) {
        val r = this.size.minDimension / 2 - 3.dp.toPx()
        val dot = (this.size.minDimension / 22).coerceAtLeast(1.4.dp.toPx())
        for (i in 0 until 24) {
            val a = 2 * Math.PI * i / 24
            drawCircle(p.text, dot, Offset(center.x + r * cos(a).toFloat(), center.y + r * sin(a).toFloat()))
        }
        drawCircle(p.red, this.size.minDimension / 9, center)
    }
}

@Composable
fun BfCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    Column(
        modifier.fillMaxWidth()
            .background(p.card, RoundedCornerShape(20.dp))
            .border(1.5.dp, p.line, RoundedCornerShape(20.dp))
            .padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        content = content,
    )
}

@Composable
fun Eyebrow(text: String) {
    Text(text.uppercase(), fontFamily = Fonts.Mono, fontSize = 10.5.sp, letterSpacing = 1.sp, color = LocalPalette.current.muted)
}

@Composable
fun Dim(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, color = LocalPalette.current.muted, fontSize = 13.sp)
}

@Composable
fun Dot(on: Boolean?, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val c = when (on) { true -> p.text; false -> p.red; null -> p.muted }
    Box(modifier.size(9.dp).background(c, CircleShape))
}

@Composable
fun Chip(text: String, danger: Boolean = false) {
    val p = LocalPalette.current
    Text(
        text, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = if (danger) p.red else p.text,
        modifier = Modifier.border(1.5.dp, if (danger) p.red else p.line, CircleShape).padding(horizontal = 10.dp, vertical = 2.dp),
    )
}

@Composable
fun Primary(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val p = LocalPalette.current
    Button(
        onClick, modifier, enabled = enabled, shape = CircleShape,
        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.onAccent),
        contentPadding = PaddingValues(horizontal = 22.dp, vertical = 12.dp),
    ) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
fun Secondary(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, danger: Boolean = false, enabled: Boolean = true) {
    val p = LocalPalette.current
    OutlinedButton(
        onClick, modifier, enabled = enabled, shape = CircleShape,
        border = BorderStroke(1.5.dp, if (danger) p.red else p.text),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = if (danger) p.red else p.text),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 10.dp),
    ) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
fun Field(value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier, singleLine: Boolean = true, minLines: Int = 1, mono: Boolean = false) {
    val p = LocalPalette.current
    OutlinedTextField(
        value, onChange, modifier.fillMaxWidth(), label = { Text(label) }, singleLine = singleLine, minLines = minLines,
        shape = RoundedCornerShape(14.dp),
        textStyle = androidx.compose.ui.text.TextStyle(fontFamily = if (mono) Fonts.Mono else Fonts.Body, fontSize = if (mono) 12.sp else 15.sp, color = p.text),
        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = p.text, unfocusedBorderColor = p.line, focusedLabelColor = p.text, cursorColor = p.text),
    )
}

@Composable
fun Fact(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.padding(end = 12.dp).size(width = 104.dp, height = 18.dp), contentAlignment = Alignment.CenterStart) { Eyebrow(label) }
        Text(value, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun Notice(text: String) {
    val p = LocalPalette.current
    Text(text, color = p.red, fontSize = 13.sp,
        modifier = Modifier.fillMaxWidth().border(1.5.dp, p.red, RoundedCornerShape(14.dp)).padding(12.dp))
}

fun size(b: Long): String = when {
    b < 1024 -> "$b B"
    b < 1024 * 1024 -> "%.1f kB".format(b / 1024.0)
    b < 1024L * 1024 * 1024 -> "%.1f MB".format(b / 1048576.0)
    else -> "%.1f GB".format(b / 1073741824.0)
}

/** "3m ago" from an RFC 3339 time. */
fun ago(iso: String?): String {
    if (iso.isNullOrEmpty() || iso.startsWith("0001-")) return "never"
    val t = runCatching { java.time.OffsetDateTime.parse(iso).toInstant().toEpochMilli() }.getOrNull() ?: return iso
    val s = ((System.currentTimeMillis() - t) / 1000).coerceAtLeast(0)
    return when {
        s < 60 -> "${s}s ago"
        s < 3600 -> "${s / 60}m ago"
        s < 86400 -> "${s / 3600}h ago"
        else -> "${s / 86400}d ago"
    }
}
