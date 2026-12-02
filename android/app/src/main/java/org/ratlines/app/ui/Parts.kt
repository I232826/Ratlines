package org.ratlines.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.foundation.Image
import org.ratlines.app.R
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Asks again every ms while the screen is in front: at once, and then once the last answer is in. */
@Composable
fun KeepCurrent(ms: Long, key: Any? = Unit, load: () -> Job) {
    val life = LocalLifecycleOwner.current
    val ask by rememberUpdatedState(load)
    LaunchedEffect(key, life) {
        life.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                ask().join()
                delay(ms)
            }
        }
    }
}

/** A page that's asked anew when swiped down; load's job ends when it has its answer. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SwipeRefresh(load: () -> Job, content: @Composable () -> Unit) {
    var loading by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PullToRefreshBox(loading, {
        loading = true
        scope.launch {
            load().join()
            delay(400) // an answer at once would leave nothing to see
            loading = false
        }
    }, Modifier.fillMaxSize()) { content() }
}

/** The Ratlines icon: the rat with a keyhole, in its rounded square. */
@Composable
fun AppMark(size: Dp = 34.dp) {
    Image(painterResource(R.drawable.ic_logo), contentDescription = null, modifier = Modifier.size(size))
}

@Composable
fun BfCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    Column(
        modifier.fillMaxWidth()
            .background(p.card, RoundedCornerShape(24.dp))
            .border(1.dp, p.line, RoundedCornerShape(24.dp))
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content,
    )
}

@Composable
fun Eyebrow(text: String) {
    Text(text.uppercase(), fontFamily = Fonts.Body, fontWeight = FontWeight.SemiBold, fontSize = 11.5.sp, letterSpacing = 1.sp, color = LocalPalette.current.muted)
}

@Composable
fun Dim(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, color = LocalPalette.current.muted, fontSize = 13.sp)
}

@Composable
fun Dot(on: Boolean?, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val c = when (on) { true -> p.green; false -> p.red; null -> p.muted }
    Box(modifier.size(9.dp).background(c, CircleShape))
}

@Composable
fun Chip(text: String, danger: Boolean = false) {
    val p = LocalPalette.current
    Text(
        text, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = if (danger) p.red else p.body,
        modifier = Modifier.background(if (danger) p.bg else p.well, CircleShape).border(1.dp, if (danger) p.red else p.line, CircleShape)
            .padding(horizontal = 11.dp, vertical = 4.dp),
    )
}

@Composable
fun Primary(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val p = LocalPalette.current
    Button(
        onClick, modifier, enabled = enabled, shape = CircleShape,
        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.onAccent),
        contentPadding = PaddingValues(horizontal = 26.dp, vertical = 15.dp),
    ) { Text(text, fontFamily = Fonts.Display, fontWeight = FontWeight.Bold, fontSize = 16.sp) }
}

@Composable
fun Secondary(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, danger: Boolean = false, enabled: Boolean = true) {
    val p = LocalPalette.current
    OutlinedButton(
        onClick, modifier, enabled = enabled, shape = CircleShape,
        border = BorderStroke(1.dp, if (danger) p.red else Color(0xFF4A453F)),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = if (danger) p.red else p.text),
        contentPadding = PaddingValues(horizontal = 22.dp, vertical = 13.dp),
    ) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
fun Field(value: String, onChange: (String) -> Unit, label: String, modifier: Modifier = Modifier, singleLine: Boolean = true, minLines: Int = 1, mono: Boolean = false) {
    val p = LocalPalette.current
    OutlinedTextField(
        value, onChange, modifier.fillMaxWidth(), label = { Text(label) }, singleLine = singleLine, minLines = minLines,
        shape = RoundedCornerShape(14.dp),
        textStyle = androidx.compose.ui.text.TextStyle(fontFamily = if (mono) Fonts.Mono else Fonts.Body, fontSize = if (mono) 12.sp else 15.sp, color = p.text),
        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = p.accent, unfocusedBorderColor = p.line, focusedLabelColor = p.accent, cursorColor = p.accent),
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
        modifier = Modifier.fillMaxWidth().border(1.dp, p.red, RoundedCornerShape(18.dp)).padding(14.dp))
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
