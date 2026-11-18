package org.ratlines.app.ui

import android.app.admin.DevicePolicyManager
import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.delay
import org.json.JSONObject
import org.ratlines.app.Autopanic
import org.ratlines.app.RatVM

private val triggerNames = linkedMapOf(
    "unseen" to "Not seen by the network",
    "no_unlock" to "Not unlocked",
    "sim_change" to "SIM removed or swapped",
    "failed_unlocks" to "Failed unlocks",
    "untrusted" to "Away from trusted devices",
)

private fun actionText(a: String) = when (a) {
    "warn" -> "warn"
    "wipe" -> "wipe this phone's keys"
    "quarantine" -> "quarantine itself"
    "panic" -> "revoke everywhere and wipe"
    else -> a
}

/** Go durations ("10h0m0s") as people say them. */
private fun pretty(d: String): String {
    val m = Regex("""(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?""").matchEntire(d) ?: return d
    val secs = (m.groupValues[1].toLongOrNull() ?: 0) * 3600 + (m.groupValues[2].toLongOrNull() ?: 0) * 60 + (m.groupValues[3].toDoubleOrNull()?.toLong() ?: 0)
    return when {
        secs >= 86400 && secs % 86400 == 0L -> "${secs / 86400} d"
        secs >= 3600 && secs % 3600 == 0L -> "${secs / 3600} h"
        secs >= 60 && secs % 60 == 0L -> "${secs / 60} min"
        else -> "$secs s"
    }
}

/** Autopanic as set by the network's admins: read-only here, plus the
 *  countdown's "it's me" and the failed-unlock permission. */
@Composable
fun AutopanicCard(vm: RatVM) {
    val ap by vm.autopanic.collectAsState()
    val ctx = LocalContext.current
    LaunchedEffect(Unit) {
        while (true) {
            vm.loadAutopanic()
            delay(5000)
        }
    }
    BfCard {
        Text("Autopanic", style = MaterialTheme.typography.titleLarge)
        val settings = ap?.optJSONObject("settings")
        val triggers = triggerNames.mapNotNull { (k, label) -> settings?.optJSONObject(k)?.let { Triple(k, label, it) } }
        if (ap == null) {
            Dim("Connect to see what your network's admins set for this phone.")
        } else if (triggers.isEmpty()) {
            Dim("Your network's admins haven't set any for this phone's roles.")
        } else {
            Dim("Set by your network's admins. This phone acts on its own when:")
            triggers.forEach { (k, label, t) -> Fact(label, describe(k, t)) }
        }
        ap?.optJSONArray("pending")?.let { p ->
            for (i in 0 until p.length()) {
                val c = p.getJSONObject(i)
                Notice("Countdown: ${triggerNames[c.optString("trigger")] ?: c.optString("trigger")} → ${actionText(c.optString("action"))} at ${c.optString("deadline").take(19).replace('T', ' ')}")
            }
            if (p.length() > 0) Primary("It's me — stop it", { vm.cancelAutopanic() })
        }
        if (settings?.has("failed_unlocks") == true) {
            val active = remember(ap) { Autopanic.adminActive(ctx) }
            if (active) Dim("Failed unlocks are being counted.")
            else Secondary("Let Ratlines count failed unlocks", {
                ctx.startActivity(Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                    .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, Autopanic.adminComponent(ctx))
                    .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "Ratlines only counts failed unlocks, for the autopanic your network's admins set up."))
            })
        }
    }
}

private fun describe(k: String, t: JSONObject): String {
    val what = when (k) {
        "failed_unlocks" -> "${t.optInt("count")} wrong"
        "sim_change" -> "at once"
        else -> "after " + pretty(t.optString("after"))
    }
    var s = "$what → ${actionText(t.optString("action"))}"
    if (t.optString("countdown").isNotEmpty()) s += ", ${pretty(t.optString("countdown"))} to cancel"
    if (t.optString("wipe_after").isNotEmpty()) s += ", wipe after ${pretty(t.optString("wipe_after"))}"
    return s
}
