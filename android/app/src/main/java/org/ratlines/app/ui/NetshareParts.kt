package org.ratlines.app.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.json.JSONObject
import org.ratlines.app.RatVM
import org.ratlines.app.objects

private fun kindText(s: JSONObject) = when (s.optString("kind")) {
    "port" -> "ports " + (s.optJSONArray("ports")?.let { a -> (0 until a.length()).joinToString(", ") { a.getString(it) } } ?: "")
    "host" -> "whole host"
    "subnet" -> "whole network"
    else -> s.optString("kind")
}

/** The shares this phone uses: where to reach each, through whom. */
@Composable
fun SharesCard(vm: RatVM) {
    val ns by vm.netshares.collectAsState()
    val ctx = LocalContext.current
    LaunchedEffect(Unit) {
        while (true) {
            vm.loadNetshares()
            delay(10_000)
        }
    }
    val using = ns?.optJSONArray("using").objects()
    if (using.isEmpty()) return
    BfCard {
        Text("Shared with you", style = MaterialTheme.typography.titleLarge)
        Dim("Only these go through Ratlines; everything else uses your own connection.")
        using.forEach { s ->
            val reach = s.optString("reach")
            val firstPort = s.optJSONArray("ports")?.optString(0)?.substringBefore("/")?.substringBefore("-")
            val url = if (s.optString("kind") == "subnet") null else "http://$reach" + (firstPort?.let { ":$it" } ?: "")
            Column(Modifier.clickable(enabled = url != null) { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(s.optString("name"), fontWeight = FontWeight.SemiBold)
                    Chip(kindText(s))
                }
                Dim("$reach · via ${s.optString("via")}" + s.optString("via_owner").let { if (it.isNotEmpty()) " ($it)" else "" })
            }
        }
    }
}

/** Choosing an exit: none (default) or one of those offered to this phone. */
@Composable
fun ExitCard(vm: RatVM) {
    val ns by vm.netshares.collectAsState()
    val p = LocalPalette.current
    LaunchedEffect(Unit) { vm.loadNetshares() }
    val exits = ns?.optJSONArray("exits").objects()
    val current = ns?.optString("exit").orEmpty()
    BfCard {
        Text("Internet", style = MaterialTheme.typography.titleLarge)
        if (exits.isEmpty()) {
            Dim("Your internet traffic always uses your own connection. (No exit is offered to this phone.)")
            return@BfCard
        }
        Dim("By default only the mesh and shares go through Ratlines. An exit sends all your internet traffic through a device that offered it — its owner's connection, its rules.")
        val opts = listOf("" to "My own connection") + exits.map {
            val who = it.optString("via_owner").ifEmpty { "owner unknown" }
            it.optString("name") to "${it.optString("name")} — via ${it.optString("via")}, run by $who"
        }
        opts.forEach { (name, label) ->
            Row(Modifier.clickable { if (name != current) vm.setExit(name) }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = name == current, onClick = { if (name != current) vm.setExit(name) },
                    colors = RadioButtonDefaults.colors(selectedColor = p.accent, unselectedColor = p.muted))
                Text(label)
            }
        }
    }
}

/** Upkeep: what you owe the hosts you use, this month. */
@Composable
fun OwesCard(vm: RatVM) {
    val owes by vm.owes.collectAsState()
    LaunchedEffect(Unit) {
        while (true) {
            vm.loadOwes()
            delay(60_000)
        }
    }
    if (owes.isEmpty()) return
    BfCard {
        Text("Upkeep", style = MaterialTheme.typography.titleLarge)
        Dim("Your part of the power (and wear) of the machines you use, as their hosts measure it. You settle it with them directly.")
        owes.forEach { o ->
            val who = o.optString("host_owner").ifEmpty { o.optString("host") }
            Fact(o.optString("host"), "%.2f %s to %s".format(o.optDouble("amount"), o.optString("currency"), who))
        }
    }
}

/** Shared machines (exclusive resources): who has one, book, release. */
@Composable
fun ResourcesCard(vm: RatVM) {
    val rs by vm.resources.collectAsState()
    LaunchedEffect(Unit) {
        while (true) {
            vm.loadResources()
            delay(15_000)
        }
    }
    if (rs.isEmpty()) return
    BfCard {
        Text("Shared machines", style = MaterialTheme.typography.titleLarge)
        Dim("One person at a time. Book a slot; while it's yours, press Play (or connect to the address below).")
        rs.forEach { r ->
            val hold = r.optJSONObject("hold")
            val mine = hold?.optBoolean("mine") == true
            val state = when {
                r.optBoolean("present") -> "someone is at it"
                mine -> "yours until " + hhmm(hold!!.optString("until"))
                hold != null -> "in use by ${hold.optString("who")} until " + hhmm(hold.optString("until"))
                !r.optBoolean("offered") -> "not offered right now"
                else -> "free"
            }
            Fact(r.optString("name"), state)
            r.optJSONObject("play")?.let { pl ->
                Dim("Play machine: ${pl.optInt("width", 1920)}×${pl.optInt("height", 1080)} at ${pl.optInt("fps", 60)} fps")
            }
            if (mine) {
                r.optJSONArray("share_details").objects().forEach { sh ->
                    Fact("connect to", sh.optString("address"))
                }
            }
            if (mine && r.optJSONObject("play") != null) {
                Primary("Play", { vm.play(r.optString("host"), r.optString("name")) })
            }
            val myBooking = r.optJSONArray("bookings").objects().firstOrNull { it.optBoolean("mine") }
            if (myBooking != null) {
                Secondary("Release", { vm.release(myBooking.optString("id")) }, danger = true)
            } else if (r.optString("my_class").isNotEmpty()) {
                Primary("Book 1 hour", { vm.book(r.optString("name"), 60) })
            }
        }
    }
}

private fun hhmm(ts: String): String = runCatching {
    java.time.OffsetDateTime.parse(ts).atZoneSameInstant(java.time.ZoneId.systemDefault())
        .format(java.time.format.DateTimeFormatter.ofPattern("EEE HH:mm"))
}.getOrDefault(ts)
