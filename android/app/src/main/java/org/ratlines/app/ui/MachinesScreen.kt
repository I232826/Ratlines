package org.ratlines.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject
import org.ratlines.app.RatVM
import org.ratlines.app.objects
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

/** The machines in the network, and what this phone's owner can do with each. */
@Composable
fun MachinesScreen(vm: RatVM) {
    val machines by vm.machines.collectAsState()
    val resources by vm.resources.collectAsState()
    var open by rememberSaveable { mutableStateOf<String?>(null) }
    var more by rememberSaveable { mutableStateOf<String?>(null) }
    KeepCurrent(3000) { vm.loadMachines() }
    when {
        more == "devices" -> { BackHandler { more = null }; Column { Back("Machines") { more = null }; DevicesScreen(vm) } }
        more == "sharing" -> { BackHandler { more = null }; Column { Back("Machines") { more = null }; ShareScreen(vm) } }
        more == "coowned" -> { BackHandler { more = null }; Column { Back("Machines") { more = null }; CoOwnedScreen(vm) } }
        more == "inventory" -> { BackHandler { more = null }; Column { Back("Machines") { more = null }; InventoryScreen(vm) } }
        open != null -> { BackHandler { open = null }; MachineScreen(vm, open!!) { open = null } }
        else -> SwipeRefresh({ vm.loadMachines() }) { LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item { Text("Machines", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp)) }
            val mine = machines.filter { it.optBoolean("mine") && !it.optBoolean("revoked") }
            val others = machines.filter { !it.optBoolean("mine") && !it.optBoolean("revoked") }
            if (mine.isNotEmpty()) item { Section("Yours") }
            items(mine, key = { "m" + it.optString("name") }) { d -> MachineCard(d, resources) { open = d.optString("name") } }
            if (others.isNotEmpty()) item { Section("In the network") }
            items(others, key = { "o" + it.optString("name") }) { d -> MachineCard(d, resources) { open = d.optString("name") } }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(vertical = 8.dp)) {
                    Secondary("Co-owned", { more = "coowned" })
                    Secondary("Inventory", { more = "inventory" })
                    Secondary("Lost devices", { more = "devices" })
                    Secondary("Credit & hidden services", { more = "sharing" })
                }
            }
        } }
    }
}

@Composable
fun Section(text: String) {
    Text(text, color = LocalPalette.current.muted, fontWeight = FontWeight.Bold, fontSize = 15.sp, modifier = Modifier.padding(top = 8.dp))
}

@Composable
fun Back(text: String, onClick: () -> Unit) {
    Text("‹ $text", color = LocalPalette.current.muted, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(start = 20.dp, top = 12.dp, bottom = 4.dp).clickable(onClick = onClick))
}

private val USES = listOf("play" to "Gaming", "storage" to "Cloud storage", "compute" to "Compute", "containers" to "Containers", "services" to "Services")

fun playOf(resources: List<JSONObject>, host: String) = resources.firstOrNull { it.optString("host") == host && it.has("play") }

fun playState(r: JSONObject): Pair<String, Color?> {
    val p = Palette()
    val hold = r.optJSONObject("hold")
    return when {
        hold != null && hold.optBoolean("mine") -> "Yours now" to p.accent
        hold != null || r.optBoolean("present") -> "In use" to p.amber
        !r.optBoolean("offered") && r.optBoolean("volunteer") -> "Not lent now" to null
        else -> "Free now" to p.green
    }
}

private fun Palette() = InkNight

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MachineCard(d: JSONObject, resources: List<JSONObject>, onClick: () -> Unit) {
    val p = LocalPalette.current
    val gives = d.optJSONArray("gives")?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
    BfCard(Modifier.clickable(onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Dot(!d.optBoolean("quarantined"))
            Spacer(Modifier.width(10.dp))
            Text(d.optString("name"), style = MaterialTheme.typography.titleLarge)
        }
        Dim(when {
            d.optBoolean("self") -> "This phone"
            d.optBoolean("mine") -> "Yours"
            d.optString("owner").isNotEmpty() -> d.optString("owner").substringBefore(" #")
            else -> "The network's own"
        })
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val r = playOf(resources, d.optString("name"))
            if (r != null) {
                val (txt, c) = playState(r)
                Text("Gaming · ${txt.lowercase()}", fontSize = 12.sp, fontWeight = FontWeight.SemiBold,
                    color = if (c != null) p.bg else p.body,
                    modifier = Modifier.background(c ?: p.well, CircleShape).padding(horizontal = 11.dp, vertical = 4.dp))
            }
            USES.filter { (k, _) -> k in gives && !(k == "play" && r != null) }.forEach { (_, w) -> Chip(w) }
            if (gives.isEmpty() && r == null) Dim(if (d.optBoolean("mine")) "Nothing offered" else "Nothing shared")
        }
    }
}

private val hm = DateTimeFormatter.ofPattern("EEE HH:mm")
fun at(iso: String): String = runCatching { ZonedDateTime.parse(iso).withZoneSameInstant(ZoneId.systemDefault()).format(hm) }.getOrDefault(iso)

/** One machine: what this phone's owner can do on it. */
@Composable
fun MachineScreen(vm: RatVM, name: String, back: () -> Unit) {
    val machines by vm.machines.collectAsState()
    val resources by vm.resources.collectAsState()
    val ctrs by vm.containers.collectAsState()
    val d = machines.firstOrNull { it.optString("name") == name } ?: return
    val gives = d.optJSONArray("gives")?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
    val play = playOf(resources, name)
    var booking by remember { mutableStateOf(false) }
    var making by remember { mutableStateOf(false) }
    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("‹ Machines", color = LocalPalette.current.muted, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 12.dp).clickable(onClick = back)) }
        item {
            Text(name, style = MaterialTheme.typography.headlineMedium)
            Dim(listOfNotNull(if (d.optBoolean("mine")) "yours" else d.optString("owner").substringBefore(" #").ifEmpty { null }?.let { "$it's" }, d.optString("mesh_ip").ifEmpty { null }).joinToString(" · "))
        }
        if (d.optBoolean("offline")) item { Secondary("Remove from the list", { vm.forget(name) { back() } }) }
        if (d.optBoolean("mine") && !d.optBoolean("self")) item {
            Dim("What it offers is set up from one of your computers. Your machines don't take that from phones, so a lost phone can't change them.")
        }
        if (play != null) item { PlayCard(vm, play, d) { booking = true } }
        if (play != null) {
            val bs = play.optJSONArray("bookings").objects()
            if (bs.isNotEmpty()) item { Section("This week") }
            items(bs, key = { it.optString("id") }) { b ->
                val mine = b.optBoolean("mine")
                Row(Modifier.fillMaxWidth().background(LocalPalette.current.card, RoundedCornerShape(16.dp))
                    .border(1.dp, if (mine) LocalPalette.current.text else LocalPalette.current.line, RoundedCornerShape(16.dp)).padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("${at(b.optString("from"))} – ${at(b.optString("until")).substringAfter(" ")}", fontWeight = FontWeight.SemiBold)
                        Dim(if (mine) "you" else b.optString("who").substringBefore(" #"))
                    }
                    if (mine) TextButton({ vm.release(b.optString("id")) }) { Text("Cancel", color = LocalPalette.current.red) }
                }
            }
        }
        if ("containers" in gives) {
            val mine = ctrs?.optJSONArray("containers").objects().filter { it.optString("host") == name }
            item { Section("Your containers here") }
            items(mine, key = { it.optString("id") }) { c -> ContainerRow(vm, name, c) }
            item {
                if (mine.isEmpty()) Dim("None yet.")
                Spacer(Modifier.padding(2.dp))
                Secondary("A new one", { making = true })
            }
        }
        if ("storage" in gives) item { BfCard { Text("Your private cloud keeps pieces here", fontWeight = FontWeight.SemiBold); Dim("Encrypted on your devices: it can't read them. Open Files.") } }
        if (gives.isEmpty() && play == null) item { Dim(if (d.optBoolean("mine")) "What it offers is set up on it." else "Nothing shared with you on it.") }
        item { Spacer(Modifier.padding(12.dp)) }
    }
    if (booking && play != null) BookDialog(vm, play) { booking = false }
    if (making) NewContainerDialog(vm, name) { making = false }
}

@Composable
fun PlayCard(vm: RatVM, r: JSONObject, d: JSONObject, book: () -> Unit) {
    val p = LocalPalette.current
    val hold = r.optJSONObject("hold")
    val line = r.optJSONArray("line").objects()
    val inLine = line.any { it.optBoolean("mine") }
    BfCard {
        val (state, c) = playState(r)
        Text(when {
            hold != null && hold.optBoolean("mine") -> "It's yours until ${at(hold.optString("until"))}"
            hold != null -> "${hold.optString("who").substringBefore(" #")} has it until ${at(hold.optString("until"))}"
            else -> state
        }, style = MaterialTheme.typography.titleLarge, color = c ?: p.text)
        val price = r.optDouble("price_per_hour", 0.0)
        if (price > 0 && r.optString("my_class") != "owner") {
            val left = if (r.has("my_credit_left")) r.optLong("my_credit_left") else null
            val owner = d.optString("owner").substringBefore(" #").ifEmpty { "its owner" }
            Text(if (left != null && left < price * 100 / 12) "%.2f %s an hour. Pay %s ahead to play.".format(price, r.optString("currency", "EUR"), owner)
                 else "%.2f %s an hour%s".format(price, r.optString("currency", "EUR"), if (left != null) ": enough for about %.1f h".format(left / 100.0 / price) else ""))
        }
        val turn = r.optInt("turn_minutes")
        if (turn > 0) Dim("Turns of %s h while others wait; nobody waiting: it goes on.".format(if (turn % 60 == 0) "${turn / 60}" else "%.1f".format(turn / 60.0)))
        if (line.isNotEmpty()) Dim("In line: " + line.joinToString(", ") { if (it.optBoolean("mine")) "you" else it.optString("who").substringBefore(" #") })
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (hold != null && hold.optBoolean("mine")) Primary("Play", { vm.play(r.optString("host"), r.optString("name")) })
            if (r.optString("my_class").isNotEmpty()) {
                if (turn > 0) {
                    if (inLine) Secondary("Leave the line", { vm.leaveLine(r.optString("name")) }, danger = true)
                    else if (hold == null || !hold.optBoolean("mine")) Primary("Get in line", { vm.joinLine(r.optString("name")) })
                }
                Secondary("Book a time", book)
            }
        }
    }
}

@Composable
fun BookDialog(vm: RatVM, r: JSONObject, close: () -> Unit) {
    val days = (0 until 7).map { ZonedDateTime.now().plusDays(it.toLong()) }
    var day by remember { mutableStateOf(0) }
    var hour by remember { mutableStateOf(((ZonedDateTime.now().hour + 1) % 24)) }
    val longest = (if (r.optInt("turn_minutes") > 0) r.optInt("turn_minutes") else if (r.optInt("max_session_minutes") > 0) r.optInt("max_session_minutes") else 240)
    var minutes by remember { mutableStateOf(minOf(60, longest)) }
    AlertDialog(onDismissRequest = close, title = { Text("Book ${r.optString("name")}") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Stepper("Day", days[day].format(DateTimeFormatter.ofPattern("EEE d MMM")), { day = (day + 6) % 7 }, { day = (day + 1) % 7 })
            Stepper("From", "%02d:00".format(hour), { hour = (hour + 23) % 24 }, { hour = (hour + 1) % 24 })
            Stepper("For", "%.1f h".format(minutes / 60.0), { minutes = maxOf(30, minutes - 30) }, { minutes = minOf(longest, minutes + 30) })
        }
    }, confirmButton = {
        TextButton({
            val from = days[day].withHour(hour).withMinute(0).withSecond(0).withNano(0)
            vm.bookAt(r.optString("name"), from.format(DateTimeFormatter.ISO_OFFSET_DATE_TIME), minutes); close()
        }) { Text("Book") }
    }, dismissButton = { TextButton(close) { Text("Cancel") } })
}

@Composable
fun Stepper(label: String, value: String, minus: () -> Unit, plus: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Text(label, Modifier.weight(1f), color = LocalPalette.current.muted)
        TextButton(minus) { Text("−", fontSize = 20.sp) }
        Text(value, fontWeight = FontWeight.SemiBold)
        TextButton(plus) { Text("+", fontSize = 20.sp) }
    }
}

@Composable
fun ContainerRow(vm: RatVM, host: String, c: JSONObject) {
    val p = LocalPalette.current
    val running = c.optBoolean("running")
    var confirm by remember { mutableStateOf(false) }
    BfCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Dot(if (running) true else null)
            Spacer(Modifier.width(10.dp))
            Text(c.optString("name"), style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
        }
        Dim(listOfNotNull(if (running) "running" else "stopped", c.optString("image"),
            c.optString("via").ifEmpty { null }?.let { "internet via $it" }).joinToString(" · "))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Primary("Terminal", { vm.openTerminal(host, c.optString("id")) })
            Secondary(if (running) "Stop" else "Start", { vm.containerAct(host, c.optString("id"), if (running) "stop" else "start") })
            Secondary("Remove", { confirm = true }, danger = true)
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("Remove ${c.optString("name")}?") },
        text = { Text("It goes, with everything in it.") },
        confirmButton = { TextButton({ confirm = false; vm.containerAct(host, c.optString("id"), "remove") }) { Text("Remove", color = p.red) } },
        dismissButton = { TextButton({ confirm = false }) { Text("Keep it") } })
}

@Composable
fun NewContainerDialog(vm: RatVM, host: String, close: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var image by remember { mutableStateOf("") }
    var internet by remember { mutableStateOf(true) }
    AlertDialog(onDismissRequest = close, title = { Text("A container on $host") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Field(name, { name = it.lowercase().filter { ch -> ch.isLetterOrDigit() || ch == '-' } }, "Name, e.g. web")
            Field(image, { image = it }, "Image (empty: Debian)")
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) { Text("Internet"); Dim("Through your way out (Settings)") }
                Switch(internet, { internet = it })
            }
        }
    }, confirmButton = { TextButton({ if (name.isNotBlank()) { vm.newContainer(host, name, image, internet); close() } }) { Text("Make it") } },
        dismissButton = { TextButton(close) { Text("Cancel") } })
}
