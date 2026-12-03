package org.ratlines.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.json.JSONArray
import org.json.JSONObject
import org.ratlines.app.RatVM
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val KINDS = listOf("phone" to "📱 Phone", "laptop" to "💻 Laptop", "tablet" to "📟 Tablet", "desktop" to "🖥️ Desktop", "other" to "🧰 Other")
private val CONDITIONS = listOf("working" to "🟢 Working", "partly" to "🟡 Partly", "in repair" to "🟠 In repair", "broken" to "🔴 Broken", "parts only" to "⚫ Parts only")
private val STATUS = listOf("in use" to "In use", "spare" to "Spare", "lent" to "Lent")

/** The sheet's sections: title, then (key, label). */
private val SECTIONS = listOf(
    "Hardware" to listOf("cpu" to "CPU", "memory" to "RAM / storage", "battery" to "Battery"),
    "Condition" to listOf("faults" to "Faults", "outside" to "Outside"),
    "Software" to listOf("system" to "System", "root" to "Root / bootloader", "linux" to "Linux"),
    "Use" to listOf("use_now" to "Now", "use_next" to "Planned"),
)

private fun JSONObject.s(k: String) = optString(k)
private fun heading(i: JSONObject) = listOf("name", "model", "model_no").map { i.s(it) }.filter { it.isNotEmpty() }.joinToString(" ")
private fun marks(i: JSONObject) = listOf(KINDS.toMap()[i.s("kind")] ?: i.s("kind"), CONDITIONS.toMap()[i.s("condition")] ?: "").filter { it.isNotEmpty() }.joinToString(" · ")
private fun tasks(i: JSONObject): List<String> = i.optJSONArray("tasks")?.let { a -> (0 until a.length()).map { a.optString(it) } } ?: emptyList()
/** Someone in the network by their name now; anyone else as written. */
private fun whose(i: JSONObject, me: String, names: Map<String, String>): String {
    val id = i.s("whose_id")
    if (id.isEmpty()) return i.s("whose")
    return if (id == me) "you" else names[id] ?: i.s("whose")
}

private fun day(ms: Long) = SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(Date(ms))

/** One thing as text, the way people keep it by hand. */
private fun sheet(i: JSONObject): String {
    val out = mutableListOf(heading(i))
    if (marks(i).isNotEmpty()) out += marks(i)
    for ((title, fields) in SECTIONS) {
        val have = fields.filter { i.s(it.first).isNotEmpty() }
        if (have.isNotEmpty()) out += listOf("", title, "") + have.map { "* ${it.second}: ${i.s(it.first)}" }
    }
    val t = tasks(i)
    if (t.isNotEmpty()) out += listOf("", "Tasks (most important first)") + t.mapIndexed { n, s -> "${n + 1}. $s" }
    if (i.s("notes").isNotEmpty()) out += listOf("", "Notes / how-to:", i.s("notes"))
    if (i.optLong("updated") > 0) out += listOf("", "Updated: " + day(i.optLong("updated")))
    return out.joinToString("\n")
}

/** The network's list of things: a sheet per device, on Ratlines or not. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InventoryScreen(vm: RatVM) {
    val items by vm.inventory.collectAsState()
    val (me, names) = vm.people.collectAsState().value
    var q by rememberSaveable { mutableStateOf("") }
    var kind by rememberSaveable { mutableStateOf("") }
    var open by remember { mutableStateOf(setOf<String>()) }
    var editing by remember { mutableStateOf<JSONObject?>(null) }
    val clip = LocalClipboardManager.current
    KeepCurrent(5000) { vm.loadInventory() }
    val words = q.trim().lowercase().split(" ").filter { it.isNotEmpty() }
    val shown = items.filter { i ->
        val text = (sheet(i) + " " + whose(i, me, names) + " " + listOf("whose", "where", "status", "lent_to", "machine").joinToString(" ") { i.s(it) }).lowercase()
        (kind.isEmpty() || i.s("kind") == kind) && words.all { it in text }
    }
    SwipeRefresh({ vm.loadInventory() }) {
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item { Text("Inventory", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 8.dp)) }
            item { Field(q, { q = it }, "Search") }
            item {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for ((k, t) in KINDS) FilterChip(kind == k, { kind = if (kind == k) "" else k }, { Text(t) })
                }
            }
            item { Secondary("Add…", { editing = JSONObject() }) }
            if (shown.isEmpty()) item { Dim(if (items.isEmpty()) "Nothing here yet: add a device, a part, anything." else "Nothing matches.") }
            items(shown, key = { it.s("by") + it.s("id") }) { i ->
                val key = i.s("by") + i.s("id")
                val isOpen = key in open
                BfCard(Modifier.clickable { open = if (isOpen) open - key else open + key }) {
                    Text(heading(i), style = MaterialTheme.typography.titleLarge)
                    val status = if (i.s("status") == "lent" && i.s("lent_to").isNotEmpty()) "Lent to ${i.s("lent_to")}" else STATUS.toMap()[i.s("status")] ?: ""
                    Dim(listOf(marks(i), whose(i, me, names), i.s("where"), status).filter { it.isNotEmpty() }.joinToString(" · "))
                    if (isOpen) {
                        for ((title, fields) in SECTIONS) {
                            val have = fields.filter { i.s(it.first).isNotEmpty() }
                            if (have.isEmpty()) continue
                            Eyebrow(title)
                            for ((k, l) in have) Fact(l, i.s(k))
                        }
                        val t = tasks(i)
                        if (t.isNotEmpty()) {
                            Eyebrow("Tasks")
                            t.forEachIndexed { n, s -> Text("${n + 1}. $s") }
                        }
                        if (i.s("notes").isNotEmpty()) {
                            Eyebrow("Notes / how-to")
                            Text(i.s("notes"))
                        }
                        val who = if (i.optBoolean("mine")) "you" else i.s("by").substringBefore(" #")
                        Dim(listOfNotNull(i.optLong("updated").takeIf { it > 0 }?.let { "Updated " + day(it) }, "by $who",
                            i.s("machine").takeIf { it.isNotEmpty() }?.let { "is the machine $it" }).joinToString(" · "))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Secondary("Copy as text", { clip.setText(AnnotatedString(sheet(i))); vm.notify("Copied") })
                            if (i.optBoolean("mine")) Secondary("Change…", { editing = i })
                        }
                    }
                }
            }
            item { Spacer(Modifier.padding(8.dp)) }
        }
    }
    editing?.let { EditItem(vm, it, me, names) { editing = null } }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Pick(title: String, opts: List<Pair<String, String>>, value: String, set: (String) -> Unit) {
    Eyebrow(title)
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        for ((k, t) in opts) FilterChip(value == k, { set(if (value == k) "" else k) }, { Text(t) })
    }
}

/** The sheet to fill in: full screen, section by section. */
@Composable
private fun EditItem(vm: RatVM, i: JSONObject, me: String, names: Map<String, String>, close: () -> Unit) {
    // Whose: someone in the network, or anyone else by name ("" here).
    val people = buildList {
        if (me.isNotEmpty()) add(me to "You")
        addAll(names.filterKeys { it != me }.toList().sortedBy { it.second.lowercase() })
        val id = i.s("whose_id")
        if (id.isNotEmpty() && none { it.first == id }) add(id to i.s("whose").ifEmpty { "someone who left" })
    }
    var whoseId by remember(i) { mutableStateOf(if (i.has("id")) i.s("whose_id") else me) }
    val keys = listOf("name", "model", "model_no", "whose", "where", "lent_to", "notes") + SECTIONS.flatMap { s -> s.second.map { it.first } }
    val texts = remember(i) { keys.associateWith { mutableStateOf(i.s(it)) } }
    var kind by remember(i) { mutableStateOf(i.s("kind")) }
    var cond by remember(i) { mutableStateOf(i.s("condition")) }
    var status by remember(i) { mutableStateOf(i.s("status")) }
    val todo = remember(i) { mutableStateListOf<String>().apply { addAll(tasks(i)) } }
    var removing by remember { mutableStateOf(false) }
    val kinds = KINDS + (if (i.s("kind").isNotEmpty() && KINDS.none { it.first == i.s("kind") }) listOf(i.s("kind") to i.s("kind")) else emptyList())
    fun text(k: String, label: String, single: Boolean = true) =
        @Composable { Field(texts[k]!!.value, { v -> texts[k]!!.value = v }, label, Modifier.fillMaxWidth(), singleLine = single, minLines = if (single) 1 else 4) }

    Dialog(close, DialogProperties(usePlatformDefaultWidth = false)) {
        Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).imePadding()) {
            LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                        TextButton(close) { Text("Cancel") }
                        Text(if (i.has("id")) "Change" else "Add", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f).padding(start = 8.dp))
                        TextButton({
                            val it = JSONObject().put("id", i.s("id")).put("kind", kind).put("condition", cond).put("status", status).put("machine", i.s("machine"))
                            for (k in keys) it.put(k, texts[k]!!.value)
                            it.put("whose_id", whoseId)
                            if (whoseId.isNotEmpty()) it.put("whose", names[whoseId] ?: people.firstOrNull { p -> p.first == whoseId }?.second ?: "")
                            it.put("tasks", JSONArray(todo.filter { t -> t.isNotBlank() }))
                            vm.saveItem(it, close)
                        }) { Text("Save") }
                    }
                }
                item { text("name", "Device name")() }
                item { text("model", "Model")() }
                item { text("model_no", "Model number")() }
                item { Pick("Kind", kinds, kind) { kind = it } }
                item { Pick("Condition", CONDITIONS, cond) { cond = it } }
                for ((title, fields) in SECTIONS) {
                    item { Eyebrow(title) }
                    for ((k, l) in fields) item { text(k, l)() }
                }
                item { Eyebrow("Tasks (most important first)") }
                items(todo.size) { n ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Field(todo[n], { todo[n] = it }, "${n + 1}.", Modifier.weight(1f))
                        if (n > 0) TextButton({ val t = todo.removeAt(n); todo.add(n - 1, t) }) { Text("↑") }
                        TextButton({ todo.removeAt(n) }) { Text("✕") }
                    }
                }
                item { TextButton({ todo.add("") }) { Text("Add a task") } }
                item { Eyebrow("Where it is") }
                item { Pick("Whose", people + ("" to "Someone else…"), whoseId) { whoseId = it } }
                if (whoseId.isEmpty()) item { text("whose", "Their name")() }
                item { text("where", "Where")() }
                item { Pick("Status", STATUS, status) { status = it } }
                if (status == "lent") item { text("lent_to", "Lent to")() }
                item { Eyebrow("Notes / how-to") }
                item { text("notes", "Notes", single = false)() }
                if (i.has("id")) item {
                    Row(Modifier.padding(vertical = 12.dp)) {
                        Secondary("Remove from the inventory", { removing = true }, danger = true)
                        Spacer(Modifier.width(8.dp))
                    }
                }
                item { Spacer(Modifier.padding(24.dp)) }
            }
        }
    }
    if (removing) androidx.compose.material3.AlertDialog(
        onDismissRequest = { removing = false },
        title = { Text("Remove ${i.s("name")}?") },
        confirmButton = { TextButton({ removing = false; vm.removeItem(i.s("id"), close) }) { Text("Remove", color = LocalPalette.current.red) } },
        dismissButton = { TextButton({ removing = false }) { Text("Cancel") } },
    )
}
