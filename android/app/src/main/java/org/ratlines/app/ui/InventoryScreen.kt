package org.ratlines.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import org.ratlines.app.RatVM

private val STATUS = listOf("", "in use", "spare", "lent", "broken")

/** The network's list of things: what people entered, on Ratlines or not. */
@Composable
fun InventoryScreen(vm: RatVM) {
    val items by vm.inventory.collectAsState()
    var q by rememberSaveable { mutableStateOf("") }
    var editing by remember { mutableStateOf<JSONObject?>(null) }
    KeepCurrent(5000) { vm.loadInventory() }
    val words = q.trim().lowercase().split(" ").filter { it.isNotEmpty() }
    val shown = items.filter { i ->
        val text = listOf("name", "kind", "whose", "where", "lent_to", "notes", "machine", "status").joinToString(" ") { i.optString(it) }.lowercase()
        words.all { it in text }
    }
    SwipeRefresh({ vm.loadInventory() }) {
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item { Text("Inventory", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 8.dp)) }
            item { Field(q, { q = it }, "Search") }
            item { Secondary("Add…", { editing = JSONObject() }) }
            if (shown.isEmpty()) item { Dim(if (items.isEmpty()) "Nothing here yet." else "Nothing matches.") }
            items(shown, key = { it.optString("by") + it.optString("id") }) { i ->
                BfCard(if (i.optBoolean("mine")) Modifier.clickable { editing = i } else Modifier) {
                    Text(i.optString("name"), style = MaterialTheme.typography.titleLarge)
                    val status = i.optString("status").let { if (it == "lent" && i.optString("lent_to").isNotEmpty()) "lent to ${i.optString("lent_to")}" else it }
                    val machine = i.optString("machine").let { if (it.isEmpty()) "" else "is $it" }
                    Dim(listOf(i.optString("kind"), i.optString("whose"), i.optString("where"), status, machine).filter { it.isNotEmpty() }.joinToString(" · "))
                    if (i.optString("notes").isNotEmpty()) Dim(i.optString("notes"))
                    if (!i.optBoolean("mine")) Dim("entered by " + i.optString("by").substringBefore(" #"))
                }
            }
        }
    }
    editing?.let { EditItem(vm, it) { editing = null } }
}

@Composable
private fun EditItem(vm: RatVM, i: JSONObject, close: () -> Unit) {
    val fields = listOf("name" to "What", "kind" to "Kind", "whose" to "Whose", "where" to "Where", "lent_to" to "Lent to", "machine" to "Ratlines machine", "notes" to "Notes")
    val texts = remember(i) { fields.associate { (k, _) -> k to mutableStateOf(i.optString(k)) } }
    var status by remember(i) { mutableStateOf(i.optString("status")) }
    AlertDialog(
        onDismissRequest = close,
        title = { Text(if (i.has("id")) "Change" else "Add to the inventory") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                for ((k, label) in fields) {
                    if (k == "lent_to" && status != "lent") continue
                    OutlinedTextField(texts[k]!!.value, { v -> texts[k]!!.value = v }, label = { Text(label) }, singleLine = k != "notes")
                }
                Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                    TextButton({ status = STATUS[(STATUS.indexOf(status) + 1) % STATUS.size] }) { Text("Status: " + status.ifEmpty { "–" }) }
                }
            }
        },
        confirmButton = {
            TextButton({
                val it = JSONObject().put("id", i.optString("id")).put("status", status)
                for ((k, _) in fields) it.put(k, texts[k]!!.value)
                vm.saveItem(it, close)
            }) { Text("Save") }
        },
        dismissButton = {
            Row {
                if (i.has("id")) TextButton({ vm.removeItem(i.optString("id"), close) }) { Text("Remove", color = LocalPalette.current.red) }
                TextButton(close) { Text("Cancel") }
            }
        },
    )
}
