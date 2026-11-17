package org.ratlines.app.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import org.ratlines.app.RatVM

@Composable
fun ChatScreen(vm: RatVM) {
    var room by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(room) { vm.openRoom(room) }
    if (room == null) Rooms(vm) { room = it } else Room(vm, room!!) { room = null }
}

@Composable
private fun Rooms(vm: RatVM, open: (String) -> Unit) {
    val rooms by vm.rooms.collectAsState()
    LaunchedEffect(Unit) { vm.loadRooms() }
    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("Rooms", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp)) }
        if (rooms.isEmpty()) item { Dim("No rooms you can read yet.") }
        items(rooms, key = { it.name }) { r ->
            BfCard(Modifier.clickable { open(r.name) }) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("# ${r.name}", fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    if (r.encrypted) Icon(Icons.Default.Lock, "end-to-end encrypted", Modifier.padding(end = 2.dp), tint = LocalPalette.current.muted)
                    Dim("${r.count}")
                }
                if (r.description.isNotEmpty()) Dim(r.description)
            }
        }
    }
}

@Composable
private fun Room(vm: RatVM, name: String, back: () -> Unit) {
    val msgs by vm.messages.collectAsState()
    var text by remember { mutableStateOf("") }
    val list = rememberLazyListState()
    BackHandler(onBack = back)
    LaunchedEffect(name) {
        while (true) {
            delay(4000)
            vm.loadMessages()
        }
    }
    LaunchedEffect(msgs.size) { if (msgs.isNotEmpty()) list.animateScrollToItem(msgs.size - 1) }

    Column(Modifier.fillMaxSize().imePadding()) {
        Row(Modifier.padding(start = 8.dp, top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Rooms") }
            Text("# $name", style = MaterialTheme.typography.titleLarge)
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 20.dp), state = list, verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (msgs.isEmpty()) item { Dim("Nothing here yet.") }
            items(msgs, key = { it.id }) { m ->
                Column {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(m.author, fontWeight = FontWeight.Bold)
                        Dim(ago(m.sentAt))
                    }
                    if (m.unreadable) Text("(encrypted for others)", fontStyle = FontStyle.Italic, color = LocalPalette.current.muted)
                    else Text(m.body)
                }
            }
        }
        Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Field(text, { text = it }, "Write to the room…", Modifier.weight(1f), singleLine = false)
            Primary("Send", { vm.post(text.trim()); text = "" }, enabled = text.isNotBlank())
        }
        Spacer(Modifier.padding(2.dp))
    }
}
