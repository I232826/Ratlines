package org.ratlines.app.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.ratlines.app.RatVM

/** The private cloud: encrypted on this phone with the identity's key. */
@Composable
fun FilesScreen(vm: RatVM) {
    val files by vm.files.collectAsState()
    val note by vm.filesNote.collectAsState()
    val ctx = LocalContext.current
    var saving by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) { vm.loadFiles() }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            val name = ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            } ?: "file-${System.currentTimeMillis()}"
            vm.upload(uri, name)
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val n = saving
        if (uri != null && n != null) vm.download(n, uri)
        saving = null
    }
    LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Files", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp))
            Dim("Encrypted on your devices with your identity's key, spread over the machines that offer storage. They hold pieces they can't read.")
        }
        item { Primary("Upload…", { pick.launch(arrayOf("*/*")) }) }
        if (note != null) item { Notice(note!!) }
        val fs = files ?: emptyList()
        if (files != null && fs.isEmpty()) item { Dim("Nothing stored yet.") }
        items(fs, key = { it.optString("name") }) { f ->
            BfCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(f.optString("name"), fontWeight = FontWeight.SemiBold)
                        Dim("${size(f.optLong("size"))} · added ${ago(f.optString("added"))}")
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Secondary("Save…", { saving = f.optString("name"); save.launch(f.optString("name")) })
                    Secondary("Delete", { deleting = f.optString("name") }, danger = true)
                }
            }
        }
    }
    deleting?.let { n ->
        AlertDialog(onDismissRequest = { deleting = null }, title = { Text("Delete $n?") },
            text = { Text("It's removed from every storage machine. This can't be undone.") },
            confirmButton = { TextButton({ deleting = null; vm.deleteFile(n) }) { Text("Delete", color = LocalPalette.current.red) } },
            dismissButton = { TextButton({ deleting = null }) { Text("Keep it") } })
    }
}
