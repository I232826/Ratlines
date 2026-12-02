package org.ratlines.app.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
    var cwd by rememberSaveable { mutableStateOf("") } // the folder shown ("": the top)
    KeepCurrent(4000) { vm.loadFiles() }
    // Deleted or renamed from another device: up to the nearest folder still there.
    LaunchedEffect(files) {
        files?.let { fs ->
            while (cwd != "" && fs.none { it.optBoolean("dir") && it.optString("name") == cwd }) cwd = parent(cwd)
        }
    }
    BackHandler(enabled = cwd != "") { cwd = parent(cwd) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            val name = ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            } ?: "file-${System.currentTimeMillis()}"
            vm.upload(uri, if (cwd == "") name else "$cwd/$name")
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val n = saving
        if (uri != null && n != null) vm.download(n, uri)
        saving = null
    }
    SwipeRefresh({ vm.loadFiles() }) {
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item {
                Text("Files", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 16.dp))
                Dim("Encrypted on your devices with your identity's key, spread over the machines that offer storage. They hold pieces they can't read.")
            }
            item { Primary("Upload…", { pick.launch(arrayOf("*/*")) }) }
            if (note != null) item { Notice(note!!) }
            if (cwd != "") item { Crumbs(cwd) { cwd = it } }
            val fs = (files ?: emptyList()).filter { parent(it.optString("name")) == cwd }
                .sortedWith(compareBy({ !it.optBoolean("dir") }, { base(it.optString("name")).lowercase() }))
            if (files != null && fs.isEmpty()) item { Dim(if (cwd == "") "Nothing stored yet." else "Nothing in here yet.") }
            items(fs, key = { it.optString("name") }) { f ->
                if (f.optBoolean("dir")) FolderCard(f) { cwd = f.optString("name") }
                else BfCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(base(f.optString("name")), fontWeight = FontWeight.SemiBold)
                            Dim("${size(f.optLong("size"))} · added ${ago(f.optString("added"))}")
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Secondary("Save…", { saving = f.optString("name"); save.launch(base(f.optString("name"))) })
                        Secondary("Delete", { deleting = f.optString("name") }, danger = true)
                    }
                }
            }
        }
    }
    deleting?.let { n ->
        AlertDialog(onDismissRequest = { deleting = null }, title = { Text("Delete ${base(n)}?") },
            text = { Text("It's removed from every storage machine. This can't be undone.") },
            confirmButton = { TextButton({ deleting = null; vm.deleteFile(n) }) { Text("Delete", color = LocalPalette.current.red) } },
            dismissButton = { TextButton({ deleting = null }) { Text("Keep it") } })
    }
}

/** The folder a cloud path is in ("": the top). */
private fun parent(path: String) = path.substringBeforeLast('/', "")
private fun base(path: String) = path.substringAfterLast('/')

/** Where you are: tap a folder on the way to go back to it. */
@Composable
private fun Crumbs(cwd: String, go: (String) -> Unit) {
    val parts = cwd.split('/')
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
        TextButton({ go("") }) { Text("Cloud") }
        parts.forEachIndexed { i, p ->
            Dim("\u203a")
            TextButton({ go(parts.take(i + 1).joinToString("/")) }, enabled = i < parts.size - 1) { Text(p) }
        }
    }
}

@Composable
private fun FolderCard(f: org.json.JSONObject, open: () -> Unit) {
    val n = f.optInt("files")
    BfCard(Modifier.clickable(onClick = open)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Icon(Icons.Default.Folder, "Folder", Modifier.size(26.dp), tint = MaterialTheme.colorScheme.primary)
            Column(Modifier.weight(1f)) {
                Text(base(f.optString("name")), fontWeight = FontWeight.SemiBold)
                Dim(if (n == 0) "Empty" else "$n ${if (n == 1) "file" else "files"} \u00b7 ${size(f.optLong("size"))}")
            }
        }
    }
}
