package org.ratlines.app.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.ratlines.app.RatVM

/** First run: get this phone a certificate, by signing in or from an owner. */
@Composable
fun SetupScreen(vm: RatVM) {
    val id by vm.identity.collectAsState()
    val enrolling by vm.enrolling.collectAsState()
    val busy by vm.busy.collectAsState()
    val scanned by vm.pairCode.collectAsState()
    val joining by vm.joining.collectAsState()
    var code by rememberSaveable { mutableStateOf("") }
    var meet by rememberSaveable { mutableStateOf("") }
    androidx.compose.runtime.LaunchedEffect(scanned) { if (scanned.isNotEmpty()) code = scanned }
    val ctx = LocalContext.current
    val clip = LocalClipboardManager.current
    var server by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf(android.os.Build.MODEL.lowercase().replace(' ', '-')) }
    var cert by rememberSaveable { mutableStateOf("") }
    var ownerName by rememberSaveable { mutableStateOf("") }
    var coord by rememberSaveable { mutableStateOf("") }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().imePadding().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            AppMark(40.dp)
            Text("Ratlines", fontFamily = Fonts.Display, fontWeight = FontWeight.Bold, fontSize = 28.sp)
        }
        Text("Join a network", style = androidx.compose.material3.MaterialTheme.typography.headlineMedium)
        Dim("This phone has its own keys already. It joins with a code from one of your devices, an invite, by signing in, or with a certificate.")

        val invite = code.trim().startsWith("ratlines-invite:")
        // Five words and three numbers (1 to 100): a short code.
        val tokens = code.lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        val short = tokens.count { t -> t.toIntOrNull()?.let { it in 1..100 } == true } == 3 && tokens.count { t -> t.toIntOrNull() == null } == 5
        BfCard {
            Text(if (invite) "An invite" else "With a code", style = androidx.compose.material3.MaterialTheme.typography.titleLarge)
            if (!joining) {
                Dim(if (invite) "Your own identity is made on this phone; the invite lets you in." else
                    "On one of your devices, open Identity → Add a device: type the five words and three numbers it shows, or scan its QR code. Or tap an invite link someone sent you.")
                Field(code, { code = it }, "The words and numbers, or a code", mono = true)
                Field(name, { name = it }, "This phone's name")
                if (code.startsWith("ratlines-invite:v2:")) Field(meet, { meet = it }, "Meeting point, host:port (only if the invite's is out of date)")
                Primary("Join", { vm.join(code, name, meet) },
                    enabled = !busy && (code.trim().startsWith("ratlines-pair:") || invite || short) && name.isNotBlank())
            } else {
                Dim(if (invite) "Getting you in…" else if (short) "Finding your device, then confirm there…" else "Confirm on your other device…")
                Secondary("Cancel", { vm.joinCancel() })
            }
        }

        BfCard {
            Text("Sign in", style = androidx.compose.material3.MaterialTheme.typography.titleLarge)
            val e = enrolling
            if (e == null) {
                Dim("With GitHub, Google or Microsoft, at your network's enrollment server. The device you sign in on holds your identity; your other devices join from it.")
                Field(server, { server = it }, "Server, e.g. https://coord.example.org")
                Field(name, { name = it }, "This phone's name")
                Field(ownerName, { ownerName = it }, "Your username (a pseudonym others see as the owner)")
                Primary("Sign in", { vm.enrollBegin(server, name, ownerName) }, enabled = !busy && server.isNotBlank() && name.isNotBlank())
            } else {
                Dim("Open the link, sign in, and approve only if the page shows this code:")
                Text(e.code, fontFamily = Fonts.Mono, fontWeight = FontWeight.Bold, fontSize = 30.sp, letterSpacing = 4.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Primary("Open sign-in page", { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(e.url))) })
                    Secondary("Cancel", { vm.enrollCancel() })
                }
                Dim("Waiting for approval…")
            }
        }

        BfCard {
            Text("With a certificate", style = androidx.compose.material3.MaterialTheme.typography.titleLarge)
            Dim("Give an owner these two keys; they sign a certificate (ratlines-agent -sign-cert) and you paste it below.")
            Eyebrow("WireGuard key")
            SelectionContainer { Text(id.wgKey, fontFamily = Fonts.Mono, fontSize = 12.sp) }
            Eyebrow("Signing key")
            SelectionContainer { Text(id.signingKey, fontFamily = Fonts.Mono, fontSize = 12.sp) }
            Secondary("Copy both", {
                clip.setText(AnnotatedString("-for-key ${id.wgKey} -for-signing-key ${id.signingKey}"))
                vm.notify("Copied")
            })
            Spacer(Modifier.height(4.dp))
            Field(coord, { coord = it }, "Coordinator address (optional)")
            Field(cert, { cert = it }, "Certificate (JSON)", singleLine = false, minLines = 4, mono = true)
            Primary("Use this certificate", { vm.importCert(cert, coord) }, enabled = !busy && cert.isNotBlank())
        }
        Dim("For a decentralized network (no coordinator), set its config in Settings after importing the certificate.")
    }
}
