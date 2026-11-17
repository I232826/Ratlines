package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.ratlines.app.RatVM

/** The sealed keys can't be opened: this phone's Keystore key is gone. */
@Composable
fun LockedScreen(vm: RatVM) {
    Column(Modifier.fillMaxSize().statusBarsPadding().padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        SwarmMark(40.dp)
        Text("This phone's keys can't be opened", style = MaterialTheme.typography.headlineMedium)
        Dim("They're sealed with a key in this phone's secure hardware, and that key is gone — for example because the app's data was copied from another phone, or its keystore was reset. Nobody can use them now.")
        Dim("Start over to get new keys, then join the network again. If the old identity might still be in use somewhere, revoke it from an admin device.")
        Primary("Start over with new keys", { vm.reset() })
    }
}
