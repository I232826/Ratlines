package org.ratlines.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import org.ratlines.app.RatVM

private fun JSONArray?.list(): List<JSONObject> = this?.let { a -> (0 until a.length()).map { a.getJSONObject(it) } }.orEmpty()

/** Machines owned together, as this phone sees them: who owns what, what's
 *  being decided, the seal. Deciding is done on a computer. */
@Composable
fun CoOwnedScreen(vm: RatVM) {
    val machines by vm.coowned.collectAsState()
    KeepCurrent(10000) { vm.loadCoOwned() }
    SwipeRefresh({ vm.loadCoOwned() }) {
        LazyColumn(Modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item { Text("Co-owned", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(top = 8.dp)) }
            item { Dim("Votes, signing and proposals are done on one of your computers.") }
            if (machines.none { it.optJSONObject("state") != null }) item { Dim("You don't co-own a machine in this network.") }
            items(machines.filter { it.optJSONObject("state") != null }, key = { it.optString("machine") }) { m -> Machine(m) }
        }
    }
}

@Composable
private fun Machine(m: JSONObject) {
    val st = m.getJSONObject("state")
    val ch = st.optJSONObject("charter") ?: JSONObject()
    val members = st.optJSONArray("members").list()
    val total = m.optLong("total").coerceAtLeast(1)
    val names = (members + st.optJSONArray("former").list()).associate { it.optString("owner") to it.optString("name") } +
        ch.optJSONArray("founders").list().associate { it.optString("owner") to it.optString("name") }
    fun who(id: String) = names[id] ?: "someone"
    val p = LocalPalette.current
    BfCard {
        Text(m.optString("device"), style = MaterialTheme.typography.titleLarge)
        Dim(ch.optString("title"))
        when {
            st.optString("ended").isNotEmpty() -> Dim(mapOf("sold" to "Sold", "dissolved" to "Not co-owned anymore", "given" to "${who(st.optString("given_to"))}'s own now")[st.optString("ended")] ?: st.optString("ended"))
            m.optJSONObject("cut") != null -> Text("Cut off in the whole network by ${who(m.getJSONObject("cut").optString("by"))}", color = p.red)
            !st.optBoolean("active") -> Dim("Not everyone has signed yet")
        }
        for (a in m.optJSONArray("alerts").list()) Text("Seal: " + a.optString("what"), color = p.red)
        when (m.optString("sealed")) {
            "tpm" -> Dim(if (st.optJSONObject("seal")?.optJSONArray("broken")?.length() ?: 0 > 0) "Seal broken" else "Sealed")
            "watched" -> Dim("Watched, not sealed (no TPM)")
        }
        for (mem in members) {
            Fact(mem.optString("name") + if (mem.optString("owner") == m.optString("me")) " (you)" else "", "%.1f %%".format(mem.optLong("basis") * 100.0 / total))
        }
        for (f in st.optJSONArray("former").list()) Fact(f.optString("name"), "left, not paid out yet")
        // Parts someone owns of their own, and what becomes of them.
        val parts = st.optJSONArray("parts").list()
        for (part in parts) {
            val own = part.optJSONArray("owners").list()
            if (own.isEmpty() && part.optLong("taken") == 0L) continue
            val whose = when {
                part.optLong("taken") > 0 -> "taken out"
                own.size == 1 -> who(own[0].optString("owner")) + "'s"
                else -> own.joinToString { o -> "${who(o.optString("owner"))} %.0f %%".format(o.optLong("paid") * 100.0 / own.sumOf { it.optLong("paid") }.coerceAtLeast(1)) }
            }
            Fact(part.optString("kind"), whose)
        }
        for (d in st.optJSONArray("deals").list().filter { it.optString("state") in listOf("open", "offered") }) {
            val kind = parts.getOrNull(d.optInt("part"))?.optString("kind")?.lowercase() ?: "part"
            Fact("${d.optString("name")}'s $kind", if (d.optString("state") == "offered") "offered %.2f".format(d.optLong("offer") / 100.0) else "being decided")
        }
        val open = st.optJSONArray("proposals").list().filter { it.optString("state") == "open" }
        if (open.isNotEmpty()) Section("Being decided")
        for (o in open) {
            val pr = o.getJSONObject("proposal")
            val yes = o.optJSONObject("votes")?.let { v -> v.keys().asSequence().filter { v.optBoolean(it) }.map { who(it) }.toList() }.orEmpty()
            val what = when (pr.optString("what")) {
                "do" -> pr.optString("note").ifEmpty { pr.optJSONObject("do")?.optString("path") ?: "a change" }
                "remove" -> "Remove ${who(pr.optString("owner"))}"
                "give" -> "${who(pr.optString("owner"))} takes it as their own"
                "seal" -> "Seal it as it is now"
                "service" -> "Planned work"
                "sell" -> "Sell it"
                "wipe" -> "Wipe it"
                "dissolve" -> "End the co-ownership"
                "buy-part" -> "An offer for a part: %.2f".format(pr.optLong("cents") / 100.0)
                "take-part" -> "A part is taken out"
                else -> pr.optString("what")
            }
            Fact(what, "yes: " + yes.joinToString().ifEmpty { "–" })
        }
        m.optJSONObject("money")?.let { money ->
            if (money.optDouble("total") > 0) {
                val mine = money.optJSONArray("parts").list().filter { it.optBoolean("host") && it.optString("owner") == m.optString("me") }.sumOf { it.optDouble("amount") }
                Dim("This month: %.2f, your part %.2f %s".format(money.optDouble("total"), mine, money.optString("currency")))
            }
        }
    }
}
