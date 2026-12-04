package org.ratlines.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/** This device: keys, certificate, and how it joins. */
data class Identity(
    val wgKey: String = "",
    val signingKey: String = "",
    val certName: String? = null,
    val certRoles: List<String> = emptyList(),
    val certExpires: Long = 0,
    val coordinator: String = "",
    val decentralized: Boolean = false,
    val bluetooth: Boolean = false,
)

data class Peer(val name: String, val meshIp: String, val endpoint: String, val online: Boolean, val relayed: Boolean, val rx: Long, val tx: Long, val lastHandshake: String?, val quiet: Boolean = false)
data class Status(val name: String, val meshIp: String, val roles: List<String>, val mode: String, val lastSync: String?, val lastError: String?, val cutOff: String?, val peers: List<Peer>, val hasChat: Boolean, val hasAdmin: Boolean, val communityAlerts: Boolean = false)
data class LostDevice(val name: String, val reportedBy: String, val at: String, val reporting: Boolean)
data class AlertItem(val id: String, val device: String, val ownerName: String, val message: String, val at: String, val mine: Boolean)
data class Device(val name: String, val meshIp: String, val roles: List<String>, val self: Boolean, val revoked: Boolean, val quarantined: Boolean, val owner: String = "")
data class Room(val name: String, val description: String, val count: Int, val encrypted: Boolean)
data class Message(val id: String, val author: String, val body: String, val sentAt: String, val unreadable: Boolean)

/** A sign-in in progress: what to show the user. */
data class Enrolling(val server: String, val name: String, val url: String, val code: String)

class RatVM(app: Application) : AndroidViewModel(app) {
    private val _identity = MutableStateFlow(Identity())
    val identity: StateFlow<Identity> = _identity.asStateFlow()
    private val _status = MutableStateFlow<Status?>(null)
    val status: StateFlow<Status?> = _status.asStateFlow()
    private val _devices = MutableStateFlow<List<Device>>(emptyList())
    val devices: StateFlow<List<Device>> = _devices.asStateFlow()
    private val _isAdmin = MutableStateFlow(false)
    /** Whether this device may administer the network (the admin API answers). */
    val isAdmin: StateFlow<Boolean> = _isAdmin.asStateFlow()
    private val _lost = MutableStateFlow<List<LostDevice>>(emptyList())
    val lost: StateFlow<List<LostDevice>> = _lost.asStateFlow()
    private val _alerts = MutableStateFlow<List<AlertItem>>(emptyList())
    val alerts: StateFlow<List<AlertItem>> = _alerts.asStateFlow()
    private val _rooms = MutableStateFlow<List<Room>>(emptyList())
    val rooms: StateFlow<List<Room>> = _rooms.asStateFlow()
    private val _messages = MutableStateFlow<List<Message>>(emptyList())
    val messages: StateFlow<List<Message>> = _messages.asStateFlow()
    private val _enrolling = MutableStateFlow<Enrolling?>(null)
    val enrolling: StateFlow<Enrolling?> = _enrolling.asStateFlow()
    private val _pairCode = MutableStateFlow("")
    /** A pairing code from a scanned QR code, for the setup screen. */
    val pairCode: StateFlow<String> = _pairCode.asStateFlow()
    private val _joining = MutableStateFlow(false)
    val joining: StateFlow<Boolean> = _joining.asStateFlow()
    private val _toast = MutableStateFlow<String?>(null)
    val toast: StateFlow<String?> = _toast.asStateFlow()
    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    val vpn = RatlinesVpn.state
    var room: String? = null
        private set

    private var poller: Job? = null

    init {
        viewModelScope.launch {
            io { Core.ensure(getApplication()) }
            reload()
        }
        viewModelScope.launch {
            vpn.collect { st ->
                poller?.cancel()
                if (st is RatlinesVpn.State.On) {
                    poller = viewModelScope.launch {
                        while (isActive) {
                            refresh()
                            delay(2000)
                        }
                    }
                } else {
                    _status.value = null
                    if (st is RatlinesVpn.State.Failed) {
                        notify(st.message)
                        // Autopanic may have wiped this phone's identity.
                        runCatching { reload() }
                    }
                }
            }
        }
    }

    fun notify(msg: String?) { _toast.value = msg }

    private suspend fun <T> io(block: () -> T): T = withContext(Dispatchers.IO) { block() }

    /** Runs an action off the main thread; errors become a toast. */
    /** quiet: an error isn't shown (what's asked again by itself every few seconds). */
    private fun act(busy: Boolean = true, quiet: Boolean = false, block: suspend () -> Unit) = viewModelScope.launch {
        if (busy) _busy.value = true
        try {
            block()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (!quiet) notify(e.message ?: e.toString())
        } finally {
            if (busy) _busy.value = false
        }
    }

    /** Set when this phone's sealed keys can't be opened (Keystore key gone). */
    private val _locked = MutableStateFlow(false)
    val locked: StateFlow<Boolean> = _locked.asStateFlow()

    suspend fun reload() {
        val keys = try {
            io { Core.op("keys") as JSONObject }
        } catch (e: Core.Error) {
            if (e.message?.contains("sealed") == true) { _locked.value = true; return }
            throw e
        }
        _locked.value = false
        val cfg = io { Core.op("config.get") as? JSONObject } ?: JSONObject()
        val cert = keys.optJSONObject("cert")
        _identity.value = Identity(
            wgKey = keys.getString("wireguard_key"),
            signingKey = keys.getString("signing_key"),
            certName = cert?.optString("name")?.ifEmpty { null },
            certRoles = cert?.optJSONArray("roles").strings(),
            certExpires = cert?.optLong("expires_at") ?: 0,
            coordinator = cfg.optString("coordinator"),
            decentralized = cfg.has("p2p"),
            bluetooth = cfg.optBoolean("bluetooth"),
        )
    }

    // --- setup

    fun enrollBegin(server: String, name: String, ownerName: String = "") = act {
        val s = server.trim().trimEnd('/')
        val st = io {
            Core.op("enroll.begin") { put("server", s); put("name", name.trim()); put("owner_name", ownerName.trim()) } as JSONObject
        }
        _enrolling.value = Enrolling(s, name.trim(), st.getString("login_url"), st.getString("code"))
        // Waits until someone signs in and approves (or it expires).
        act(busy = false) {
            try {
                io { Core.op("enroll.wait") { put("server", s); put("name", name.trim()) } }
                reload()
                notify("Enrolled. Welcome to the network.")
            } finally {
                _enrolling.value = null
            }
        }
    }

    fun enrollCancel() = act(busy = false) { io { Core.op("enroll.cancel") } }

    fun setPairCode(code: String) { _pairCode.value = code }

    /** Joins with the main device's code; waits until the owner approves there. */
    /** The local networks' broadcast addresses, as Android knows them (Go
     *  can't list interfaces in an app): a short code is looked for there. */
    private fun lanBroadcasts(): List<String> {
        val cm = getApplication<Application>().getSystemService(android.net.ConnectivityManager::class.java) ?: return emptyList()
        @Suppress("DEPRECATION")
        return cm.allNetworks.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
            if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) cm.getLinkProperties(n) else null
        }.flatMap { it.linkAddresses }.mapNotNull { la ->
            val ip = (la.address as? java.net.Inet4Address)?.address ?: return@mapNotNull null
            val host = 32 - la.prefixLength
            if (host <= 0) return@mapNotNull null
            val v = ((ip[0].toInt() and 0xff) shl 24) or ((ip[1].toInt() and 0xff) shl 16) or ((ip[2].toInt() and 0xff) shl 8) or (ip[3].toInt() and 0xff)
            val b = v or ((1 shl host) - 1)
            "${(b ushr 24) and 0xff}.${(b ushr 16) and 0xff}.${(b ushr 8) and 0xff}.${b and 0xff}"
        }.distinct()
    }

    private fun tellLan() = runCatching { Core.op("lan") { put("broadcasts", JSONArray(lanBroadcasts())) } }

    fun join(code: String, name: String, meetingPoint: String = "") = act(busy = false) {
        _joining.value = true
        try {
            io { tellLan() }
            io { Core.op("join") { put("code", code.trim()); put("name", name.trim()); if (meetingPoint.isNotBlank()) put("meeting_point", meetingPoint.trim()) } }
            _pairCode.value = ""
            reload()
            notify("Joined. Welcome to the network.")
        } finally {
            _joining.value = false
        }
    }

    fun joinCancel() = act(busy = false) { io { Core.op("join.cancel") } }

    /** Joins another network as the same person, next to this one. */
    fun joinAlso(code: String, name: String, meetingPoint: String = "") {
        if (_joining.value) return
        _pairCode.value = "" // the dialog closes at once; the join runs on
        _joining.value = true
        notify("Joining the network…")
        act(busy = false) {
            try {
                io { tellLan() }
                val r = io { Core.op("join.also") { put("code", code.trim()); put("name", name.trim()); if (meetingPoint.isNotBlank()) put("meeting_point", meetingPoint.trim()) } } as? JSONObject
                loadNetworks()
                notify("In network ${r?.optString("network") ?: "B"} too")
                // Connected: again, with the new network on the same VPN.
                if (vpn.value is RatlinesVpn.State.On) {
                    disconnect()
                    delay(1500)
                    connect()
                }
            } finally {
                _joining.value = false
            }
        }
    }

    private val _networks = MutableStateFlow<List<JSONObject>>(emptyList())
    val networks: StateFlow<List<JSONObject>> = _networks

    /** Leaves one of the phone's further networks, then connects again (routes). */
    fun leaveNetwork(id: String, label: String) = act {
        io { Core.op("leave.network") { put("network", id) } }
        loadNetworks()
        notify("Left network $label")
        if (vpn.value is RatlinesVpn.State.On) {
            disconnect()
            delay(1500)
            connect()
        }
    }

    fun loadNetworks() = act(busy = false) {
        val a = io { Core.op("networks") } as? JSONArray ?: return@act
        _networks.value = (0 until a.length()).map { a.getJSONObject(it) }
    }

    fun importCert(text: String, coordinator: String) = act {
        val cert = try { JSONObject(text.trim()) } catch (e: Exception) { throw Core.Error("That isn't a certificate (paste the JSON an owner signed)") }
        io { Core.op("cert.import") { put("cert", cert) } }
        if (coordinator.isNotBlank()) saveJoin(coordinator, null)
        reload()
        notify("Certificate imported")
    }

    /** Joins via a coordinator, or with a decentralized (p2p) config. */
    fun saveJoin(coordinator: String, p2pJson: String?) = act {
        val cfg = io { Core.op("config.get") as? JSONObject } ?: JSONObject()
        cfg.remove("coordinator"); cfg.remove("p2p")
        if (!p2pJson.isNullOrBlank()) {
            cfg.put("p2p", try { JSONObject(p2pJson) } catch (e: Exception) { throw Core.Error("The decentralized config isn't valid JSON") })
        } else {
            cfg.put("coordinator", coordinator.trim().trimEnd('/'))
        }
        io { Core.op("config.set") { put("config", cfg) } }
        reload()
    }

    fun setBluetooth(on: Boolean) = act(busy = false) {
        val cfg = io { Core.op("config.get") as? JSONObject } ?: JSONObject()
        cfg.put("bluetooth", on)
        io { Core.op("config.set") { put("config", cfg) } }
        reload()
    }

    // --- connection

    fun connect() = RatlinesVpn.start(getApplication())
    fun disconnect() = RatlinesVpn.stop(getApplication())

    suspend fun refresh() {
        try {
            val (code, body) = io { Core.api("GET", "/status") }
            if (code == 200 && body is JSONObject) _status.value = parseStatus(body)
            val a = io { Core.op("networks") } as? JSONArray
            if (a != null) _networks.value = (0 until a.length()).map { a.getJSONObject(it) }
        } catch (_: Exception) {
        }
    }

    fun loadDevices(quiet: Boolean = false) = act(busy = false, quiet) {
        _isAdmin.value = (status.value?.hasAdmin == true) && runCatching { io { Core.api("GET", "/admin/policy") }.first == 200 }.getOrDefault(false)
        val (code, body) = io { Core.api("GET", "/devices") }
        if (code != 200) throw Core.Error(body.toString())
        _devices.value = (body as JSONArray).objects().map {
            Device(it.getString("name"), it.optString("mesh_ip"), it.optJSONArray("roles").strings(), it.optBoolean("self"), it.optBoolean("revoked"), it.optBoolean("quarantined"), it.optString("owner"))
        }.sortedWith(compareBy({ !it.self }, { it.name }))
        runCatching {
            val (lc, lb) = io { Core.api("GET", "/lost") }
            if (lc == 200 && lb is JSONArray) _lost.value = lb.objects().map {
                LostDevice(it.getString("name"), it.optString("reported_by"), it.optString("at"), it.optString("beacon_key").isNotEmpty())
            }
            val (ac, ab) = io { Core.api("GET", "/alerts") }
            if (ac == 200 && ab is JSONArray) _alerts.value = ab.objects().map {
                AlertItem(it.getString("id"), it.getString("device"), it.optString("owner_name"), it.optString("message"), it.optString("at"), it.optBoolean("mine"))
            }
        }
    }

    // --- lost mode

    fun reportLost(name: String) = act {
        val (code, body) = io { Core.api("POST", "/lost", JSONObject().put("device", name)) }
        if (code >= 300) throw Core.Error(body.toString())
        notify("$name is in lost mode")
        loadDevices()
    }

    fun found(name: String) = act {
        val (code, body) = io { Core.api("POST", "/lost/resolve", JSONObject().put("keep", JSONArray().put(name))) }
        if (code >= 300) throw Core.Error(body.toString())
        notify("$name is back")
        loadDevices()
    }

    /** Where a lost device reported from, as lines of text (newest first). */
    suspend fun lostReports(name: String): List<String> {
        val (code, body) = io { Core.api("GET", "/lost/${enc(name)}/reports") }
        if (code != 200) throw Core.Error(body.toString())
        return (body as JSONArray).objects().map { r ->
            val rep = r.optJSONObject("report")
            buildString {
                append(r.optString("at").take(16).replace('T', ' ')).append(" · from ").append(r.optString("from"))
                if (rep == null) append("\nSealed: it opens on the device that holds your identity.")
                else {
                    rep.optString("hostname").takeIf { it.isNotEmpty() }?.let { append("\nHost: ").append(it) }
                    val router = listOf(rep.optString("gateway"), rep.optString("router_mac")).filter { it.isNotEmpty() }.joinToString(" ")
                    if (router.isNotEmpty()) append("\nRouter: ").append(router)
                    rep.optJSONArray("addrs").strings().takeIf { it.isNotEmpty() }?.let { append("\nAddresses: ").append(it.joinToString(", ")) }
                    rep.optJSONArray("wifi")?.objects()?.map { it.optString("ssid") }?.filter { it.isNotEmpty() }?.takeIf { it.isNotEmpty() }
                        ?.let { append("\nWi-Fi in reach: ").append(it.take(8).joinToString(", ")) }
                    rep.optJSONArray("users").strings().takeIf { it.isNotEmpty() }?.let { append("\nLogged in: ").append(it.joinToString(", ")) }
                }
            }
        }
    }

    fun raiseAlert(device: String, message: String, everyone: Boolean) = act {
        val (code, body) = io { Core.api("POST", "/alerts", JSONObject().put("device", device).put("message", message).put("audience", if (everyone) "network" else "own")) }
        if (code >= 300) throw Core.Error(body.toString())
        notify("Sent")
        loadDevices()
    }

    fun replyAlert(id: String, message: String) = act {
        val (code, body) = io { Core.api("POST", "/alerts/${enc(id)}/replies", JSONObject().put("message", message)) }
        if (code >= 300) throw Core.Error(body.toString())
        notify("Sent to the owner")
    }

    suspend fun alertReplies(id: String): List<String> {
        val (code, body) = io { Core.api("GET", "/alerts/${enc(id)}/replies") }
        if (code != 200) throw Core.Error(body.toString())
        return (body as JSONArray).objects().map {
            "${it.optString("from")} · ${it.optString("at").take(16).replace('T', ' ')}\n" +
                it.optString("message").ifEmpty { "Sealed: it opens on the device that holds your identity." }
        }.reversed()
    }

    fun closeAlert(id: String) = act {
        io { Core.api("DELETE", "/alerts/${enc(id)}") }
        loadDevices()
    }

    fun deviceAction(name: String, action: String) = act {
        val (code, body) = io { Core.api("POST", "/devices/${enc(name)}/$action") }
        if (code >= 300) throw Core.Error(body.toString())
        notify(when (action) { "quarantine" -> "$name is quarantined"; "restore" -> "$name is restored"; else -> "$name is revoked" })
        loadDevices()
    }

    // --- chat

    fun loadRooms(quiet: Boolean = false) = act(busy = false, quiet) {
        val (code, body) = io { Core.api("GET", "/rooms") }
        if (code != 200) throw Core.Error(body.toString())
        _rooms.value = (body as JSONArray).objects().map {
            Room(it.getString("name"), it.optString("description"), it.optInt("message_count"), it.optBoolean("encrypted"))
        }
    }

    fun openRoom(name: String?) {
        room = name
        _messages.value = emptyList()
        if (name != null) loadMessages()
    }

    fun loadMessages(quiet: Boolean = false) = act(busy = false, quiet) {
        val r = room ?: return@act
        val (code, body) = io { Core.api("GET", "/rooms/${enc(r)}/messages") }
        if (code != 200) throw Core.Error(body.toString())
        _messages.value = (body as JSONArray).objects().map {
            Message(it.optString("id"), it.optString("by").ifEmpty { it.optString("author") }, it.optString("body"), it.optString("sent_at"), it.optBoolean("unreadable"))
        }
    }

    fun post(text: String) = act(busy = false) {
        val r = room ?: return@act
        val (code, body) = io { Core.api("POST", "/rooms/${enc(r)}/messages", JSONObject().put("body", text)) }
        if (code >= 300) throw Core.Error(body.toString())
        loadMessages()
    }

    // --- netshares

    private val _netshares = MutableStateFlow<JSONObject?>(null)
    /** Shares this phone uses, exits it could choose, the one chosen. */
    val netshares: StateFlow<JSONObject?> = _netshares.asStateFlow()

    fun loadNetshares() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/netshares") } }.getOrElse { 0 to null }
        _netshares.value = if (code == 200) body as? JSONObject else null
    }

    /** Picks an exit ("" for none); takes effect by reconnecting. */
    fun setExit(name: String) = act {
        val cfg = io { Core.op("config.get") as? JSONObject } ?: JSONObject()
        if (name.isEmpty()) cfg.remove("exit") else cfg.put("exit", name)
        io { Core.op("config.set") { put("config", cfg) } }
        if (vpn.value is RatlinesVpn.State.On) {
            disconnect()
            kotlinx.coroutines.delay(1500)
            connect()
        }
        notify(if (name.isEmpty()) "Your internet goes out your own connection" else "Internet through $name")
        loadNetshares()
    }

    // --- upkeep

    private val _owes = MutableStateFlow<List<JSONObject>>(emptyList())
    /** What this phone's owner owes hosts this month. */
    val owes: StateFlow<List<JSONObject>> = _owes.asStateFlow()

    fun loadOwes() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/upkeep/mine") } }.getOrElse { 0 to null }
        _owes.value = if (code == 200) (body as? JSONObject)?.optJSONArray("owes").objects() else emptyList()
    }

    // --- sharing: credit, jobs, hidden services

    private val _credits = MutableStateFlow<JSONObject?>(null)
    val credits: StateFlow<JSONObject?> = _credits.asStateFlow()
    private val _jobs = MutableStateFlow<List<JSONObject>>(emptyList())
    val jobs: StateFlow<List<JSONObject>> = _jobs.asStateFlow()
    private val _onionPorts = MutableStateFlow<List<String>>(emptyList())
    /** Hidden services opened on local ports this session ("address → 127.0.0.1:port"). */
    val onionPorts: StateFlow<List<String>> = _onionPorts.asStateFlow()

    fun loadSharing() = act(busy = false) {
        _credits.value = runCatching { io { Core.api("GET", "/credits") } }.getOrNull()?.let { (c, b) -> if (c == 200) b as? JSONObject else null }
        _jobs.value = runCatching { io { Core.api("GET", "/jobs") } }.getOrNull()?.let { (c, b) -> if (c == 200) (b as? JSONArray).objects() else null } ?: emptyList()
    }

    fun decideCharge(id: String, accept: Boolean) = act {
        val (code, body) = io { Core.api("POST", "/credits/${enc(id)}/${if (accept) "accept" else "refuse"}") }
        if (code >= 300) throw Core.Error(body.toString())
        loadSharing()
    }

    fun runJob(host: String, image: String, cmd: String, minutes: Int) = act {
        val req = JSONObject().put("host", host.trim()).put("image", image.trim()).put("minutes", minutes)
        if (cmd.isNotBlank()) req.put("cmd", JSONArray(cmd.trim().split(Regex("\\s+"))))
        val (code, body) = io { Core.api("POST", "/jobs", req) }
        if (code >= 300) throw Core.Error(body.toString())
        notify("Started on ${host.trim()}")
        loadSharing()
    }

    suspend fun jobLogs(host: String, id: String): String {
        val (code, body) = io { Core.api("GET", "/jobs/${enc(host)}/${enc(id)}/logs") }
        if (code >= 300) throw Core.Error(body.toString())
        return body?.toString().orEmpty()
    }

    fun stopJob(host: String, id: String) = act {
        io { Core.api("DELETE", "/jobs/${enc(host)}/${enc(id)}") }
        loadSharing()
    }

    fun openOnion(address: String, port: Int, tokens: Boolean) = act {
        val spec = "${address.trim()}=127.0.0.1:$port" + if (tokens) ",tokens" else ""
        val (code, body) = io { Core.api("POST", "/onion/connect", JSONObject().put("spec", spec)) }
        if (code >= 300) throw Core.Error(body.toString())
        _onionPorts.value = _onionPorts.value + "${address.trim().take(12)}… → 127.0.0.1:$port"
        notify("Open on 127.0.0.1:$port")
    }

    // --- exclusive resources (a shared gaming PC)

    private val _resources = MutableStateFlow<List<JSONObject>>(emptyList())
    /** Machines this phone's owner may book, with who holds them. */
    val resources: StateFlow<List<JSONObject>> = _resources.asStateFlow()

    fun loadResources() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/resources") } }.getOrElse { 0 to null }
        _resources.value = if (code == 200) (body as? JSONArray).objects() else emptyList()
    }

    fun book(resource: String, minutes: Int) = act {
        val (code, body) = io { Core.api("POST", "/bookings", JSONObject().put("resource", resource).put("minutes", minutes)) }
        if (code != 200) notify(body?.toString() ?: "booking failed") else notify("Booked $resource for $minutes minutes")
        loadResources()
    }

    private val _playing = MutableStateFlow<Pair<String, String>?>(null)
    /** The play session on screen: (host, resource). */
    val playing: StateFlow<Pair<String, String>?> = _playing.asStateFlow()

    fun play(host: String, resource: String) { _playing.value = host to resource }
    fun stopPlaying() { _playing.value = null }

    fun release(id: String) = act {
        val (code, body) = io { Core.api("DELETE", "/bookings/${enc(id)}") }
        if (code >= 300) notify(body?.toString() ?: "release failed")
        loadResources()
    }

    // --- machines: the network's, and what this phone's owner may do with them

    private val _machines = MutableStateFlow<List<JSONObject>>(emptyList())
    /** Devices in this phone's view, with "mine" and "gives". */
    val machines: StateFlow<List<JSONObject>> = _machines.asStateFlow()

    fun loadMachines() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/devices") } }.getOrElse { 0 to null }
        if (code == 200) _machines.value = (body as? JSONArray).objects()
        loadResources()
        loadContainers()
    }

    /** Takes a device that's off out of the list (it's back when it's seen again). */
    fun forget(name: String, done: () -> Unit) = act {
        val (code, body) = io { Core.api("DELETE", "/seen/${enc(name)}") }
        if (code >= 300) throw Core.Error(body.toString())
        done()
        loadMachines()
    }

    // --- co-owned machines (shown here; decided on a computer)

    private val _coowned = MutableStateFlow<List<JSONObject>>(emptyList())
    val coowned: StateFlow<List<JSONObject>> = _coowned.asStateFlow()

    fun loadCoOwned() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/coown") } }.getOrElse { 0 to null }
        if (code == 200) _coowned.value = (body as? JSONArray).objects()
    }

    // --- the network's inventory

    private val _inventory = MutableStateFlow<List<JSONObject>>(emptyList())
    val inventory: StateFlow<List<JSONObject>> = _inventory.asStateFlow()

    /** The owner's settings all their devices share (GET /owner/settings). */
    private val _ownerSettings = MutableStateFlow<JSONObject?>(null)
    val ownerSettings: StateFlow<JSONObject?> = _ownerSettings.asStateFlow()

    fun loadOwnerSettings() = act(busy = false, quiet = true) {
        val (code, body) = io { Core.api("GET", "/owner/settings") }
        if (code == 200) _ownerSettings.value = (body as? JSONObject)?.optJSONObject("settings")
    }

    /** Whether device hides that it's on: "hide", "show" or "" (like the rest). */
    fun setQuiet(device: String, way: String) = act {
        val (code, body) = io { Core.api("PUT", "/owner/settings", JSONObject().put("quiet_devices", JSONObject().put(device, way))) }
        if (code == 200) _ownerSettings.value = body as? JSONObject else notify(body?.toString() ?: "Not changed")
    }

    /** People in the network (identity → name) and this one's identity. */
    private val _people = MutableStateFlow<Pair<String, Map<String, String>>>("" to emptyMap())
    val people: StateFlow<Pair<String, Map<String, String>>> = _people.asStateFlow()

    fun loadInventory() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/inventory") } }.getOrElse { 0 to null }
        if (code == 200) _inventory.value = (body as? JSONArray).objects()
        val (oc, off) = runCatching { io { Core.api("GET", "/offers") } }.getOrElse { 0 to null }
        if (oc == 200 && off is JSONObject) {
            val n = off.optJSONObject("names")
            val names = n?.keys()?.asSequence()?.filter { it.startsWith("user:") || it.startsWith("login:") }
                ?.associateWith { n.optString(it).substringBefore(" #") } ?: emptyMap()
            _people.value = off.optString("me") to names
        }
    }

    fun saveItem(item: JSONObject, done: () -> Unit) = act {
        val (code, body) = io { Core.api("POST", "/inventory", item) }
        if (code >= 300) throw Core.Error(body.toString())
        done()
        loadInventory()
    }

    fun removeItem(id: String, done: () -> Unit) = act {
        val (code, body) = io { Core.api("DELETE", "/inventory/${enc(id)}") }
        if (code >= 300) throw Core.Error(body.toString())
        done()
        loadInventory()
    }

    fun joinLine(resource: String) = act {
        val (code, body) = io { Core.api("POST", "/bookings", JSONObject().put("resource", resource).put("line", true)) }
        if (code != 200) notify(body?.toString() ?: "couldn't get in line") else notify("You're in line")
        loadResources()
    }

    fun leaveLine(resource: String) = release("line:$resource")

    /** Books resource from (RFC 3339) for minutes. */
    fun bookAt(resource: String, from: String, minutes: Int) = act {
        val (code, body) = io { Core.api("POST", "/bookings", JSONObject().put("resource", resource).put("from", from).put("minutes", minutes)) }
        if (code != 200) notify(body?.toString() ?: "booking failed") else notify("Booked")
        loadResources()
    }

    // --- containers on others' machines

    private val _containers = MutableStateFlow<JSONObject?>(null)
    /** {"containers": [...], "hosts": [...]}. */
    val containers: StateFlow<JSONObject?> = _containers.asStateFlow()

    fun loadContainers() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/containers") } }.getOrElse { 0 to null }
        _containers.value = if (code == 200) body as? JSONObject else null
    }

    fun newContainer(host: String, name: String, image: String, internet: Boolean) = act {
        val (code, body) = io {
            Core.api("POST", "/containers", JSONObject().put("host", host).put("name", name).put("image", image).put("internet", internet))
        }
        if (code != 200) notify(body?.toString() ?: "couldn't make it") else notify("$name is running")
        loadContainers()
    }

    fun containerAct(host: String, id: String, action: String) = act {
        val (code, body) = io {
            if (action == "remove") Core.api("DELETE", "/containers/${enc(host)}/${enc(id)}")
            else Core.api("POST", "/containers/${enc(host)}/${enc(id)}/$action")
        }
        if (code >= 300) notify(body?.toString() ?: "$action failed")
        loadContainers()
    }

    private val _terminal = MutableStateFlow<Pair<String, String>?>(null)
    /** The container whose terminal is on screen: (host, id). */
    val terminal: StateFlow<Pair<String, String>?> = _terminal.asStateFlow()
    fun openTerminal(host: String, id: String) { _terminal.value = host to id }
    fun closeTerminal() { _terminal.value = null }

    // --- the private cloud

    private val _files = MutableStateFlow<List<JSONObject>?>(null)
    /** This owner's files and folders, by path (null: not loaded, or no storage yet). */
    val files: StateFlow<List<JSONObject>?> = _files.asStateFlow()
    private val _filesNote = MutableStateFlow<String?>(null)
    val filesNote: StateFlow<String?> = _filesNote.asStateFlow()

    fun loadFiles() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/zk/files") } }.getOrElse { 0 to it.message }
        if (code == 200) {
            _files.value = (body as? JSONArray).objects(); _filesNote.value = null
        } else {
            _files.value = null; _filesNote.value = body?.toString()
        }
    }

    /** Stores the document at uri as name, a path (encrypted here first, by the engine). */
    fun upload(uri: android.net.Uri, name: String) = act {
        val ctx = getApplication<android.app.Application>()
        val tmp = java.io.File(ctx.cacheDir, "up-" + System.nanoTime())
        try {
            io {
                ctx.contentResolver.openInputStream(uri)!!.use { i -> tmp.outputStream().use { o -> i.copyTo(o) } }
                Core.op("zk.put") { put("body", JSONObject().put("name", name).put("path", tmp.path)) }
            }
            notify("Stored ${name.substringAfterLast('/')}")
        } finally {
            tmp.delete()
        }
        loadFiles()
    }

    /** Fetches name into the document at uri. */
    fun download(name: String, uri: android.net.Uri) = act {
        val ctx = getApplication<android.app.Application>()
        val tmp = java.io.File(ctx.cacheDir, "down-" + System.nanoTime())
        try {
            io {
                Core.op("zk.get") { put("body", JSONObject().put("name", name).put("path", tmp.path)) }
                ctx.contentResolver.openOutputStream(uri)!!.use { o -> tmp.inputStream().use { i -> i.copyTo(o) } }
            }
            notify("Saved ${name.substringAfterLast('/')}")
        } finally {
            tmp.delete()
        }
    }

    fun deleteFile(name: String) = act {
        val (code, body) = io { Core.api("DELETE", "/zk/files/${enc(name)}") }
        if (code >= 300) notify(body?.toString() ?: "delete failed")
        loadFiles()
    }

    // --- autopanic

    private val _autopanic = MutableStateFlow<JSONObject?>(null)
    /** The settings in force and any countdowns (null when not connected). */
    val autopanic: StateFlow<JSONObject?> = _autopanic.asStateFlow()

    fun loadAutopanic() = act(busy = false) {
        val (code, body) = runCatching { io { Core.api("GET", "/autopanic") } }.getOrElse { 0 to null }
        _autopanic.value = if (code == 200) body as? JSONObject else null
    }

    fun cancelAutopanic() = act(busy = false) {
        io { Core.op("autopanic.cancel") }
        notify("Countdown stopped")
        loadAutopanic()
    }

    // --- the owner key, on a phone that holds it (its owner's only device)

    private val _ownerKey = MutableStateFlow("")
    /** "locked", "open", or "" (this phone doesn't hold the key). */
    val ownerKey: StateFlow<String> = _ownerKey.asStateFlow()

    fun loadOwnerKey() = act(busy = false) {
        val st = runCatching { io { Core.op("state") as? JSONObject } }.getOrNull()
        _ownerKey.value = st?.optString("owner_key") ?: ""
    }

    /** After Android's own prompt said yes (KeyUnlock). */
    fun openOwnerKey() = act(busy = false) {
        io { Core.op("owner.unlock") }
        notify("Your key is unlocked for 5 minutes")
        loadOwnerKey()
    }

    fun lockOwnerKey() = act(busy = false) {
        io { Core.op("owner.lock") }
        loadOwnerKey()
    }

    // --- settings

    suspend fun logs(): String = io { Core.op("logs") as? String ?: "" }

    fun panic() = act {
        val (code, body) = io { Core.api("POST", "/panic") }
        if (code >= 300) throw Core.Error(body.toString())
        notify("Revoked. This phone's keys are being destroyed.")
        delay(6000)
        disconnect()
        destroyVault()
    }

    /** Starts over with a new identity: the old keys become unreadable. */
    fun reset() = act {
        disconnect()
        io { Core.op("reset") }
        destroyVault()
    }

    private suspend fun destroyVault() {
        io {
            Vault.destroy(getApplication())
            val key = Vault.dataKey(getApplication())
            Core.op("unlock") { put("key", android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)) }
            key.fill(0)
        }
        reload()
    }

    val strongBox: Boolean get() = Vault.strongBox()

    private fun parseStatus(o: JSONObject) = Status(
        name = o.optString("name"),
        meshIp = o.optString("mesh_ip"),
        roles = o.optJSONArray("roles").strings(),
        mode = o.optString("mode"),
        lastSync = o.optString("last_sync").ifEmpty { null },
        lastError = o.optString("last_error").ifEmpty { null },
        cutOff = o.optString("cut_off").ifEmpty { null },
        peers = o.optJSONArray("peers").objects().map {
            Peer(it.optString("name"), it.optString("mesh_ip"), it.optString("endpoint"), it.optBoolean("online"), it.optBoolean("relayed"),
                it.optLong("rx_bytes"), it.optLong("tx_bytes"), it.optString("last_handshake").ifEmpty { null }, it.optBoolean("quiet"))
        },
        hasChat = o.optBoolean("has_chat"),
        communityAlerts = o.optJSONObject("profile")?.optBoolean("community_alerts") == true,
        hasAdmin = o.optBoolean("has_admin"),
    )
}

private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")
fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else (0 until length()).map { getString(it) }
fun JSONArray?.objects(): List<JSONObject> = if (this == null) emptyList() else (0 until length()).map { getJSONObject(it) }
