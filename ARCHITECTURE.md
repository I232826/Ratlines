# Ratlines — Architecture

Ratlines is not just a VPN. The core is a **replicated, gossip-based data
layer that keeps working when any individual node dies**, with an
encrypted WireGuard mesh as the transport underneath it. Networking,
messaging, and storage are features built on that one core primitive, not
separate systems that each reinvent sync and persistence.

Target nodes: servers, PCs, and phones (Android is the primary mobile
target — iOS is best-effort/later, since it can't run an arbitrary
background daemon the way Android and desktop OSes can).

## 1. Data plane: full-mesh WireGuard

Peers connect directly to each other over WireGuard wherever possible
(not routed through a central hub). Each device generates its own
WireGuard keypair locally — **the private key never leaves the device**,
never touches the network, never touches any server.

The agent uses the kernel WireGuard module when there is one, and falls
back to in-process **wireguard-go** on `/dev/net/tun` when there isn't
(`-wg auto`, the default; `-wg kernel` / `-wg userspace` force one).
That fallback is what lets old rooted Android phones (kernel 3.x, no
WireGuard module) run the agent from an Alpine chroot. Verified on an LG
L80 (ARMv7, kernel 3.4) meshed with a kernel-WireGuard node. Userspace
WireGuard processes every packet in the agent, so on a slow phone it
inherits the phone's stalls as latency spikes.

## 2. Identity & enrollment

A new device joins via OIDC/SSO login (GitHub, Microsoft, Google as
identity providers). This is the one step that strictly requires a
reachable server, because OAuth needs somewhere to receive the callback.

On successful login, the enrollment server issues the device a
short-lived signed certificate binding its (locally-generated, locally-
held) public key to that identity. After enrollment, the device's trust
does not depend on any server staying online — it depends on that cert,
which peers can verify directly against each other.

### Login-based enrollment (built)

`ratlines-agent -enroll URL -name NAME` (`pkg/enroll`), served by
`ratlines-coord -enroll-config` or the standalone `ratlines-enroll`.
Providers: GitHub (its OAuth API), and Google / Microsoft / others via
generic OpenID Connect. It's a device-code style flow, so devices without
a browser can enroll: the device prints a link and a short code; whoever
opens the link signs in and must confirm the code matches before
anything is issued (that confirmation is what stops someone getting you
to approve *their* device). PKCE is used throughout; identity comes from
the provider's user API / userinfo endpoint with the freshly issued
access token. Emails count only when the provider says they're verified
— Microsoft's aren't reliably, so Microsoft users are matched by account
ID. The server signs 30-day certificates with its own, separately
revocable owner key, and with a coordinator also registers the device
(free mesh IP, `enrolled_by`).

### Offline enrollment (built)

Before OIDC is wired, enrollment works offline via the CLI:

1. Each device generates an **Ed25519 signing keypair** alongside its
   WireGuard key (`ratlines-agent -gen-signing-key`).
2. An **owner** signs a **certificate** binding `{device name, WireGuard
   public key, signing public key, roles}` with their own Ed25519 key
   (`ratlines-agent -sign-cert`).
3. **Multiple owners** can coexist — each has their own signing key, and
   a cert signed by *any* owner is valid. Losing one owner doesn't break
   enrollment; the surviving owners re-issue certs.
4. Every node's config lists the **trust anchors** (owner signing public
   keys) — this is local config, never gossiped, for the same reason
   the role policy is never gossiped.

The certificate is checked at two levels in the gossip layer:

- **Certificate validity**: signed by a trust anchor, not expired.
- **Record signature**: the gossip record itself is signed by the
  device's Ed25519 key (bound in the cert), proving the publisher is
  the cert holder — not someone replaying another device's cert.

On Android the private keys are sealed at rest (`pkg/secretfile`):
the WireGuard, signing and libp2p keys are stored encrypted
(XChaCha20-Poly1305, bound to the file name) under a random data key.
That data key is kept on disk only wrapped by a non-exportable AES key
in the Android Keystore, in StrongBox where the phone has it. A copy of
the app's files is useless without that phone's secure hardware.
Panic and "Start over" destroy the Keystore key, which makes every copy
unreadable at once. If the Keystore key goes missing (for example, app
data restored on another phone), the app says so and offers to start
over. On Linux, where the agent runs as root, key files stay plain
(mode 0600).

### Android (built)

The app runs the agent in-process (`pkg/mobile`). Connecting has two
steps, because `VpnService` needs the address before it creates the TUN:

1. **prepare:** join the network and learn this device's mesh address.
2. **start:** run wireguard-go on the TUN descriptor (`mesh.TUNDevice`).
   It's configured in-process over WireGuard's own configuration
   protocol, and `mesh.TUNFilter` enforces role directionality inside
   the TUN, where Linux devices use iptables.

The UI talks to the same agent API as the desktop app, through a single
JSON-in, JSON-out JNI call.

### Identity: certificates only (built)

No passwords, no key files. Chain: trust anchor → owner certificate
(`pkg/cert/delegation.go`) → device certificates signed by the owner key.

- **Enrollment:** a login gets its owner identity once (`owner.key`,
  `owner.cert` on the main device); a second enrollment is refused
  right after sign-in (`enrolled.json` beside the enrollment key).
- **Pairing** (`pkg/pair`, `coord/pair.go`): the QR code carries the
  coordinator's address and a 32-byte secret; the coordinator only sees
  its hash. HMACs with the secret authenticate the join and the signed
  result; the coordinator checks the chain before registering.
- **Guardians** (`pkg/guardian`, `coord/recover.go`, `agent/guardian.go`):
  Shamir over GF(2^8) (constant-time field arithmetic) splits the owner
  key's seed and the zero-knowledge cloud key k-of-n onto other owners'
  devices, which take shares on their mesh address (port 7172, signed
  requests, the sender must be the share's owner). Recovery: the new
  device posts a throwaway X25519 key; its code is 30 bits of the key's
  hash. A guardian looks the code up, checks it against the key, and
  seals its share to it (X25519, HKDF-SHA256, XChaCha20-Poly1305). With
  k shares the new device checks the key against the owner certificate,
  signs its own device certificate and registers.

## 3. Coordination: hybrid centralized / decentralized

Two peers need to learn each other's public key, allowed-IPs, and current
endpoint before they can form a WireGuard tunnel. This "coordination"
layer is not a structural fork of the project — it's a spectrum:

- **Always-on nodes** (a self-hosted server, or any sufficiently stable
  node) hold a full replica of network state and act as fast bootstrap /
  rendezvous points. Running one is a convenience, not a requirement.
- **Peer discovery** uses a **libp2p** DHT + pubsub layer, which also
  provides the NAT traversal primitives this kind of project needs most:
  AutoNAT (detect NAT type), DCUtR (direct hole-punching), and circuit
  relay v2 (fallback relay for symmetric NATs that can't be punched).
- **Replicated state** (device registry, roles/ACLs, channels/messages,
  storage shard index) lives in a **Merkle-CRDT store** (`go-ds-crdt`,
  as used by IPFS Cluster) gossiped over libp2p pubsub. Any node can hold
  a full or partial replica; there is no single source of truth that has
  to stay up.

  *Built so far*: the device registry is gossiped as periodically
  republished, TTL-expiring records over libp2p pubsub (`pkg/p2p`) —
  last-writer-wins per device name rather than a Merkle-CRDT. That is
  enough for the device list, where each device is the only writer of
  its own record. Channels, messages and the shard index will need the
  real CRDT, since those have multiple concurrent writers.

  Network membership is gated at two levels: a **shared private-network
  key** (libp2p pnet) keeps outsiders off the network entirely, and
  **per-device certificates** (§2) bind each device's identity to its
  keys. Gossip records are signed and verified — a node without a valid
  certificate signed by an owner cannot inject records into the mesh.

Net effect: losing any node — including an "always-on" one — degrades
sync speed, not correctness. The network keeps functioning.

### Bluetooth gossip (built, decentralized mode)

`pkg/bluetooth` + `pkg/p2p/bluetooth.go`. For when IP is down: network
state, not traffic.

- **Addressing, not discovery.** Each record carries the device's
  Bluetooth address, so devices learn each other's addresses while the
  mesh works. A device dials the peers it can't reach over libp2p, one at
  a time, with exponential backoff (up to 10 min). To avoid both ends
  dialing at once, the device with the lower peer ID dials; the other
  steps in only after three quiet intervals.
- **Channel.** Bluetooth LE L2CAP, a connection-oriented channel on PSM
  `0xAB`. The listener advertises as connectable through the kernel's
  management interface (alongside bluetoothd). On top runs libp2p Noise
  with the libp2p host keys, then a signed hello binding the device
  certificate to both peer IDs. LE rather than classic RFCOMM because a
  classic link between devices supporting Secure Simple Pairing is always
  authenticated, which means pairing.
- **Sync.** Digests of held records (name → timestamp), then the records
  the other side lacks or has older versions of, then a chat round.
  Records are kept as signed, so they can be passed on: over later
  Bluetooth syncs (chains), and onto pubsub by a node that also has IP
  (bridging).
- **Merging.** A record only ever replaces an older one, which is what
  makes late, relayed copies harmless. A held record dated over 10 min
  in the future doesn't block corrections. A relayed record counts for
  the dead-man's switch as of its own timestamp, not as of when it
  arrived. Rejoining IP needs nothing special: libp2p reconnects and
  Bluetooth dialing stops for reachable peers.
- **The bluetoothd caveat.** Desktop bluetoothd tears down an unpaired
  LE link when one of its own GATT plugins needs an encrypted read from
  the other device (seen: BlueZ's MIDI plugin reading PipeWire's MIDI
  service). Such devices need to be paired once. The agent detects the
  failure and says which.

### WireGuard NAT traversal (built, coordinator mode)

libp2p's AutoNAT/DCUtR/relay cover libp2p's own connections (gossip),
not the WireGuard tunnels, which use their own UDP port. For those:

1. **Endpoint discovery.** A node without `-advertise` announces just its
   WireGuard port plus its LAN addresses. The coordinator records the
   source IP it sees the announcement come from, plus that port: the
   node's public endpoint behind a port-preserving NAT, which most home
   routers are.
2. **Hole punching.** Both peers of a tunnel know each other's public
   endpoint and send keepalives every 25 s, so each NAT opens a mapping
   that the other side's packets match. WireGuard needs nothing extra.
3. **Same NAT.** Peers whose public IP matches use each other's LAN
   address instead, but only if it lies on a subnet the dialing node is
   on (countless home LANs share 192.168.178.0/24).
4. **Per-device ports.** Each device keeps its own random WireGuard port,
   so several devices behind one router don't fight over one public port.
5. **Roaming is respected.** A peer with a live session (handshake in the
   last 3 minutes) keeps the endpoint WireGuard learned from its actual
   traffic; the coordinator's guess is only applied to idle peers.

6. **Relay fallback.** A peer with no handshake on its direct path
   within 25 s is moved to the relay. Kernel WireGuard can't wrap its own
   packets, so the agent runs a forwarder: one loopback UDP socket per
   relayed peer, which that peer's WireGuard endpoint points at; packets
   are carried to the peer's agent and handed to its WireGuard from its
   loopback socket for us. Only one side needs to choose the relay —
   WireGuard on the other side roams to where the packets come from — and
   if the peer ever reaches us directly, WireGuard roams back off the relay
   by itself. The relay only sees WireGuard ciphertext.
   - With a coordinator, the relay is the coordinator: one HTTP-upgraded
     TCP connection per device (`/v1/relay`), which also works on networks
     that block UDP.
   - Without one, packets ride libp2p streams: directly if the two have a
     libp2p connection, otherwise through an always-on node (DHT servers
     advertise `relay` in their record). libp2p's own circuit relay is not
     used: it caps relayed connections at 128 KiB / 2 minutes.
   - Either way the relay forwards only between members whose roles give
     them a tunnel, and neither is cut off.
7. **Decentralized discovery.** Without `-advertise`, a node's record
   carries its WireGuard port and LAN addresses, and peers dial the IP
   their libp2p connection to it runs over (its NAT's public IP) plus that
   port — the same hole punching as with a coordinator.

## 4. Roles & capabilities

Access control is Discord-style: named **roles** are bundles of rules,
assignable to devices/users, and permissions from multiple held roles are
additive. Roles gate three things:

1. **Network reachability** — which other devices/services this role can
   see and connect to (e.g. `tag:mobile` → `tag:server:22,443`).
2. **Capabilities** — non-network permissions: `storage_node` (hold
   erasure-coded file shards), `revoke` / `admin` (administrative
   actions), `chat_post` (send messages), `chat_manage` (delete messages,
   manage rooms).
3. **Channel access** — which messaging channels this role can see/post
   in.

Built-in roles (`owner`, `trusted`, `guest`, `mobile`, `server`) provide
sane defaults; admins can define custom roles the same way Discord
custom roles work. `mobile` defaults to `storage_node: false` — phones
are unreliable storage targets (limited space, battery, intermittent
connectivity) so they're excluded from shard-hosting by default.

**Per-device filtered views**: a device only ever receives/replicates the
CRDT data and peer config that its roles allow it to see. This is the
main blast-radius control — a compromised device can't enumerate keys,
endpoints, or message history for anything outside its own role scope,
because it was never given that data in the first place.

## 5. Messaging (v1: text only, no calls)

Simple Discord-style text channels. The end-state is CRDT-replicated
messages gossiped over libp2p pubsub — no central chat server. A device
that was offline merges in whatever messages any peer it reconnects to
still holds. Message content is encrypted with a per-channel symmetric
key distributed only to current members (via their enrollment certs), so
a raw disk dump off a compromised node isn't readable without also
holding a valid, current membership grant. Revoking a member can rotate
the channel key going forward.

*Built so far*: chat rooms with persistent messaging on the centralized
coordinator (`pkg/coord/chat.go`). Features: room creation/deletion,
per-room permissions (read/post/manage restricted by role), message
deletion, live push via SSE, and an "ask-the-network" default pinned
room. The admin web UI (`#/chats`, `#/permissions`) provides full room
management. Chat state persists to `<state>.chat` alongside the network
file. Two new capabilities gate access: `chat_post` (send messages) and
`chat_manage` (delete messages, manage rooms).

Devices log in to the coordinator individually: each request is signed
with the Ed25519 key the device's certificate binds (plus timestamp and
nonce), so certificates — which are public — can't be replayed as
credentials. The coordinator then enforces channel access, the room's
read/post/manage lists and the chat capabilities per device
(`pkg/coord/deviceauth.go`, `pkg/coord/chat.go`).

**Decentralized chat (built, `pkg/chat`, `pkg/p2p/chatsync.go`).** In
p2p mode the chat is a CRDT: a grow-only set of signed operations —
messages (immutable, ID prefixed with the author so nobody can overwrite
anyone else's), delete tombstones (delete wins) and room settings
(last-writer-wins). Replicas merge by union, so the same operations give
the same chat in any arrival order. Arrival checks are only the
order-independent ones (owner → cert → op signature chain, author is the
signer, certified capabilities); room lists and revocation are applied
when building a view, so they can never make replicas disagree.

Sync is pairwise anti-entropy over a direct libp2p stream, not pubsub:
pubsub would deliver rooms to anyone who subscribes, and only to nodes
online at that moment. Each side proves its device identity (cert plus a
signature binding it to both libp2p peer IDs), then the two swap
fingerprints and exactly the operations the other lacks — only from
rooms the other may read. This is a simpler design than go-ds-crdt
(which §3 planned), chosen because append-only chat needs no general
key-value CRDT and this adds no dependencies.

**Room encryption (built, `pkg/chat/crypto.go`, `keys.go`).** In
decentralized mode every message is sealed with XChaCha20-Poly1305 under
the room's current key, with room, message ID, author and time as
associated data. Room keys are wrapped per member to their WireGuard
public key (X25519, age-style: ephemeral key + HKDF), which the
member's owner-signed certificate binds to them. Keys and grants are
signed CRDT operations like everything else. Whoever posts next rotates
the key (new epoch, wrapped for exactly the current readers) when a
holder has been revoked, quarantined or lost read access — so they can't
read anything new — while a member who's merely offline doesn't trigger
rotation. Members holding a key grant it to new readers, who can then
read the room's history.

What this protects: chat files copied or backed up on their own, any
node holding data it isn't a member for, and revoked devices from then
on. What it doesn't: a full disk image of a *current* member, since its
WireGuard private key sits on the same disk (panic wipes both; a
hardware keystore on Android would close that gap). A revoked device
keeps whatever it could already read.

*Not yet built*: coordinator-mode chat is still stored in plaintext on
the coordinator (it's the trusted server in that mode);
bridging the coordinator's chat into the same CRDT (coordinator-mode
chat is still the coordinator's own store); the admin web UI for p2p
chat; message size beyond text.

Voice/video calls are out of scope for v1.

## 6. Storage: the Ratlines cloud (built)

`ratlines-cloud` is a small file cloud: accounts and a web interface,
with **MariaDB** holding users, sessions, the file index and which node
holds which chunk. File contents live on the mesh's storage nodes —
agents run with `-storage-dir`, serving a content-addressed blob store
(`pkg/blobstore`) on their mesh IP.

- Files are cut into 4 MiB chunks. Each chunk is encrypted
  (XChaCha20-Poly1305, bound to its position) with the file's own key,
  and that key is sealed with the cloud server's master key. A storage
  node only ever holds ciphertext; the database alone can't decrypt
  anything either.
- Every chunk is written to `replicas` distinct healthy nodes (default
  2), preferring the ones with the most free space. Reads verify each
  chunk's SHA-256 and fall back to another copy if one is missing or
  corrupted.
- A repair loop checks node health and, for any chunk with fewer healthy
  copies than `replicas`, copies it from a surviving node to another
  one. So losing a node is survivable, and once repaired, so is losing
  another.

Replication rather than the erasure coding first planned here: simpler,
easy to reason about, and with 2–3 copies the space cost is acceptable
for a personal network. Erasure coding could replace it inside
`pkg/cloud/storage.go` without changing anything else.

*Not yet built*: MariaDB itself is a single server — back it up (or run
a replica) along with the master key; quotas; sharing files between
accounts; trimming extra copies when a lost node returns.

## 7. Threat model: node compromise containment

Design goal: **compromising one node must not compromise the network.**

What a compromised node exposes:
- Its own private key and identity (until revoked).
- Whatever subset of CRDT-replicated data its roles gave it — nothing
  more, per the per-device filtered views in §4.
- Any file shards it physically holds, if it's a storage node — mitigated
  by file-level encryption before sharding (§6).

What it does *not* expose:
- Other devices' private keys — WireGuard computes a distinct shared
  secret per pair (ECDH of A's private key + B's public key), so A's key
  alone doesn't decrypt B↔C traffic that never touched A.
- Past traffic — WireGuard's Noise handshake gives forward secrecy;
  possessing the long-term key doesn't retroactively decrypt old
  sessions.
- Data or channels outside its own role scope.

### Revocation

A compromised/stolen device needs to stop being trusted quickly, even in
fully decentralized mode. Revocation is a **signed tombstone record**
(`pkg/revocation`), published by any device whose certificate grants
`CapRevoke` or `CapAdmin`, and verified by all receiving nodes against
the trust anchors. Tombstones are sticky: every node that verifies one
republishes it on subsequent announcements, so the revocation spreads
even if the revoking node goes offline.

*Built*: the fast path. A node that learns of a new tombstone republishes
immediately instead of at its next 30 s announcement, so a revocation
crosses the network in a few hops' worth of latency (tested: under
10 s). With a coordinator it is immediate: nodes drop a revoked peer on
their next sync, and revocations are written to the state file at once
(previously they lived in memory until someone pressed "save").

Tombstones come in three kinds: revoke (permanent), quarantine and
restore (newest wins per key, so every node agrees). A device can always
revoke *itself* without revoke rights: its self-revocation carries its
own certificate, which binds its signing key to the revoked WireGuard
key.

### Panic mode (dead-man's switch)

Each device periodically sends a signed liveness heartbeat to an
always-on node. If a device misses check-ins past a grace period (grace
period is configurable per role — short for `server`, longer for
`mobile`, since phones legitimately lose signal), it's treated as
possibly compromised. **Both response modes are supported as a
configurable per-role toggle:**

- **Auto-quarantine**: trust/reachability is stripped automatically, but
  requires an `owner`/`trusted` device to confirm actual revocation or
  restore it. Safer default — avoids a phone on airplane mode for a week
  getting permanently kicked.
- **Auto-hard-revoke**: timeout alone triggers full revocation
  immediately, no human confirmation. More aggressive; the device must
  fully re-enroll to rejoin.

A **manual panic trigger** is also available directly on a device
(duress action / "revoke me now"), independent of the automatic timeout
path, for the actual theft/coercion scenario.

*Built* (see ROLES.md for the settings): `heartbeat_grace` and
`timeout_action` per role, enforced by the coordinator's watchdog or, in
decentralized mode, by every device with revoke/admin rights. Check-ins
are the normal sync announcements. Silence is measured by when the
watcher *received* a device's last record, not by the timestamp in it.
Panic is `ratlines-agent -panic`: self-revocation, then the device's
keys, certificate and chat are overwritten and deleted, and the
WireGuard interface is removed. A cut-off device clears its own tunnels
too, rather than keeping stale peers that have already dropped it.

## 8. Admin web UI (built)

The coordinator serves a browser-based admin interface embedded in the
binary via Go `embed` (`pkg/webui`). No build step, no node_modules, no
CDN — vanilla JS SPA with hash-based routing.

Pages: **Dashboard** (stat cards, status donut chart, role bar chart,
recent announcements), **Nodes** (device table with status, revoke
action), **Roles** (policy viewer with reachability/capabilities/channels),
**Revocations** (revoked keys + revoke form), **Topology** (SVG
force-directed graph of tunnels and reachability), **Chats** (room list,
messaging, create/delete rooms), **Permissions** (capability matrix,
per-room read/post/manage controls by role).

Auth reuses the coordinator's bearer token, stored in `sessionStorage`.
Live updates via Server-Sent Events (SSE) — announces, revocations,
device changes, and new messages push to the UI without polling.

Operational middleware: per-IP token-bucket rate limiting, same-origin
CORS (configurable), structured audit logging of mutations, TLS 1.2+
support via `-tls-cert`/`-tls-key`.

Certificate signing stays CLI-only — the owner's Ed25519 private key
must never be uploaded to a web server.

## 9. Stack

- **Go**, end to end — control/enrollment server, Linux/Windows/macOS
  agents, and the Android tunnel core (compiled via `gomobile` into an
  AAR wrapped by a thin Kotlin UI — the same pattern Tailscale's Android
  client uses).
- **libp2p** for peer discovery, pubsub, and NAT traversal.
- **go-ds-crdt** for the replicated state layer.
- **wireguard-go** / `wgctrl-go` for the data plane.
- Enrollment server storage: **SQLite by default** (zero-ops for a
  personal/small deployment), pluggable to Postgres or MariaDB for
  larger/HA deployments.

## Open items (deferred, not v1)

- Voice/video calls.
- Concrete storage-layer integration (MinIO vs. Tahoe-LAFS decision).
- Detailed mobile app UX.
- Key rotation policy specifics.
