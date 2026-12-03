# Ratlines !!!ALPHA!!!

A WireGuard-based network platform connecting servers, phones, and PCs
into one mesh — designed to keep working even if individual nodes die.

The point of it all is in [SHARING.md](SHARING.md): people who want
neither big tech nor insecure communication pool their own hardware
(storage, services, compute, GPUs) and stay safe from each other while
doing it, with no server required.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design: mesh
networking, identity/enrollment, the coordination layer, the
role/permission model, messaging, storage, and the threat model.
See [ROLES.md](ROLES.md) for the role configurator reference: every
switch a custom role can set, and the full settings of all prebuilt
roles.

## Quick start

On any Linux (Debian, Ubuntu, Mint, Raspberry Pi OS, Fedora, openSUSE,
Arch, Manjaro…; x86-64, ARM64 or ARMv7), one command:

```
curl -fsSL https://raw.githubusercontent.com/I232826/Ratlines/master/install.sh | sh
```

It takes the package for your system from the newest release, checks
it against the release's signature, installs it with your package
manager, and opens the app: **Start my network**, and this machine is
its first device. Your phone and other machines join it next.

From a checkout instead:

```
sudo desktop/install-agent.sh --start-network YOURNAME   # the agent and rali, as a service
desktop/install.sh                                     # the desktop app, as yourself
```

Then, in the app: **Identity → Invite people** makes an installer for
someone's Linux PC (or a link for their phone): a small one (a few KB)
that downloads Ratlines from this project's GitHub releases and installs
it only if it matches the SHA-256 the installer carries, or, with
*Works offline*, a complete one with Ratlines inside. They run it and they're
in, with an identity of their own made on their device. Your own other
devices join and carry your identity too (mobile devices without the
owner key), three ways:

- **Nearby, no code**: on the new machine, *Find my devices nearby* (or
  `ratlines-agent -nearby`). Your device shows it; *Add…*, and both
  screens show the same three words and two numbers. *They match*, and
  it's added. Something in between would show other ones.
- **A short code**: Identity → Add a device shows five words and three
  numbers (`maple otter river quartz lantern 47 9 100`). Type them on the
  new device, or `ratlines-agent -join maple otter …`: it finds your
  device nearby or, through the public IPFS DHT, anywhere. The code is
  the key: what's found under it is encrypted with it.
- **A QR code**: scan it, with a phone or, on Linux, the camera (zbar).

**Identity → Backup** saves it to a drive.

**Machines** is everything in the network: on your own machines, lend
them for gaming (with a price, if you like), offer cloud storage,
compute or containers, each to the people you pick; on others', play,
book, get in line, keep containers (`rali ssh NAME`), store files
(**Files**).

## Status

Working, tested end to end in `testnet/` (Docker, real kernel
WireGuard), not yet released. Both coordination modes work for
everything: a self-hosted coordinator, or none at all (libp2p, gossip,
and each machine keeping its own calendar). Linux and Android; Windows
not yet. See **Known gaps**.

## Layout

| Path | Purpose |
| --- | --- |
| `cmd/ratlines-agent` | Node daemon: joins the mesh and keeps WireGuard in sync |
| `cmd/ratlines-coord` | Self-hosted coordination server |
| `cmd/ratlines-enroll` | OIDC enrollment server (not implemented) |
| `pkg/identity` | Keypair generation and on-disk persistence |
| `pkg/mesh` | WireGuard interface lifecycle and peer configuration |
| `pkg/coord` | Network state, coordination backends, per-device filtering |
| `pkg/roles` | Role/capability model and permission resolution |
| `pkg/node` | Runtime tying the above together |
| `pkg/cert` | Ed25519 signing identities and per-device certificates |
| `pkg/p2p` | libp2p host, NAT traversal, and gossip-backed network state |
| `pkg/bluetooth` | Bluetooth LE transport (Linux kernel sockets) and simulated radios for tests |
| `pkg/pair` | Adding a device to its owner's identity by QR code |
| `pkg/vault` | Your identity as it travels between your devices: sealed for pairing (X25519 + ML-KEM-768), and backups |
| `pkg/agentapi` | The agent's local control API (unix socket) used by the app and CLI |
| `pkg/mobile`, `cmd/ratlines-android` | The agent as a library, and its JNI build for Android |
| `android/` | The Android app (Kotlin, Compose) |
| `pkg/agent` | What the agent runs (source selection, decentralized mode, API backends), shared by the CLI and Android |
| `desktop/` | The Linux desktop app (GTK 4 / libadwaita) |
| `pkg/store`, `pkg/revocation` | Placeholders — CRDT store and tombstone gossip |

## Running a node

Build:

```
go build ./...
```

A node needs `CAP_NET_ADMIN` (root, or a container with
`--cap-add NET_ADMIN`) to create and configure its WireGuard interface.

Print this device's public key — generating an identity on first run:

```
ratlines-agent -show-key
```

Run against a static network state file:

```
ratlines-agent -name my-laptop -state-file ./network.json
```

Or against a coordinator:

```
ratlines-agent -name my-laptop -coordinator http://coord.example:8080 -token SECRET
```

On a kernel without the WireGuard module (old Android phones in a rooted
chroot, some containers), the agent falls back to built-in wireguard-go
automatically. Force either with `-wg kernel` or `-wg userspace`. Build
for 32-bit ARM phones with
`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build ./cmd/ratlines-agent`.

Serve network state to other nodes:

```
ratlines-coord -addr :8080 -state ./network.json -token SECRET
```

The coordinator sends each node only the peers its roles permit it to
see, so a compromised node cannot enumerate the rest of the mesh.

**Per-device login instead of a shared token.** Give the coordinator the
owners' signing keys, and each device logs in with its own certificate:

```
ratlines-coord -state ./network.json -trust-anchors OWNER_KEY_HEX[,MORE]
ratlines-agent -name my-laptop -coordinator http://coord.example:8080 -cert ./device.cert
```

`-cert` defaults to `device.cert` in the state dir. Every request is
signed with the device's own Ed25519 key (the one its certificate binds),
with a timestamp and nonce, so a copied certificate is useless without
the key, and a captured request can't be replayed. A device with the
`admin` capability gets the admin API; any other device only its own
view. `-token` still works alongside, as the admin's key.

### Decentralized mode

No coordinator. Three setup steps:

**1. Generate shared secrets:**

```
ratlines-agent -gen-network-key          # shared by every node
ratlines-agent -gen-signing-key          # owner's signing key (one per owner device)
```

**2. Issue certificates for each device:**

Each device generates its own WireGuard key (`-show-key`) and signing
key (`-gen-signing-key`). An owner signs a certificate binding that
device's name, keys, and roles:

```
ratlines-agent -sign-cert \
  -for-name my-laptop \
  -for-key <wireguard-pubkey> \
  -for-signing-key <device-signing-pubkey> \
  -for-roles desktop > device.cert
```

Multiple owners can coexist — if one owner device dies, the others
can still issue certs. The cert is saved as `device.cert` in the
device's state directory.

**3. Write a `p2p.json` per device:**

```json
{
  "network_key": "<the generated hex key>",
  "bootstrap": ["/ip4/203.0.113.1/tcp/4001/p2p/12D3Koo..."],
  "listen": ["/ip4/0.0.0.0/tcp/4001"],
  "dht_server": false,
  "mesh_ip": "10.44.0.2",
  "roles": ["desktop"],
  "policy": { "roles": [] },
  "trust_anchors": ["<owner-signing-pubkey-hex>"]
}
```

Then:

```
ratlines-agent -name my-laptop -p2p-config ./p2p.json
```

The first node starts with an empty `bootstrap` list and
`"dht_server": true`; it logs its own address for the others to use.
Bootstrap peers only help nodes *find* the network — once a node has
converged, the mesh keeps running if they go away. Every node's signed
gossip record carries its libp2p addresses; nodes remember the members
they've learned (`known-peers.json` in the state dir) and redial them on
start and whenever a connection drops.

**Chat without a server.** In this mode every node holds a replica of
the chat and syncs it directly with its peers; a node that was offline
catches up on reconnect. Use it through the running agent:

```
ratlines-agent -chat rooms
ratlines-agent -chat read ask-the-network
ratlines-agent -chat post ask-the-network "anyone seen the router?"
ratlines-agent -chat room ops "Ops talk"     # create/update a room (admin)
```

The same roles apply as on the coordinator (see ROLES.md): a device only
ever *receives* rooms it may read, not just hides them. Messages are also
end-to-end encrypted per room: keys are wrapped to each member's
WireGuard key, and rotated when a member is revoked, quarantined or
loses access, so they can't read anything said afterwards. Posting needs
`chat_post` in the role, which policies written before chat existed
won't have.

Both `policy` and `trust_anchors` are deliberately local config on
every node, never gossiped: policy decides who may reach whom, and
trust anchors decide who may issue certificates — accepting either
from peers would let the network weaken its own security.

#### When IP fails: Bluetooth

In decentralized mode, devices with Bluetooth keep gossiping when IP is
gone. They exchange device records, revocations, quarantines and chat
with whoever is in range, and pass it on. A device with IP bridges a
Bluetooth-only neighbour into the rest of the network. A chain of devices
in range of each other carries state hop by hop. Only network state
travels over Bluetooth; WireGuard tunnels need IP. When IP returns,
libp2p reconnects and nothing needs merging by hand.

`-bluetooth auto` (the default) uses the first adapter that is up. Set
`-bluetooth hci1` to pick one, or `-bluetooth off` to disable it.

- Devices learn each other's Bluetooth addresses over the mesh, so they
  must have been online together once. There's no discovery over the
  air, and strangers aren't dialed.
- Transport: Bluetooth Low Energy L2CAP (PSM `0xAB`), with the device
  advertising as connectable. Devices pair with no PIN prompt. The
  channel is encrypted and authenticated by Ratlines itself: libp2p's
  Noise handshake with the devices' host keys, then signed certificates.
  Revoked and quarantined devices are turned away.
- **Desktops: pair once.** On a Linux desktop, bluetoothd drops an
  unpaired link as soon as one of its plugins wants an encrypted read
  from the other device (PipeWire's Bluetooth MIDI service is enough).
  The agent logs which devices to pair: `bluetoothctl pair ADDR` on
  either one, once. Headless devices without such services work
  unpaired.
- Once connected, a Bluetooth link is held open and synced over every
  20 s, until the peer is reachable over IP again. That keeps systems
  that switch idle Bluetooth off (GrapheneOS's timeout) from doing so.
  If Bluetooth is off when it's needed, the Android app asks, in one
  notification, to turn it on; apps can't do that themselves.
- Device records are saved (`devices.json`), so a device that restarts
  while offline still knows its peers' Bluetooth addresses.
- Not root: the agent still listens, but can't advertise itself. It says
  so in its log; `bluetoothctl advertise on` does it instead.
- An unreachable device is retried with backoff, up to every 10 minutes.
  When both ends could dial, the device with the lower peer ID does.

## Testing

Unit tests need no privileges (Bluetooth gossip runs over simulated
radios there, with links that can be cut):

```
go test ./...
```

`testnet/run-bluetooth.sh` runs four decentralized agents with
simulated radios. It takes one off IP, checks that a quarantine and chat
still reach it over Bluetooth, that the rest keep it in view past the
record TTL, and that it rejoins cleanly. `testnet/run-bluetooth-hw.sh`
(opt-in, see its header) runs the LE transport and the whole protocol
over the kernel's Bluetooth stack, between two virtual controllers.

`testnet/run.sh` spins up four containers — a server, a desktop, a
phone, and a guest — each running the real agent against real kernel
WireGuard, then asserts that permitted paths carry traffic, that denied
paths do not, that a guest never receives keys for peers it may not
reach, and that revoking a device drops it from its peers' tunnels.

```
./testnet/run.sh
```

`testnet/run-p2p.sh` does the same with no coordinator: nodes discover
each other over libp2p and gossip, chat replicates between nodes (and
never reaches the guest), a node that was offline catches up, and the
bootstrap node is killed partway through to confirm the mesh and chat
survive losing it.

```
./testnet/run-p2p.sh
```

`testnet/run-nat.sh` puts nodes behind two separate NAT routers (Linux
masquerade with a home-router firewall) with the coordinator on the
"internet" side and no port forwards. It checks that the coordinator
learns each node's public endpoint, that tunnels hole-punch across both
NATs, and that two devices behind the same router reach each other over
their LAN addresses.

```
./testnet/run-nat.sh
```

`testnet/run-nat.sh` also has a third router doing symmetric NAT: the
device behind it is only reachable through the coordinator's relay. And
`testnet/run-p2p-nat.sh` repeats that without a coordinator or
`-advertise`: endpoints come from the libp2p connections, and the
symmetric-NAT device is relayed by the always-on node.

`testnet/run-enroll.sh` enrolls a device against a fake GitHub: it signs
in, confirms the code, gets a certificate and mesh IP, and joins the mesh
with no token; an identity that isn't allowed gets nothing.

`testnet/run-cloud.sh` runs the cloud with a real MariaDB and three
storage nodes on the mesh: a 10 MB upload lands on 2 of 3 nodes each,
encrypted; kill a node and it still downloads, repair restores 2 copies,
and it survives losing a second node.

`testnet/run-deadman.sh` cuts the grace to 15 s: a silent phone is
quarantined and stays out when it comes back until an admin restores
it, a silent guest is revoked for good, and a device running `-panic`
is revoked everywhere with its keys wiped.

`testnet/run-auth.sh` runs a coordinator with trust anchors and no
token: certified devices mesh, while a device with no certificate, or
one signed by an untrusted key, gets nothing.

All of them require Docker usable by the current user, the `wireguard` kernel
module, and `/dev/net/tun`. Set `RATLINES_WORK` to place scratch files
off the root filesystem if space is tight.

## Enrolling devices by signing in

Instead of signing certificates by hand, devices can enroll by signing in
with GitHub, Google or Microsoft:

```
ratlines-agent -enroll https://coord.example.org -name my-laptop
```

The device makes its keys (they never leave it), prints a link and a
code, and waits. Open the link on any device, sign in, check the code
matches, and approve. The device gets a 30-day certificate with the
roles its owner is allowed; with a coordinator it's also registered and
given a free mesh IP.

**Server side.** With a coordinator, add `-enroll-config enroll.json`
to `ratlines-coord`; without one, run `ratlines-enroll -config
enroll.json -tls-cert … -tls-key …`.

```json
{
  "public_url": "https://coord.example.org",
  "providers": {
    "github":    {"client_id": "…", "client_secret": "…"},
    "google":    {"client_id": "…", "client_secret": "…", "issuer": "https://accounts.google.com"},
    "microsoft": {"client_id": "…", "client_secret": "…", "issuer": "https://login.microsoftonline.com/common/v2.0"}
  },
  "signing_key_dir": "/var/lib/ratlines/enroll",
  "mesh_cidr": "10.44.0.0/24",
  "allow": [
    {"identity": "github:your-login",              "roles": ["desktop", "mobile"]},
    {"identity": "google:email:you@gmail.com",     "roles": ["mobile"]},
    {"identity": "microsoft:sub:<account id>",     "roles": ["desktop"]}
  ]
}
```

- Register an OAuth app with each provider and set its redirect/callback
  URL to `<public_url>/v1/enroll/callback`. Client secrets can come from
  `RATLINES_GITHUB_CLIENT_SECRET` etc. instead of the file.
- The server signs with its **own** owner key, logged at start: add it to
  the coordinator's `-trust-anchors` (and every node's `trust_anchors` in
  decentralized mode). Removing it later cuts off everything it issued
  without touching your other owners.
- Identities: `github:<login>`, `<provider>:email:<address>` (only for
  emails the provider marks verified) or `<provider>:sub:<account id>`.
  **Microsoft:** its email claim isn't guaranteed verified, so match
  Microsoft users by `sub`. Anyone who signs in but isn't allowed is
  shown the exact strings to add.
- A name enrolled by one identity can only be re-enrolled by the same
  identity; doing so revokes the device's old key.

## Your private cloud

Your files, encrypted on your devices with your identity's cloud key,
spread over machines whose owners offer storage. Those machines hold
pieces they can't read; nobody in between holds a key.

**Offering storage** is the machine owner's decision, made on the
machine (desktop app: Machines → this device → Offer cloud storage):
how much space for everyone together, how much for one person, and who
may: everyone in the network or the people picked.

```
curl --unix-socket /run/ratlines/agent.sock -X PUT --data \
  '{"gb": 200, "per_person_gb": 20, "for": ["login:bob", "login:carol"]}' http://agent/offers/storage
```

The machine serves the pieces on its mesh address (port 7174), only to
those it lets in (its owner's own devices always), counts each person's
space, and lets nobody delete anyone else's pieces. Your devices find
the machines that let you in by themselves.

**Using it:** the desktop app's Files page, or

```
ratlines-agent -zk-put photos.tar           # any 3 of 5 pieces bring it back (-zk-k, -zk-m)
ratlines-agent -zk-ls
ratlines-agent -zk-get photos.tar -o photos.tar
ratlines-agent -zk-check                    # proofs and repair; run it from a timer
```

- **Encrypted on the device:**
  - every file has its own key and is sealed with XChaCha20-Poly1305;
  - the file list is encrypted too, under your cloud key.
  - The cloud key belongs to your identity: every device that carries
    your identity opens your cloud, and no other.
- **What storage machines see:** opaque pieces addressed by their hash. No
  names, no sizes beyond the piece's own, no contents.
- **Erasure coding** (Reed-Solomon, k data plus m parity pieces per
  4 MiB segment) on different machines: any m of them can vanish.
- **Storage proofs:**
  - each piece has a few challenges kept back on the device;
  - a machine must hash the piece with a nonce it has never seen;
  - once they run out, the piece is fetched whole and given new ones.
- **Repair:** failed pieces are rebuilt from the others and stored on
  machines that hold none of that segment.
- **From a backup:** the cloud key alone finds your files again; the
  machines keep where the (encrypted) file list is, in a slot signed with
  a key derived from it.

Not yet: the Android app doesn't open the cloud, and a storage machine
can't be paid for like a gaming PC.

## Owners: who a device belongs to

Devices name their owner: a **username** anyone can pick, and a **user
number** derived from a key, so it can't be faked (`burrowfox
#4821-3907`). Real names aren't stored anywhere, and with sign-in
enrollment the GitHub/Google/Microsoft account only gates joining.

```
ratlines-agent -state-dir ~/me -gen-user-key          # a person's key: prints their number and owner ID
ratlines-agent -sign-cert ... -for-owner user:<key> -for-owner-name burrowfox
ratlines-agent -enroll URL -name laptop -owner-name burrowfox   # sign-in: a pseudonymous ID from the login
```

- **Signed.** The owner is part of the device's certificate. Forging it
  breaks the certificate, and renewal keeps it.
- **Visible.** Every UI shows owners: device lists, and who runs an exit.
- **Shares can name it.** A share whose `for` contains `@same-owner` is
  usable only by devices with the same owner as its gateway: "my server
  gets internet through my own PC, and nobody else's" (see SHARING.md,
  bring your own egress).

## Netshare: sharing what isn't a Ratlines device

A device can share things it reaches on its own network (a media
server, a NAS, a printer, a whole subnet) or its internet connection, to
the devices whose roles the share names. Admins define shares in the
policy (web admin → Netshares, or `PUT /v1/admin/policy`):

```json
"netshares": [
  {"name": "jellyfin", "via": "home-server", "kind": "port", "target": "192.168.1.20", "ports": ["8096/tcp"], "for": ["mobile", "desktop"]},
  {"name": "printer",  "via": "home-server", "kind": "host", "target": "192.168.1.30", "for": ["*"]},
  {"name": "lab",      "via": "home-server", "kind": "subnet", "target": "192.168.50.0/24", "for": ["owner"]},
  {"name": "out",      "via": "home-server", "kind": "exit", "for": ["owner"]}
]
```

- **Split tunnel.** A device using a share routes only that share into
  the mesh; everything else stays on its own connection. Any number of
  shares through any number of gateways work at once.
- **Their own addresses.** Host and port shares are reached at their own
  address in `10.45.0.0/16` (derived from the name unless `address` is
  set), so two homes both using `192.168.1.x` never clash. Subnets keep
  their CIDR (overlaps are refused).
- **The gateway forwards exactly that.** It forwards the share to its
  allowed users (DNAT, then masquerade so the NAS needs no routes) and
  drops everything else from the mesh: no rest of the LAN, no other
  ports, and no internet unless it's an exit.
- **The device decides.** `-share=false` refuses to be a gateway at all.
  An exit is only honoured with `-allow-exit`, so an admin can't make
  someone's connection an exit. `-exit NAME` sends a device's internet
  traffic through an exit (Linux: policy routing like wg-quick; the
  agent's own connections bypass it). If the exit is down, that traffic
  stops rather than leaking out the device's own line.
- **Hand-out configs** for devices without Ratlines (a TV, the WireGuard
  app): `POST /v1/admin/handouts {"name", "share"}`, or the web admin.
  Each config reaches one share and nothing else, is shown once, and can
  be revoked.
- **Apps:** both apps show "Shared with you"; the Android app picks an
  exit in Settings.

`GET /netshares` on the agent API lists what a device uses and offers.
`testnet/run-netshare.sh` covers all of this with real agents, a fake
LAN and a fake internet.

## Offers and grants: the owner decides

Admins define shares in the policy, but a machine's owner can also offer
what it reaches straight from the machine, with no admin involved, and
grant it to specific people:

```bash
ratlines-agent -add-offer '{"name":"jellyfin","kind":"port","target":"192.168.1.20","ports":["8096/tcp"]}'
ratlines-agent -grant jellyfin -to user:…,device:moms-tv -quota-mb 20000 -period month -expires 720h
ratlines-agent -offers                # what's offered, the grants, and who used how much
ratlines-agent -revoke-grant ID
ratlines-agent -remove-offer jellyfin
```

- **Nobody gets in without a grant.** Grants go to owner IDs,
  `device:NAME`, roles, or `*`, optionally with a quota per day or month
  and an expiry.
- **The machine is the authority.** Offers and grants live in its
  `offers.json` and are announced to the network, so others can route to
  them. Its gateway enforces only its own copy: a grant added anywhere
  else (an admin, a compromised coordinator) opens nothing. Grants are
  honoured only when issued by the machine that forwards the share.
- **Quotas** count everything a grantee moves through the machine. Over
  quota, the grant stops working for that person until the next period.
  The network sees who is over, and the owner sees it with `-offers`.
- **Coordinator mode for now.** Discovery by gossip comes with
  federation.

`testnet/run-offers.sh` covers this end to end, including a forged grant.

## Cloud gaming: play sessions

A gaming PC can be shared as a cloud-gaming machine: whoever books it gets
their own session (their own Steam, saves and settings) streamed to their
desktop or phone, with sound and a controller. No VMs: a rootless
container on the host's own GPU (COMPUTE.md has the details).

- **The host:** presses **Set up for gaming** on the machine's page in the
  app (on the machine, or from another of their computers). The agent
  installs Podman, makes a guest account with access to the GPU, builds
  the play image (`pkg/playsession/Containerfile`, with the agent binary
  as `ratlines-play`) and starts again using it. By hand: `-sandbox-user`
  and the same image.
- **The admin:**
  - adds a resource with a `play` setting: web admin → Resources → New
    play machine;
  - picks the picture there: 1080p120 (snappiest), 1440p60, 4K30;
  - **High GPU clocks while playing** makes the larger pictures possible;
    it costs the owner power.
- **Players:**
  - book the machine and press **Play**: in the desktop app (Overview →
    Shared machines, or `ratlines-app --play HOST RESOURCE`) or on Android
    (Shared machines);
  - the session's internet goes through the player's own device, never
    the host's line;
  - mouse, keyboard and controllers go back to the session (Xbox and Sony
    pads; on Android also an on-screen pad);
  - the desktop player shows the round trip in its title.

## Running jobs on others' hardware

A host offers compute and grants it. Granted guests then run jobs there in
rootless containers, with their own internet (see COMPUTE.md for the
design):

```bash
# the host (needs rootless podman and a dedicated account, e.g. useradd --system --create-home ratlines-guest)
ratlines-agent … -sandbox-user ratlines-guest
ratlines-agent -offer-compute '{"cpus":4,"memory_mb":8192,"max_minutes":240,"gpu":false,"concurrent":2}'
ratlines-agent -grant @compute -to user:… -quota-mb 50000

# the guest
ratlines-agent -run hostpc -image docker.io/library/python:3.12 -egress -- python -c 'print("hi")'
ratlines-agent -jobs
ratlines-agent -job-logs hostpc/j1a2b3c4d5
ratlines-agent -stop-job hostpc/j1a2b3c4d5
```

- **The sandbox:**
  - a rootless Podman container run by the dedicated account, with its
    own user namespace;
  - no capabilities and `no-new-privileges`;
  - a read-only image;
  - CPU, memory and process limits;
  - one persistent `/data` per guest owner.
  - Images can be limited to prefixes (`images`).
- **Bring your own egress:**
  - without `-egress`, a job has no network at all.
  - With it, the guest's own device opens a job exit (needs
    `-allow-exit` there). The host makes the job's network namespace
    first, with a WireGuard interface to that exit as its only
    interface, and starts the container in it.
  - The host's line never carries the job's traffic. If the guest's
    exit goes offline, the job has no internet.
- **Requests** go to the host's job service (port 7171 on its mesh
  address), signed by the guest's device. They are checked against the
  host's grants and limits. A compute grant also gives the guest a
  tunnel to the host.
- **Honest limit:** containers share the host's kernel; hosts keep it
  updated.

Tests:
- `testnet/run-jobnet.sh` covers the egress;
- `testnet/run-jobs.sh` covers the job flow, with a stand-in podman,
  because rootless Podman can't run inside the test containers.

Real Podman is still to be tried on a real host.

## Sharing a GPU's AI endpoint

To share Ollama (or llama.cpp, vLLM, anything over HTTP) without one
person's batch job starving everyone, put the agent's fair queue in front
of it and offer that:

```bash
echo '{"listen":"192.168.1.50:11435","upstream":"http://127.0.0.1:11434","concurrent":1,"requests_per_day":300}' > ai.json
ratlines-agent … -ai ai.json
ratlines-agent -add-offer '{"name":"ollama","kind":"port","target":"192.168.1.50","ports":["11435/tcp"]}'
ratlines-agent -grant ollama -to member -quota-mb 2000 -period day
```

- **Fair queue:** at most `concurrent` requests reach the GPU. Waiting
  ones are served round-robin by user, so a second person waits behind
  one request, not a hundred.
- **Limits:** `requests_per_day` per user, and up to 8 waiting each.
- **Streaming:** tokens stream through as they come.
- **Who gets in:** the grant decides, with its byte quota.
- **Status:** the agent's `GET /ai` shows the queue.

## Upkeep: who pays for the power

A host can measure what it draws and split the cost among the owners
whose devices use its shares (`SHARING.md`: paying for upkeep). The
owner writes a small file and starts the agent with `-energy FILE`:

```json
{
  "price_per_kwh": 0.38,
  "currency": "EUR",
  "meter": {"kind": "shelly", "url": "http://192.168.1.40"},
  "wear": {"price": 600, "years": 4},
  "internet_per_month": 0,
  "split": "even"
}
```

- **Meters**, all local:
  - `shelly` and `tasmota` plugs;
  - `fritz` for a FRITZ!DECT plug (`url` is the box; plus `user`,
    `password`, `ain`);
  - `ipmi` (a server's BMC);
  - `nut` (`ups`, e.g. `ups@localhost`);
  - `command`, which runs `command` and reads the first number it prints.
- **Without a meter** (`estimate`, the default) it adds CPU (RAPL) and
  GPU (amdgpu, nvidia-smi) power to `base_watts`. Once a plug has been
  attached, it uses the base load it learned from that plug instead.
- **The price is the owner's.** It is never guessed from the
  machine's location.
- **`wear`** spreads the purchase price over the expected life;
  **`internet_per_month`** is the part of the line this machine carries.
- **`split`:**
  - `even`: equal among everyone who used it, the host owner included;
  - `usage`: guests pay `guest_share` (default 0.5) of the cost, by
    their traffic through the shares.
- **Statements.** Every packet through the shares is counted per user
  and booked to its owner. Handed-out configs are booked as themselves.
  The agent reports the month's statement with its announcements, where
  you can see it:
  - the host: `GET /upkeep`;
  - each user: what they owe at `GET /upkeep/mine`;
  - admins: web admin → Upkeep, or `GET /v1/admin/upkeep`.
- **The apps** show this machine's statement and what you owe.
- **Money changes hands outside Ratlines, for now.** The plan is prepaid
  credits: top up, usage draws down, empty means access stops (SHARING.md).

### Prepaid credits

In networks whose profile turns credits on, nobody owes anybody: guests
pay a host ahead, and use draws it down.

- **Per host.** You pay a host (cash, bank transfer, however you two
  agree); the host records it (desktop app → Sharing → Record a top-up,
  or `POST /credits/topup`).
- **Charges** are your share of the host's upkeep statement, with energy
  valued at most at the network's price ceiling (web admin → Profile).
  The host's agent asks for what's due; the coordinator refuses more
  than the capped statement allows; your own device accepts it, and
  only if it's within what the statement says you owe. Anything else
  waits for you to accept or refuse.
- **Empty means stop.** With no credit left, the host's grants stop
  serving you until you top up. There are no debts to chase.

## Exclusive resources: a shared gaming PC

**Sharing your gaming PC** is your decision, made on the PC itself: in
the desktop app's Sharing page (Gaming), or `PUT /offers/play` on its
agent. Choose who may play (everyone in the network, or people you
pick), the picture, hours per person a week, and whether others may
play only while you offer it. You always come first on your own
machine. The machine announces it like its other offers; nobody else —
no coordinator, no admin — can change it. The machine's agent needs a
sandbox user (`-sandbox-user`) and the play image.

**Booking** happens on the desktop app's Machines page: a week calendar
of each machine shared with you, with everyone's bookings (yours, the
owner's, others'). Click a free time to book it, your own booking to
cancel it.

**No gaps while nobody else wants it:** a session simply goes on at its
end (another turn, or the longest session) as long as nobody else is in
line and no one else's booking follows; idle sessions still end.

**Taking turns:** the owner can share a machine in turns (say 2 hours).
While others wait, nobody but the owner holds it longer than a turn in
one go: people get in line, and when the machine is free the first in
line gets the next turn automatically. After your turn you can get back
in line for another; while others wait, your own bookings stay a turn
apart, so they get theirs in between.


Some hardware only one person can use at a time. A **resource** in the
policy names the machine, the netshares that reach it (for a gaming PC,
Sunshine's ports on the PC itself) and who may book it, by priority class:

```json
"netshares": [
  {"name": "sunshine", "via": "rig", "kind": "port", "target": "192.168.1.50",
   "ports": ["47984-47990/tcp", "48010/tcp", "47998-48000/udp"]}
],
"resources": [
  {"name": "rig", "device": "rig", "shares": ["sunshine"],
   "classes": [
     {"name": "co-owners", "for": ["@host-owner", "user:…", "user:…"]},
     {"name": "members",   "for": ["member"], "weekly_hours": 6}
   ],
   "volunteer": true}
]
```

- **Only the holder gets in.** The resource's shares carry no `for`.
  Whoever holds the resource right now is the only one the gateway
  forwards to; everyone else is dropped. When a session ends, its open
  connections are cut too, not just new ones. This also holds when the
  target is the gateway itself.
- **Bookings:**
  - `ratlines-agent -book rig:90` books 90 minutes from now; add
    `-at "2026-11-20 19:00"` to book ahead;
  - `-resources` shows who has what, and the bookings;
  - `-release ID` gives a booking back.
  - Limits: a session is at most `max_session_minutes` (240), and
    `weekly_hours` caps a class per person.
- **Priority:**
  - A higher class's booking ends a lower one's session after
    `warn_minutes` (10) of notice.
  - Within a class, the first booking stands.
- **Idle release:** no traffic from the holder for
  `idle_release_minutes` (15) frees the slot.
- **Presence:**
  - Someone at the machine blocks remote sessions (`"presence":
    "ignore"` turns this off).
  - The agent watches physical keyboards, mice and pads in
    `/dev/input`. Virtual devices don't count, so Sunshine's injected
    input never looks like a person sitting there.
- **Volunteer mode:**
  - With `volunteer`, classes below the first get the machine only
    while its owner offers it (`ratlines-agent -offer on`) and nobody is
    at it.
  - `-offer off`, or sitting down at it, ends their sessions.
- **Cloud gaming:** Sunshine on the PC, Moonlight on the player, pointed
  at the share's address (`10.45.x.y`). Ratlines provides the tunnel and
  the lock.
- **Coordinator mode for now.** The coordinator computes who holds what
  and sends it with the network.

`testnet/run-resources.sh` covers this end to end.

## Containers people keep, and rali ssh

A machine's owner offers containers on it (Machines → this device →
Offer containers): for everyone or the people picked, how many each, CPUs
and memory each. People keep their own small servers there, locked down
like jobs (their own user namespace, no capabilities) with a writable,
kept filesystem, and get in with:

```
rali box                         # yours, and the machines that let you keep some
rali box new MACHINE web         # -image IMAGE (default Debian), -no-internet
rali ssh web                     # a shell in it: through your agent, signed by your device; no keys, no sshd
rali box stop|start|rm web
```

`rali` is the agent binary under a short name (the installers link it);
`rali -anything` is `ratlines-agent -anything`.

## Your way out is your network

Identity → Your way out: which devices are your way out to the internet,
in order (your own, or others' that share an exit with you). It's the
same on all your devices. Your containers go out through the first of
them that's online and move to the next within a minute when it goes,
so a container you made from your phone keeps its internet through your
server while the phone is away. Your devices always reach each other.

## Invites

Anyone in the network invites people (Identity → Invite people): an
installer for a Linux PC, or a link for a phone, valid once, for 1 to 7
days, with the name and role you pick (at most your own roles). The
invited device makes its owner's identity itself; any of the inviter's
devices that's online lets it in, certifying the new owner key with the
inviter's (the chain still leads to the network's root). Without a
coordinator, the invite carries how to reach the network.

```
ratlines-agent -accept-invite CODE -name laptop     # what the installer runs
ratlines-agent -start-network -name pc -owner-name rafe
```

## The Android app

`android/` is Ratlines for Android 10+ (Kotlin, Compose, the Burrowfolk
look). The agent itself runs inside the app: the Go engine
(`pkg/mobile`, built as `libratlines.so` from `cmd/ratlines-android`)
does what `ratlines-agent` does, with WireGuard (wireguard-go) on the
TUN device Android's VPN service hands it. The app has five tabs:

- **Mesh:** connect or disconnect, this phone's address, and its peers.
- **Devices:** the network's devices, with quarantine, restore and
  revoke for admins; lost mode and alerts.
- **Sharing:** credit with hosts (accept or refuse charges), jobs on
  others' machines (run, logs, stop), and hidden services opened on a
  local port.
- **Chat:** the network's rooms.
- **Settings:** coordinator or decentralized config, the engine's log,
  and Panic.

```
android/build-core.sh                 # Go engine → app/src/main/jniLibs (needs the Android NDK)
cd android && ./gradlew assembleDebug
```

- **Staying connected:** if you were connected, the app reconnects
  after a reboot, an app update, or whenever its process starts again.
  It keeps retrying with backoff while there's no network. Android's
  Always-on VPN also works, and also restarts it after a crash.
- **Keys:** sealed on disk under a key held by the Android Keystore
  (StrongBox where available). Settings shows which; Panic and "Start
  over" destroy it.
- **Joining:** from your main device: scan the QR code its Identity page
  (or `ratlines-agent -pair`) shows with the phone's camera, which opens
  Ratlines with the code, or paste it; then confirm on the main device.
  If the phone is your first device, sign in at the network's enrollment
  server (GitHub/Google/Microsoft): it then holds your identity. Or show
  an owner the phone's two keys and paste the certificate they sign.
- **Routing:** only the mesh network goes through the VPN; the phone's
  other traffic doesn't.
- **Directionality:** Android apps can't use iptables. Instead the
  engine filters packets inside its TUN device: other devices may start
  connections only if their roles allow it, and replies to the phone's
  own connections are let through.
- **Bluetooth gossip** (decentralized networks, a switch in Settings):
  the phone connects to nearby Linux devices on their fixed LE channel
  through Android's Bluetooth API. Linux devices can't call the phone,
  because Android can't listen on a fixed channel and keeps its address
  private. The bridge into the Go engine is a local socket that only
  this app can use, with a single-use token per connection.
- **ABIs:** arm64-v8a (phones) and x86_64 (emulators).

`testnet/dev-desktop.sh up` also publishes its coordinator on
`127.0.0.1:8094`. With `adb reverse tcp:8094 tcp:8094`, a phone on USB
joins the dev network and reaches its peers through the coordinator's
relay.

## The desktop app

`desktop/ratlines-app` is the Ratlines app for Linux: your mesh and its
peers, devices (with quarantine/restore/revoke for admins), chat, your
files in the cloud, the network's roles and revocations, and a panic
button — in the Burrowfolk look, following the system's light/dark
setting.

```
desktop/install.sh            # into ~/.local: app, launcher, icon, fonts
desktop/install.sh uninstall
```

It needs Python 3 with GTK 4 and libadwaita bindings (Fedora:
`python3-gobject gtk4 libadwaita`; Debian/Ubuntu: `python3-gi
gir1.2-gtk-4.0 gir1.2-adw-1`).

The app talks to the agent running on the same machine over the agent's
control socket. The agent runs as root, so hand the socket to your user:

```
ratlines-agent ... -control-socket /run/ratlines/agent.sock -control-owner $USER
```

The socket is mode 0600; only that user (and root) can use it. The app
looks for `/run/ratlines/agent.sock`, then
`~/.local/state/ratlines/agent.sock`; set another path in Settings or
with `RATLINES_SOCKET`. Files go straight to the cloud server set in
Settings (the session cookie is kept in `~/.config/ratlines`, mode 0600).

To work on the app without real devices, `testnet/dev-desktop.sh up`
starts a small network in Docker — coordinator, cloud with MariaDB and
two storage nodes, a server, a phone and "laptop", whose socket is
mounted onto this machine — and prints how to run the app against it.
`testnet/dev-desktop.sh down` removes it.

## Your identity: certificates only

There are no passwords and no key files. Signing in (GitHub, Google,
Microsoft) happens once per person, on the main device, which then holds
your identity (the owner key). Every other device makes its own keys,
which never leave it, and gets its certificate from the main device:

```
ratlines-agent -pair                                  # main device: shows a QR code (the agent must be running)
ratlines-agent -join CODE -name phone                 # new device: asks to join; confirm on the main device
```

Signing in again with the same login is refused right after sign-in: add
the device from the main device instead.

Networks without login enrollment make a main device by hand: the device
makes its owner key, and the network's anchor certifies it.

```
ratlines-agent -state-dir LAPTOP_DIR -gen-owner-key                    # prints the owner key
ratlines-agent -state-dir ANCHOR_DIR -sign-owner-cert -for-key KEY \
  -for-owner login:rafe -for-owner-name rafe -for-roles desktop,mobile > LAPTOP_DIR/owner.cert
```

The desktop app's Identity page does all of this too: it shows the QR code,
asks before adding a device, and saves backups.

### Your identity on your devices, and on a drive

Your identity is the owner key that signs your devices, its certificate,
and your cloud key. Adding a device by QR code hands it over, sealed to
the new device's own key (X25519 together with ML-KEM-768); the
coordinator only passes it on.

Only stationary machines (desktops, servers) carry the owner key. Mobile
devices (phones, tablets, laptops: on Linux, the chassis type the
firmware reports; `RATLINES_CHASSIS=mobile|stationary` decides instead)
get the certificate and the cloud key only, and the machine that adds
them certifies them. They're the ones that get lost or stolen, and
without the key one can't certify anything, so it can't turn itself
into a machine that configures your others. A mobile device that still
holds the key (it was your first device) lets go of it once one of your
stationary machines holds it. A machine's page in the app (*Change*)
makes it mobile or stationary later, from a stationary machine: a laptop
that became a home server takes your key from your other machines; a
machine made mobile lets it go. When you add a device, you can add one
that says it's stationary as mobile. Mobile devices can still cut off a lost
machine of yours (revoke, quarantine, lost mode). Backups, invites,
adding devices and joining further networks happen on a stationary
machine.

To keep it if every device is lost, save it to a drive:

```
ratlines-agent -backup /media/usb/ratlines.backup      # RATLINES_PASSPHRASE or a prompt locks it (Argon2id); empty: unlocked
```

On a new device:

```
ratlines-agent -restore-backup /media/usb/ratlines.backup -name new-pc
```

It puts the identity on the device, signs the device's own certificate
with it, and (with a coordinator) registers the device as yours; the
backup remembers how to reach the network. Your cloud opens again with
it.

## Federation: networks sharing with each other

Two networks can share things without merging. Each coordinator lists the
other, with a token both know:

```json
{"name": "alpha", "peers": [{"name": "beta", "url": "https://coord.beta.example", "token": "a long shared secret"}]}
```

```
ratlines-coord ... -federation federation.json
ratlines-agent -grant nas -to network:beta      # on alpha's gateway
```

- What crosses is only what's granted to the other network
  (`network:<name>`): the gateway, its share, the grant. beta's devices
  see `alpha/<gateway>` and nothing else of alpha; the gateway sees
  beta's devices, and its own grants decide, as always.
- Each coordinator exports its devices (keys, mesh addresses, endpoints;
  no roles) and the shares and grants it gives the other, and imports
  theirs every 20 seconds.
- The networks need different mesh ranges (colliding addresses are
  dropped).

## Onion routing

Where the network's profile turns it on, every Linux agent relays
circuits on its mesh address (port 7173), and services can be offered
so that client and server never learn each other's address.

```
ratlines-agent ... -onion-serve web=127.0.0.1:8080          # prints the service's address
ratlines-agent ... -onion-connect ADDRESS=127.0.0.1:9000    # then: curl http://127.0.0.1:9000/
ratlines-agent ... -onion-connect ADDRESS=127.0.0.1:9001@1  # the near relay, for latency
```

- **Circuits** go through three relays, picked at random among the
  network's relays. Each hop's key comes from the client's fresh key and
  the relay's static and fresh keys; the layers nest, so each relay
  knows only the hop before and after it.
- **Hidden services** keep circuits waiting at a meeting relay and
  publish a descriptor signed with their key (the address). A client's
  circuit ends at the same relay, which joins the two; client and
  service then run their own handshake, which proves the service's key.
  The meeting relay sees neither side's address, nor the traffic.
- **The near relay** (`@1`): one hop on each side, for gaming and other
  live services: a few milliseconds more, and the two sides still don't
  learn each other's address.
- Relays get tunnels to every device for this; their packet filters let
  in nothing but the onion port.
- **Anonymous tokens:** a service offered with `,tokens`
  (`-onion-serve name=127.0.0.1:8080,tokens`) admits only clients who
  spend a token. A client gets tokens through the service, showing its
  certificate; the service signs them blind (RSA blind signatures) if a
  grant for `onion:<name>` lets that owner in (quota and credit counted).
  Each visit, on a fresh circuit, spends one token, which the service can
  check but not tie to whom it gave it. Clients use
  `-onion-connect ADDRESS=127.0.0.1:9000,tokens`.
- **Storage over onion:** a storage node can be a hidden service
  (`-storage-listen 127.0.0.1:7070 -onion-serve store=127.0.0.1:7070`),
  and an agent lists it with `-zk-nodes http://<address>.onion:7070`: your
  private cloud then stores through three relays on nodes whose place
  you don't learn, and which don't learn yours.
- **Address attestation** (profile setting): servers whose roles carry
  the `attest` capability report the address they see each peer talk
  from. An address counts once servers of three different verified
  people confirm it within the hour (each person with at most
  `attesters_per_person` servers). With it on, only relays whose address
  is confirmed carry circuits.
- Without a coordinator it isn't available yet (descriptors are kept by
  the coordinator).

## Verification and co-ownership

Where real money and hardware are shared, people need to know who
they're dealing with, without the whole network learning it.

- **Verifiers** are people the network trusts (the admin names them:
  web admin → Profile, or `PUT /v1/admin/verifiers`). A verifier checks
  someone's ID in person and signs, with their identity, that this owner
  is a real, known person. Everyone sees who verified whom, nothing more.
- The **name and address** the verifier saw are encrypted with a key
  split in two: one half stays on the verifier's device, the other is
  sealed to the verified person. Neither opens it alone.
- **Co-ownership agreements** for shared hardware: Ratlines writes the
  terms (in Germany a GbR), every member signs with their identity, and
  the members see each other's real names (sealed to each of them).
  Signing hands the other members your half of the key. Where the
  network's profile has verification on, every member must be verified.
- If a member breaks the agreement, a wronged co-owner can ask the
  member's verifier to open their verified identity. Only the two
  together can; the result goes only to the one who asked, and the whole
  network sees that it was asked, and why.

The desktop app does all of it on its Identity page.

## Owning a machine together

True co-ownership (without a coordinator; `pkg/coown` has the rules): the
machine has an identity of its own whose key only it holds (set it up with
an invite, allow it on the machine, one of you founds it, everyone signs;
desktop: *Co-owned*). It keeps a signed list of the co-owners' steps and
does nothing to itself they didn't decide.

- **Votes count people**: a majority changes the machine, plans work,
  removes a co-owner (they vote too) or lifts a cut-off; everyone adds
  someone, changes shares or seals it; selling, wiping and ending it also
  take whoever left and isn't paid out yet. Any one cuts it off.
- **Cut off in the whole network**: every device drops the machine's
  identity, whatever keys it's given, and everyone let in through it,
  also devices that come later; whoever has the machine can't undo it. A
  majority brings it back (and with it whoever was let in). What proves
  who they are is signed by the machine while it was theirs; a later list
  replaces it only with a majority of the earlier one's signatures.
- **Shares count money**: set when founding, in percent; what someone pays
  in later for a part or to join moves them. Withdraw any time; who leaves
  or is removed is paid by the others, at what the parts cost like this,
  used (the median of what the co-owners found). A neutral person settles
  disputes (not in a network with two people: there's nobody else);
  payments happen outside Ratlines. The founding dialog fills in the parts
  your own machine can tell.
- **Parts of one's own**: a part someone brought can stay theirs (or
  several people's, each with their percent) instead of being shared like
  the machine: then it isn't in the shares. When they leave, a majority
  makes them an offer for it, which they may decline, or has them take it
  out; without a decision in time, or when they decline, they take it.
  That's the only thing that can be forced. A part they own with others:
  their portion is priced like a payout and paid by its other owners.
- **The seal**: sealed by everyone, the machine watches what touches
  Ratlines: what it booted (TPM PCRs 0, 2, 4, 7), its program and services,
  its keys being opened, a debugger, being stopped by hand. Any of it
  outside planned work blows a one-way counter in the TPM and the other
  co-owners are told, not who caused it (accounts on the machine can be
  named as someone's); nothing is locked. Their computers have the machine
  prove its state, signed by its TPM, every five minutes, and tell them of
  silence. Other use of the machine, root's too, isn't watched. Without a
  TPM it's watched, not sealed. What it can't do: stop someone with root
  on it, see what the boot chain doesn't measure (the initramfs), or know
  that its TPM was a real one when it was sealed. A backup that reads the
  key files breaks it.

- **One of your own devices**: found it as it is (*Co-owned* → *Found…*);
  nothing changes until everyone signed. Then it takes an identity of its
  own: another stationary machine of yours has to be on and hold your
  identity, and replaces your owner key and cloud key, which it knew. It
  keeps its keys and its place in the network, and leaves your private one
  and any others. Not for mobile devices, nor the one with the network's
  root key (it started the network).

Steps are signed on stationary machines. `testnet/run-coown.sh`,
`testnet/run-stolen.sh` and `testnet/run-seal.sh` (with swtpm) cover it.

## The inventory

A list of things for the whole network: devices, parts, tools, whatever
people enter, on Ratlines or not (what, kind, whose, where, in use / spare
/ lent / broken, notes; a Ratlines machine can be named). Nothing reports
to it by itself. Everyone sees it and enters things, each changes their
own. It's kept on every device, encrypted like chat. Desktop: *Inventory*;
phone: Machines → Inventory. Without a coordinator.

## Keys sealed by the TPM

On Linux machines with a TPM 2.0, the agent (as root) seals its key
files with a key the TPM holds (`-tpm auto`, the default; `on` insists,
`off` keeps plain 0600 files). Existing key files are sealed the first
time they're read. A copied disk or state directory then opens nowhere
else; a wipe (panic, lost mode) also deletes the sealed key, so leftovers
are useless. The key is unsealed over an encrypted session, so it never
crosses the bus in the clear. If the TPM is cleared or the mainboard
replaced, the device's keys are gone: add it again by QR code from another
of your devices, or restore your backup on it.

## When a device is lost or stolen

```
ratlines-agent -panic                 # on the device itself: revoke it everywhere, wipe its keys
ratlines-agent -quarantine NAME       # cut a device off until restored (admin)
ratlines-agent -restore NAME          # lift a quarantine (admin)
```

These go through the running agent (either mode). If the agent isn't
running, add `-coordinator URL` to go to the coordinator directly. The
desktop app has the same actions on its Devices and Settings pages. Roles can also do this
automatically: see the dead-man's switch in ROLES.md.

### Lost mode

```
ratlines-agent -lost phone            # from another of your devices: phone is lost or stolen
ratlines-agent -lost-reports phone    # where it reported from (opened on the device holding your identity)
ratlines-agent -found phone           # on the device holding your identity: it's back
ratlines-agent -lost phone -report-to https://home.example:9099 -report-dns lost.example.org
ratlines-agent ... -beacon-sink :9099 -beacon-dns :53 -beacon-domain lost.example.org   # your own sink
```

- Any other device of yours can report one lost. It's cut off at once.
  When it's next online it registers a beacon key, wipes every network
  key (your identity and cloud key too, if it held them), and from then on
  only reports where it is: public address, local addresses, router,
  Wi-Fi networks in reach, who's logged in, uptime, hardware. Restarting
  it doesn't bring anything back.
- Reports are sealed to your owner key (its X25519 form); the coordinator
  keeps them but can't read them, and only the device holding your
  identity opens them. Your main device publishes your owner certificate,
  so every device of yours knows the key.
- If a thief reports your device first, your device may report theirs
  back: both are cut off, and your identity decides (`-found`).
- An autopanic wipe goes into lost mode too.
- **Your own addresses:** besides the coordinator, a lost device reports
  to sinks you run (`-beacon-sink`), and, where only DNS gets out, over
  DNS: a short sealed report spread over query names under a domain you
  delegate to your sink (`-beacon-dns`, `-beacon-domain`). Sinks check
  the beacon's signature and relay to the coordinator, so every report
  shows up in one place, marked with how it came.
- **Android:** the phone is a beacon like any device (while the app
  runs), and its Devices tab reports your devices lost, shows where they
  reported from, raises alerts and answers others'.
- **Asking around:** for a lost device, its owner can raise an alert:
  what happened, and what might help someone recognise it. It goes to
  the owner's own devices, or, where the network's profile has community
  alerts on, to everyone. Anyone who sees it can reply; replies are
  sealed to the owner key, so only the owner reads them. The owner
  updates or closes it.
- The desktop app does all of this on its Identity page; others' alerts
  show on its Overview, with a reply button.

## Meeting points: no domain needed

Without a coordinator, devices find each other through **meeting points**:
machines others can reach from the internet, because the router forwards
one port to them (4001, TCP and UDP: libp2p and WireGuard).

- **Every server can be one.** The device that starts a network is, and
  so is every server (role `server`) unless switched off: the machine's
  page in the app (from any of your computers), `PUT /meeting-point`, or
  `meeting_point` in its p2p config. `install-agent.sh --public ADDRESS`
  sets one up. Phones never are.
- **Changing addresses are fine.** A meeting point asks its peers which
  address they see it at, announces that (libp2p and WireGuard), and when
  it changes tells everyone it can reach at once. Every device keeps the
  latest signed addresses of all members and passes them on: a phone that
  comes home finds the meeting point on the LAN and carries its new
  address to the others.
- **Two are better than one.** With meeting points in two homes, one's
  address changing never cuts the network off: they tell each other. The
  app says so when a network has only one.
- **By hand, as a last resort:** an invite whose addresses are out of date
  works with the meeting point's current address typed in (the app's
  invite screens, `-meeting-point HOST:PORT`).
- libp2p never runs over the mesh itself: finding the mesh doesn't depend
  on the mesh.

`testnet/run-meeting.sh` covers an address change end to end.

## Several networks, one you

A device can be in several networks at once, as the same person (owner
key) with the same private cloud, each network kept apart: nothing
passes between them. Each network keeps its own addresses (10.44.x.y); on
a device in more than one, each further network gets a local range of its
own (10.101.0.0/16, 10.102.0.0/16, …) and the agent swaps the prefix at
the tunnel's edge. Join another network from the Identity page (desktop),
or `ratlines-agent -also-join CODE` (it runs as its own service). A
phone carries no owner key, so it joins with an *Add a device* code from
one of your stationary machines in that network (scan it: *Join this one
too*); that machine certifies it. A new owner key reaches all
of them. `testnet/run-networks.sh` covers it.

### Your private network

Every identity has a network with only its own devices. It's private:
nobody is invited into it, and a certificate of anyone else's doesn't
count there, whoever signed it. It's rooted in your own owner key, with no
other key that could let a lost machine back in; a replaced owner key
certifies the next one.

- A new identity starts with it (`-setup start`, `-setup invite`);
  networks to share come on top: *Start a network to share* on the
  Networks page (`ratlines-agent -also-start`), or an invite.
- Set up before that: one of your stationary machines makes it next to
  your first network, the others and your mobile devices come in by
  themselves.
- A machine you revoke in your first network is revoked there too. The
  network's shared key isn't replaced: a lost device can still listen to
  what your devices announce there (names, addresses, offers), not act as
  one of them.

### Whether your devices are on

*Identity → Don't show others when your devices are on*: other people's
apps don't show it, and the tunnels between your devices and theirs aren't
kept up without use (no keepalive). Servers, meeting points and co-owned
machines are shown as ever. Your devices still announce themselves to the
network (that's how they're found), so it isn't hidden from someone who
looks at that. A device that's off can be taken off the list on its page.

### Take devices with you

Joining is each device's own. To bring others of yours along, *Take
devices with you…* on a network's card (or `POST
/machine/networks/{letter}/take`) hands them what they need from a
stationary machine of yours that's in it: stationary ones certify
themselves, mobile ones get a certificate. They must be in reach then.
`testnet/run-private.sh` covers both.

## Setting up your machines from your computers

What a machine offers (storage, containers, gaming, compute, services,
meeting point) is set up on its page in the desktop app, also from
another of your computers: a headless server needs no screen. So is the
machine itself: its own autopanic rules (over what its roles say), its
name and roles (a new certificate, made by the machine you're at),
restarting it, updating its agent from the machine you're at (same
system and processor, newer build), and joining or leaving further
networks. Machines take all of that from your stationary machines only,
never from mobile devices (their certificates say so), so a lost phone
or laptop can't change them. `testnet/run-start.sh` covers it.

## Updating

A machine's page has **Check for updates**: it asks GitHub for a newer
release, and only when you press it; nothing updates by itself. One more
press installs it, and the agent restarts. On this machine the desktop app
is updated with it. Your other machines (servers too) are updated the same
way from any of your stationary machines; mobile devices (phones, tablets,
laptops) can't update others.

A release is installed only if it's signed with the author's key (an SSH
key, `pkg/update/release.pub`), which GitHub doesn't have: `SHA256SUMS.sig`,
made with `ssh-keygen -Y sign -n ratlines-release`. It must also be newer
than what runs, and start on this machine. The agent before is kept; if the
new one doesn't stay up (5 starts without 2 minutes in between), it's put
back by itself.

Between your own machines, **Copy from …** takes the newer agent another
one of yours runs. Installed from a distribution package (`/usr/bin`), the
package manager updates it. Android: by hand.

## Packages

`packaging/nfpm.yaml` describes the Linux packages (built with
[nfpm](https://nfpm.goreleaser.com), pinned): `.deb`, `.rpm` and Arch's
`.pkg.tar.zst`, each with its system's names for what the app needs
(GTK 4, libadwaita, PyGObject, polkit). They carry the agent, `rali`,
the desktop app, its fonts and icon, and a system service that runs
`ratlines-agent -service`. After installing, the app sets the machine up
(start a network, an invite, or one of your devices; the password once,
through the system's prompt), or `sudo ratlines-agent -setup start|invite
CODE|join CODE`; `ratlines-agent -join CODE` asks for sudo itself.
Upgrading the package restarts the agent. `sudo ratlines-agent -remove`
takes the machine out of its networks and deletes its keys, before the
package goes. `desktop/install-agent.sh` remains for running from a
checkout.

`install.sh` is the one command: it reads `/etc/os-release` and the
architecture, takes the matching package from the newest release (or
`RATLINES_VERSION`), checks `SHA256SUMS.sig` against the release key it
carries and the package against `SHA256SUMS`, and installs it with apt,
dnf, zypper or pacman. An unsigned release isn't installed.

`packaging/release-linux.sh` builds what a GitHub release carries for
Linux: the packages, `ratlines-<version>-linux-{amd64,arm64,armv7}.tar.gz`
(the agent and the desktop app, for the small invite installers and other
systems), `install.sh` and `SHA256SUMS`, to be signed into
`SHA256SUMS.sig` with the release key.
`testnet/run-installer.sh` covers both kinds of installer.

## Known gaps

- **NAT traversal relies on the relay for hard NATs.** Ordinary home
  routers hole-punch directly; symmetric NATs (common on mobile carriers)
  go through the relay — the coordinator, or an always-on node in
  decentralized mode — which costs latency and that node's bandwidth.
  Disable with `-relay=false`.
- **Listen port is per device.** Without `-port`, each device picks a
  random UDP port on first start and keeps it (`listen-port` in the state
  dir). Pass `-port` for a fixed one, e.g. for a port forward.
- **Bluetooth needs pairing between desktops** (see "When IP fails").
  It isn't wired into coordinator mode. On Android it only dials out,
  and hasn't been tried against a real Linux radio yet.
- **Android:** after a crash the app reconnects when it's opened again;
  fully unattended recovery needs Always-on VPN turned on in Android's
  settings.
- **Revocation has no priority path** — tombstones are signed and
  verified, but propagation is at normal gossip speed rather than
  fast-pathed through always-on nodes.
- **A lost device and old files.** Files a lost device had already read
  the list of could still be opened with the file keys it kept.
- **Phones in a further network** join with an *Add a device* code from
  a stationary machine there; that path hasn't run on a phone yet.
- **Mobile devices** can't read lost-mode reports (sealed to the owner
  key) and aren't set up from your computers (the phone app serves no
  setup); someone with only mobile devices has one carrying the key.
- **Containers have only run against a stand-in for Podman** in the test
  network; play sessions ran on real hardware.
- **Restoring a backup without a coordinator** picks a mesh address at
  random in the network's /24; it can clash.
- **Linux distributions.** The invite installers are plain POSIX sh
  (Debian's dash too), use sudo or su, and offer to install what's
  missing (iptables; Python, GTK 4 and libadwaita for the app) with apt,
  zypper, dnf or pacman; tested on Debian and Alpine. Builds for x86-64,
  64-bit ARM and 32-bit ARMv7 (Raspberry Pi OS 32-bit). The desktop app
  needs libadwaita 1.5 (Debian 13, Ubuntu 24.04, Fedora 40 or newer);
  on older systems Ratlines runs and is set up from your other machines. Image-based systems
  (Silverblue, Aeon/MicroOS) where /usr/local can't be written aren't
  supported yet. firewalld (openSUSE, Fedora) blocks incoming
  connections: machines still reach each other by hole punching and
  relays, more slowly.
- **Not yet:** Windows, updates of the Android app by itself, an outside
  security review of the identity, invite, storage, container and
  shell code.

## How it was made

Ratlines is designed and directed by its author. Most of the
code was written with AI assistance: Claude Opus 5.5 by Anthropic,
working in Claude Code. Every feature is checked by the Docker test
networks in `testnet/` and, where it touches hardware (phones,
Bluetooth, gaming PCs), on real devices. No outside security review yet
(see Known gaps).

## License

GPL-3.0-or-later (see LICENSE). Parts of the play-session streaming come from Tunnelrat, which uses the same license.
