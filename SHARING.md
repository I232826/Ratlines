# Sharing hardware — the goal and the plan

## Why

People who don't want big tech, and don't want insecure ways to
communicate, still want what big tech sells: a cloud, services that are
always on, compute when they need it. Most of them can't afford a rack in
the basement. Together they have plenty: a NAS here, an old laptop there,
a gaming PC that sits idle all day.

Ratlines exists so they can **pool that hardware**:

- without big tech;
- without needing a coordinator or a server (but you can run one);
- among people who don't know each other, within one network or across
  several.

They must stay **safe** while doing it.

## What "safe" has to mean

When you share with strangers, everyone is a potential adversary, so each
side gets guarantees that don't depend on trusting the others:

| Who | Guarantee | How |
|---|---|---|
| **Your data on someone else's server** | The host can't read it, can't tamper with it unnoticed, and can't hold it hostage | Encrypted on *your* device, keys never leave it; spread over several hosts (erasure coding) so no single host holds enough to matter or can lose it; regular proofs that hosts still store it |
| **You as a host** | Guests can't get in beyond what you shared, can't reach your LAN or your other devices, can't use up your machine, and **never use your internet connection**, so their downloads can't land on you | Netshare's drop-everything-else gateway; sandboxed workloads (rootless containers / microVMs) with CPU, RAM, disk and bandwidth limits; *bring your own egress* (below); exits only by explicit opt-in, and a host-wide "never" that guest workloads can't override; one switch to stop everything |
| **Your hardware, if it's taken** | Stealing it gets the thief nothing | Keys sealed (Android Keystore, TPM on PCs), data at rest encrypted, autopanic wipes on "unseen" / "untrusted" |
| **What you do on the internet** | Nobody along the way can watch it | End-to-end WireGuard; shares are split-tunnel (only the shared service goes through the mesh, the rest uses your own connection); exits only when you choose one; peers only learn the devices they share a tunnel with |
| **The network** | No central point to seize, subpoena or shut down | Decentralized mode (gossip, DHT, Bluetooth); a coordinator stays optional |

**An honest limit.** Encrypted *storage* can be safe on an untrusted
host. *Computation* can't be fully hidden from the machine running it:
whoever owns the CPU can, in principle, read its memory. So sensitive
workloads only go to:

- hosts you trust;
- hardware that can prove it runs a sealed environment (AMD SEV-SNP,
  Intel TDX, with remote attestation).

Ratlines will say which is which; it won't pretend.

## Owners: pseudonymous, but real

Sharing needs to know *whose* devices are whose: for grants, for
quotas, for egress, and for the record a host keeps. Real names would
defeat the purpose, so owners are pseudonyms tied to keys:

- **A user key per person, numbered.** Every person has a user key
  (Ed25519). Their **user number** is derived from it (a short hash), and
  their **username** is chosen freely, e.g. `burrowfox #48213`. The name
  can be anything and needn't be unique; the number is what can't be
  faked or reused, because it *is* the key.
- **Devices carry their owner.** A device's certificate names its owner
  (user number + username), signed when the device is enrolled. The user
  key also signs "this device is mine", so ownership can be checked even
  across networks.
- **No real identity is stored.** With sign-in enrollment, the
  GitHub/Google/Microsoft account only gates joining. It's never written
  into a certificate or shown to other members.
- **Unlinkable by default.** A person uses a separate user key per
  network, so networks can't link them. They can deliberately use the
  same key in several networks so their reputation carries over.

Owners are what grants, quotas and fair-exchange accounting count, so
nobody gets around a limit by splitting their use across devices. They're
also what a host's private record names.

## Never the host's line: bring your own egress

In Germany (and elsewhere) the owner of an internet connection gets the
cease-and-desist letter for what went through it. That happens even when
it's a private network, and even if they can show who actually did it.
So a host's internet connection must never carry a guest's traffic. That
isn't a setting a guest can change; it's how guest workloads are wired:

- **No route out of the host.** A guest's workload (a container, a VM, a
  download job) gets no route to the internet through the host. Its
  network namespace has exactly one way out: a tunnel through Ratlines
  to an egress the **guest** chose. In order of preference:
  1. **One of the guest's own devices:** their PC, or one of their own
     servers in any of their networks (same owner number). It acts as
     the exit for its owner's workloads only.
  2. **A community exit:** a device whose owner has explicitly
     volunteered to be an exit for others, knowing what that means. It's
     shown with its owner, its rules and its limits.
  3. **None:** the workload has no internet.
- **Who is accountable.** Downloads leave from the chosen egress's
  connection, never the host's. With option 1 that's the guest's own
  line and IP.
- **Offline means no internet.** If the chosen egress is offline, the
  workload has no internet. It fails closed and never falls back to the
  host's line.
- **Enforced on the host:** the workload's namespace routes only into
  the mesh; nftables drop any packet out of it that isn't headed for the
  requester's tunnel; DNS goes the same way.
- **Push instead of pull also works:** the guest downloads on their own
  machine and pushes the result to the host (into their share or their
  cloud space). The result comes back the same way.
- **A private record.** The host keeps a signed record of which device
  ran which workload when. It stays private, but can be shown if it's
  ever needed.

The price: a download crosses the guest's own line twice (in, then up
to the host). That's deliberate; it's the guest's traffic.

The machine's owner is no guest: their sessions on it use its own line
directly (it's theirs anyway), with no detour through another of their
devices.

Exit nodes still exist, but only as a choice a device's *owner* makes
for their own devices or for people they explicitly allow. Guest
workloads never inherit it: a host can offer compute without ever being
an exit.

## Paying for upkeep: measured energy, fairly split

Shared hardware costs its host electricity (and wear). Everyone using a
server pays their part, by what they actually used.

- **Measuring.** The agent reads, in order of preference:
  - a **wall reading**: a smart plug with a local API (Shelly, Tasmota,
    FRITZ!DECT, Kasa), a server's IPMI/BMC (PSU input power), or a UPS
    through NUT;
  - otherwise **component estimates**: CPU package power (RAPL / AMD
    powercap) plus GPU power (`nvidia-smi`, amdgpu sensors), corrected by
    an offset learned from one calibration against a wall reading.

  No cloud services are involved.
- **Price.** Set by the owner (€/kWh), or a regional default; later from
  a dynamic tariff or solar inverter. *Never from IP geolocation*: it's
  imprecise, and it would reveal where hosts are.
- **Cost of a server** = measured kWh × price, plus optional wear (the
  purchase price over its expected life), plus an optional share of the
  internet bill.
- **Split** by use (GPU-hours, CPU-hours, GB stored, GB transferred, each
  metered per owner), or evenly among co-owners, as the host sets.
- **Paying: prepaid credits, no debts.** You top up credits first; using
  someone's hardware (energy, compute, play time, storage, traffic) draws
  them down as it's metered; at zero your grants, jobs and sessions stop
  until you top up again. Nobody ever owes anybody, so nobody runs after
  usernames for money. (Replaces the earlier "monthly statements, settled
  outside Ratlines"; the statements stay, as the record of what credits
  went where.) Open questions, decided when it's built:
  - how credits are bought (a payment provider, or a host owner accepting
    money directly and loading credits), and the regulation that brings;
  - credits per host (prepaid with that host) or network-wide;
  - how this ties into fair exchange, where contributing hardware earns
    credits.

## Exclusive resources: booking, priority, volunteers

Some hardware can't be shared at the same time: a gaming PC's GPU, a seat,
a VM with GPU passthrough. These are **exclusive resources**:

- **Bookings.** Time slots, with fair shares (e.g. three co-owners get ⅓
  of prime-time hours each per week), plus a "free now" queue.
- **Priority classes**, highest first: owner, co-owners, members, guests.
  A higher class's booking ends a lower one's session, with a warning
  first ("10 minutes left, save your game").
- **Presence.** Someone sitting at the machine blocks remote sessions, or
  the house rule decides.
- **Release.** An idle session frees the slot after N minutes. Limits per
  session and per week.
- **Volunteer mode.** "Offer my PC when I'm not using it": the machine
  offers itself when idle (no local input, nothing running) and takes
  itself back, ending guests' sessions, the moment its owner returns.
- **Cloud gaming** uses existing tools: Sunshine on the host and
  Moonlight on the player. Ratlines provides the tunnel (a netshare),
  pairing, the booking lock, and per-session energy accounting.

## Also needed

- **Host rules per offer:**
  - availability windows and quiet hours;
  - temperature and noise caps;
  - stated policies ("no torrents", "no mining").
- **Wake on demand.** Servers sleep when unused and are woken through
  the mesh (Wake-on-LAN through a neighbour). That saves more money than
  any cost-splitting.
- **Leaving properly.** Before a host leaves, there's a notice period
  and its data and services are moved off. If it vanishes anyway,
  everything is repaired from the other copies.
- **Health and alerts:** "the NAS you rely on has been down for 2 h",
  plus replicas for important services.
- **Abuse handling:** report, block, revoke grants, backed by the host's
  private signed record.
- **Maintenance mode:** drain, update and return, without anyone losing
  data.

## Nice to have

- **One-click services** onto shared hardware: Jellyfin, Immich,
  Nextcloud, Vaultwarden, Ollama, game servers.
- **Group purchases:** contributions toward buying hardware together,
  which then set booking rights and the cost split.
- **Cheap and green scheduling:** run batch jobs when power is cheap or
  the sun is shining.
- **A shared download cache** (e.g. LANCache for games).
- **Idle compute pool:** spare cycles anyone can queue jobs on.
- **Host reputation** from uptime and reliability; never personal data.
- **Calendar export** of bookings and phone notifications; **live
  migration** of workloads between hosts.

## The building blocks

1. **Netshare: sharing a service.** The transport for everything else.
   A device shares a service it can reach (a media server, a NAS, a
   printer) through Ratlines:
   - **Split tunnel:** only that service goes through the mesh; your
     normal traffic stays on your own connection.
   - **Many at once:** several shares from several peers work side by
     side, with no extra setup.
   - **Own address:** each share gets its own mesh address (later a name
     like `jellyfin.rat`), so two homes both using `192.168.1.x` never
     clash.
   - **Drop-everything-else:** the gateway forwards exactly the shared
     target and drops everything else.
   - **Also offered:** whole subnets, and acting as an exit node. Both
     opt-in, with a per-device "never" switch. Plain WireGuard configs
     can be handed to devices without Ratlines.
2. **Offers and grants.** A generic layer for "I offer X, you may use
   some of it":
   - **Offers:** a host offers a resource (a share, disk space, compute,
     GPU) with its own limits, and the owner of the hardware decides.
   - **Grants:** access is granted as a signed, revocable capability for
     a specific device (or role, or other network), with quotas and an
     expiry.
   - **Discovery:** offers travel by gossip, so no server is needed to
     find them.
3. **Fair exchange.** Quotas and contribution accounting: you get roughly
   in proportion to what you give, with a floor for people who have
   little. No money: credits only measure.
4. **A cloud that knows nothing.** (Built; the web cloud with its server-side
   master key is gone.) The plan was:
   - **Client-side keys:** files are encrypted in the apps, and the
     server only sees chunks and metadata.
   - **Erasure coding:** chunks are spread across many members' storage
     nodes (k-of-n, instead of plain copies).
   - **Storage proofs:** hosts are challenged now and then, to prove
     they still hold their pieces.
   - **Repair:** pieces lost when hosts disappear are rebuilt.
   - **No cloud server needed:** in decentralized mode the metadata
     lives in the same signed CRDT as chat.
5. **Compute sharing.** Run containers or jobs on members' hardware:
   - rootless and sandboxed (gVisor or Firecracker microVMs), with
     cgroup limits;
   - networking only through netshare, with internet only via bring your
     own egress (never the host's line, never the host's LAN);
   - logs and results end-to-end to the requester;
   - the host can stop a workload any time;
   - an attestation flag for confidential-computing hosts.
6. **GPU and AI.** First as a netshare (share an Ollama / inference
   endpoint, with per-user quotas and a queue), then as compute jobs.
7. **Across networks (federation).** One network offers resources to
   another without merging them:
   - **Treaties:** a signed agreement between the two networks' owners,
     naming what's offered and to which roles.
   - **Grants:** devices of network A get grants for specific shares in
     network B, and a tunnel only to the offering gateway.
   - **Isolation:** neither side learns the other's member list.
8. **Hardened hosts.** TPM-sealed keys on Linux, encrypted storage volumes
   for shared disk, autopanic presets for hosts, and host-side kill
   switches.

## Order

1. ✓ Netshare (shares with their own addresses, exits, hand-out configs,
   Android). The "exit for my own workloads only" mode is built here too,
   ready for compute.
2. ✓ Owners: user keys, user numbers, owner in device certificates,
   community exits as an explicit opt-in.
2a. ✓ Energy metering (RAPL/GPU/smart plugs/IPMI) and cost statements
   (both modes: without a coordinator, hosts gossip their statements).
2b. ✓ Exclusive resources: booking, priority, volunteer mode (cloud gaming
   via Sunshine/Moonlight over a netshare).
3. ✓ Offers & grants + quotas: the general "who may use what of mine" layer
   (both modes: without a coordinator, each device gossips its own offers
   and grants in its signed record). Bookings of exclusive resources still
   need a coordinator.
4. ◐ Zero-knowledge cloud (client-side keys, erasure coding, proofs,
   repair): done in the agent (`-zk-*`, and /zk/files on its socket) and
   the desktop app (Files). Its key belongs to the identity, which every
   device of the owner carries (pairing hands it over, a backup on a drive
   restores it); machine owners decide who stores how much. The web cloud
   is gone. Android still to come.
5. ✓ GPU/AI endpoint sharing (netshare + grants + quotas: a quick, useful
   win).
6. ✓ Compute sharing: rootless containers, no VMs (COMPUTE.md). Jobs with
   bring-your-own egress, and play sessions (cloud gaming with sound and
   controllers, desktop and Android players), verified on a real host.
7. ✓ Federation between networks: coordinators that list each other
   exchange what they grant each other ("network:<name>"); the other
   network's gateways and devices appear as "<network>/<name>", only
   where a grant connects them (testnet/run-federation.sh).
8. ✓ Fair-exchange accounting, and paying with prepaid credits: top up,
   usage draws down, empty means access stops (no debts). Built: credits
   per host (top-ups recorded by the host), charges from the upkeep
   statement with energy capped at the network's price ceiling, accepted
   by the guest's own device, grants stop at zero.
9. ◐ Host hardening (TPM), continuously alongside: key files sealed by
   the TPM on Linux (`-tpm`, on by default where usable).
8. ✓ Network profiles: verification, onion routing, address attestation,
   credits and price ceilings, and community alerts are network settings
   (set by the admin, or signed by the owner keys in decentralized mode),
   each on its own or through presets: "friends" (a private network of a
   few people: all of these off; lost-mode alerts go only to the owner's
   own devices) and "community" (strangers: all on). Certificates-only
   identity (8a) is not a setting: it's always on.
8a. ✓ Identity: certificates only. Login enrollment happens exactly once
    (on the main PC) and yields the owner identity; it's never used again,
    and Ratlines has no passwords at all. Further devices join by QR code
    from an existing one: each device makes its own key, which never
    leaves it, and the owner key signs its certificate. No key ever leaves
    a device as a file; only when the main PC is replaced does the owner
    key move, encrypted over that one pairing, and it's deleted on the old
    one. Changed since: every device of the owner carries the identity (it
    travels sealed when pairing), and recovery when everything's lost is a
    backup on a drive, optionally with a passphrase; guardians are gone. Lost devices: any
    device of the same owner can report a sibling lost (it's cut off at
    once); if two report each other, both are cut off and the owner key
    decides.
    Built: owner certificates (anchor → owner key → device), login
    enrollment once per login (refused right after sign-in otherwise),
    QR pairing (`ratlines-agent -pair` on the main device, `-join <code>`
    on the new one; the coordinator only sees the secret's hash);
    backups to a drive (`-backup`, `-restore-backup`).
8b. ◐ Onion routing in the mesh: three-hop circuits with layered
    encryption, chosen by latency among nearby peers; hidden services so
    client and server never learn each other's address; no exits to the
    internet (every relay is pure transit). Grants, quotas, credits and
    bookings work through anonymous credentials (blind-signed tokens), so
    servers check "authorized and paid" without learning who. Per
    service: onion for storage, chat, websites, jobs; direct for gaming
    and live AI. For those, a one-hop "near relay" close to the server
    hides its address at a few ms of extra latency. A host may run an exit
    on its play machine, shown as its own node, so a game's internet
    traffic takes no detour; it leaves through the host's own line, so
    it's the host's choice and risk. Addresses are attested: only servers
    may confirm a node's real address, at most two attesting servers per
    person (a network may set one), and an address counts when three
    different verified people confirm it (needs 9a).
    Built (coordinator mode): relays on every Linux agent, three-hop
    circuits with layered keys, hidden services with meeting relays and
    an end-to-end handshake, the one-hop near relay, local ports in and
    out (testnet/run-onion.sh); address attestation by servers of
    verified people (the attest capability; three people, at most
    attesters_per_person servers each), relays limited to attested ones.
    Anonymous tokens (RSA blind signatures) for guarded hidden services,
    issued by grants (quotas and credit counted), spent once per visit.
    Storage nodes as hidden services (the private cloud through onion
    circuits). Next: chat onto it.
9a. ✓ Verification and co-ownership: verifiers (people or groups the network
    trusts) check identities in person and sign "this owner key is a real,
    known person"; the network sees only who verified whom. Real names and
    addresses stay sealed with the verifier and are opened only with
    several keys together (the verifier and harmed co-owners). Co-owners
    of shared hardware see each other openly in a generated co-ownership
    agreement (in Germany a GbR), signed with their owner keys, so a
    co-owner who runs off with the hardware is a known person bound by a
    signed agreement. Required where the stakes are high (group
    purchases, hosting others' hardware); everything else stays
    pseudonymous. Comes before group purchases and prepaid credits.
    Built (coordinator mode): verifiers named by the admin, signed
    statements, records escrowed with K = K_v ⊕ K_c, generated GbR
    agreements signed with owner keys, openings by verifier plus a wronged
    co-owner, visible to the network; desktop app and web admin.
9b. ✓ Lost mode: the owner marks a device stolen (or an autopanic wipe
    happens); it wipes every network key but keeps a beacon key and the
    owner's public key, and reports whenever it's online, encrypted to the
    owner, to addresses the owner chose (plus a DNS fallback): public IP,
    local network, router MAC, Wi-Fi names in reach, users, uptime,
    changed hardware. Community alert: the owner sends "this device was
    stolen, do you recognise this place / network / IP?" to an audience
    they pick (co-owners, verifiers, certain people, the whole network);
    replies go privately to the owner, and the alert updates as new
    reports come in. Any owner of the device can raise one (for shared
    hardware any single co-owner: the thief may be one of them); every
    alert is signed and visible to the network. Its existence (a sticker,
    a login banner) is the deterrent.
    Built (coordinator mode): reporting by sibling devices, mutual reports
    settled by the owner key, the wipe and beacon (reports sealed to the
    owner key), autopanic into lost mode, community alerts with sealed
    replies (audience by the network's profile), the owner's own report
    addresses and the DNS fallback (sinks relay to the coordinator), the
    desktop and Android apps. Alerts by co-owners come with 9a.
10. ✓ Desktop app (Linux) with everything: sharing (offers, grants, compute),
    jobs, bookings, upkeep, and the play-session client; identity (adding
    devices by QR code, backups), the private cloud, autopanic.
11. Ship to Windows: the agent (Wintun/WireGuardNT, a WFP packet filter in
    place of iptables), an installer, the desktop app, and play sessions
    as a guest (a Windows player; Windows hosts later).

Each step is checked against the table above before it ships: what can a
curious host, a malicious guest, a thief and an eavesdropper each do?
