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
| **You as a host** | Guests can't get in beyond what you shared, can't reach your LAN or your other devices, can't use up your machine, can't make you liable for their traffic | Netshare's drop-everything-else gateway; sandboxed workloads (rootless containers / microVMs) with CPU, RAM, disk and bandwidth limits; no internet egress unless you opt in to being an exit; one switch to stop everything |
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
4. **A cloud that knows nothing.** Today's `ratlines-cloud` keeps a master
   key on the cloud server, so the operator could read files. Next:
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
   - networking only through netshare (no host LAN, no egress unless the
     host allows it);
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

1. Netshare (shares with their own addresses, exits, hand-out configs,
   Android).
2. Offers & grants + quotas: the general "who may use what of mine" layer.
3. Zero-knowledge cloud (client-side keys, erasure coding, proofs,
   repair).
4. GPU/AI endpoint sharing (netshare + grants + quotas: a quick, useful
   win).
5. Compute sharing (sandboxed, metered).
6. Federation between networks.
7. Fair-exchange accounting.
8. Host hardening (TPM), continuously alongside.

Each step is checked against the table above before it ships: what can a
curious host, a malicious guest, a thief and an eavesdropper each do?
