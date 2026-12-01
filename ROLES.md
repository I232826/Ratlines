# Ratlines — Role Configurator Reference

Roles are the access-control model: named bundles of reachability rules,
capability flags, and channel permissions. A device's effective
permissions are the **union** of all roles it holds (additive, like
Discord). Custom roles use the same switches as built-in ones.

## Role switches

Every role — built-in or custom — is a combination of these switches:

### Reachability rules

| Switch | Type | Description |
|--------|------|-------------|
| `rules[].to` | `[]string` | List of role names this role can reach. A device holding this role can open connections to any device holding one of the listed roles. Use `"*"` to reach everything. |

Reachability is **directional in policy, symmetric in tunnels**: if role
A can reach role B, a WireGuard tunnel exists between them (both ends
need the other's key). The packet filter enforces the original direction
— B can't initiate traffic to A unless B's roles also grant reaching A.

### Capabilities

| Switch | Type | Default | Description |
|--------|------|---------|-------------|
| `storage_node` | bool | `false` | This device can hold erasure-coded file shards. Requires sufficient disk, battery, and uptime — disabled for `mobile` by default. |
| `revoke` | bool | `false` | This device can sign revocation tombstones to kick compromised peers off the network. |
| `admin` | bool | `false` | This device can manage roles, assign devices, and perform all administrative operations. Implies `revoke`. |
| `chat_post` | bool | `false` | This device can post messages in chat rooms it can read. |
| `chat_manage` | bool | `false` | This device can create rooms and delete messages and rooms (where the room's `manage` list allows). |

Capabilities are expressed as a list of strings on the role definition.
A device has a capability if **any** of its roles grants it.

### Channel permissions

| Switch | Type | Description |
|--------|------|-------------|
| `channels` | `[]string` | Names of messaging channels this role can read and post in. Use `"*"` for all channels. Omit or leave empty to deny all channels. |

A device can access a channel if **any** of its roles lists it (or `"*"`).

Each chat room can narrow this further with its own `read`, `post` and
`manage` role lists (set by an admin; empty = no extra restriction):

| Action | Needs |
|--------|-------|
| See and read a room | the channel (`channels`), and the room's `read` list allows one of the device's roles |
| Post | read access, `chat_post`, and the room's `post` list |
| Delete messages or the room | `chat_manage`, and the room's `manage` list |
| Create rooms | `chat_manage` |
| Edit room permissions | `admin` |

A device always posts under its own name. Rooms a device can't read are
hidden from it entirely, so their names don't leak. These rules are
enforced by the coordinator for devices that log in with their
certificate (signed requests); the admin token can do everything.

### Certificate settings (per-device, not per-role)

These are configured at enrollment time, not on the role:

| Setting | Description |
|---------|-------------|
| `cert_expiry` | How long the certificate is valid. `0` = no expiry. Owner re-signs to renew. |

### Dead-man's switch (per role)

| Switch | Type | Default | Description |
|--------|------|---------|-------------|
| `heartbeat_grace` | duration string, e.g. `"15m"`, `"168h"` | off | How long a device may go without checking in before action is taken. Minimum `10s`. Devices check in on every sync. |
| `timeout_action` | `"quarantine"` or `"hard_revoke"` | `"quarantine"` | What happens when the grace period expires. **Quarantine** cuts the device off but an admin can restore it. **Hard revoke** is permanent — the device must fully re-enroll. |

A device holding several roles gets the **strictest**: the shortest
grace, and hard revoke if any of those roles says so. The clock starts
at the device's first check-in.

A quarantined device that comes back online **stays quarantined** — a
stolen phone reconnecting is exactly the case this exists for. It can
still check in (so you can see it's back) but gets no peers and no chat
until an admin restores it: the Restore button on the Nodes page, or
`ratlines-agent -restore NAME`.

With a coordinator, the coordinator watches. Without one, every device
whose roles grant `revoke` or `admin` watches, and only judges others
after it has itself been hearing gossip without a gap for longer than
the grace (so a laptop waking from sleep doesn't quarantine everyone).

**Panic:** `ratlines-agent -panic` on a device revokes it network-wide
and destroys its keys, certificate and chat history. It works with or
without a coordinator and needs no admin rights — any device can always
revoke itself.

### Autopanic (per role)

The dead-man's switch is the network acting on a device that went
silent. Autopanic is the **device acting on itself** when it looks lost,
seized or tampered with. Admins set it per role (web admin → Roles →
Autopanic, or `PUT /v1/admin/policy`), and every device enforces it on
itself. That still works when it's cut off and can't be told anything.

```json
"autopanic": {
  "preset": "phone",
  "unseen":    {"after": "10h", "action": "quarantine", "wipe_after": "24h"},
  "sim_change": {"action": "panic", "countdown": "10m"},
  "untrusted": {"after": "3d", "action": "wipe"},
  "trusted_devices": ["home-server"], "trusted_wifi": ["Burrow"]
}
```

| Trigger | Fires when | Platforms |
|---|---|---|
| `unseen` | no fresh contact with the network for `after`: no peer has sent anything (keepalives every 25 s), and no coordinator sync or gossip has worked | all |
| `moved` | away from home for `after`: the router it's behind isn't one of home's (the routers it's been reached behind, kept in `home.json`), and no peer has reached it either | Linux |
| `untrusted` | none of `trusted_devices` seen directly (not relayed), and not on one of `trusted_wifi`, for `after` | all (Wi-Fi via NetworkManager on Linux) |
| `no_unlock` | the phone hasn't been unlocked for `after` | Android |
| `sim_change` | the SIM was removed, or one from another carrier inserted | Android |
| `failed_unlocks` | `count` wrong PINs in a row (the app needs its device-admin "watch login" permission) | Android |

| Action | Does |
|---|---|
| `warn` | notifies only |
| `quarantine` | the device quarantines itself (an admin can restore it); with `wipe_after`, it destroys its keys that long later unless restored |
| `wipe` | destroys the device's keys locally; for a device that can't reach the network to tell it |
| `panic` | revokes the device everywhere, then wipes; if the network can't be reached, it wipes anyway |
| `off` | disables a trigger the preset would set |

`countdown` warns first. Unlocking the phone (or "It's me" in the app,
or `ratlines-agent -autopanic-cancel`) stops it. Presets fill in
whatever a role leaves unset:

| Preset | Settings |
|---|---|
| `phone` | unseen 10 h → quarantine, wipe after 24 h; not unlocked 72 h → quarantine (15 min countdown), wipe after 24 h; SIM swap → panic (10 min countdown); 10 failed unlocks → panic |
| `laptop` | unseen 48 h → quarantine, wipe after 72 h |
| `desktop` | unseen 72 h → quarantine |
| `server` | moved 30 min → wipe; unseen 7 days → quarantine. A server only leaves home when it's carried off, so it wipes itself only then: its home router out of sight and no peer reaching it, both for 30 min. Being alone at home (its owner's devices off for the night, a router restarting) is not a reason. |

A device holding several roles gets the strictest setting per trigger.
A trigger fires once, and re-arms when its condition clears. A restore by
an admin ends the episode: no wipe, and no immediate re-quarantine.
`ratlines-agent -autopanic` shows a device's settings and countdowns. On
Android, autopanic runs while the app is connected.

---

## Prebuilt roles

### `owner`

Full control. Every switch maxed out.

```json
{
  "name": "owner",
  "rules": [{"to": ["*"]}],
  "capabilities": ["storage_node", "revoke", "admin", "chat_post", "chat_manage"],
  "channels": ["*"]
}
```

| Switch | Value |
|--------|-------|
| Reachability | `*` (all roles) |
| `storage_node` | yes |
| `revoke` | yes |
| `admin` | yes |
| Channels | `*` (all) |
| Heartbeat grace | `168h` (7 days) — owners are trusted devices |
| Timeout action | quarantine |

---

### `server`

Always-on infrastructure. Can reach the main mesh but not guests.
Holds storage shards.

```json
{
  "name": "server",
  "rules": [{"to": ["server", "desktop", "mobile"]}],
  "capabilities": ["storage_node", "chat_post"],
  "channels": ["*"]
}
```

| Switch | Value |
|--------|-------|
| Reachability | `server`, `desktop`, `mobile` |
| `storage_node` | yes |
| `revoke` | no |
| `admin` | no |
| Channels | `*` (all) |
| Heartbeat grace | `15m` — downtime is suspicious |
| Timeout action | quarantine |

---

### `desktop`

A trusted personal device. Same reach as server, holds storage.

```json
{
  "name": "desktop",
  "rules": [{"to": ["server", "desktop", "mobile"]}],
  "capabilities": ["storage_node", "chat_post"],
  "channels": ["*"]
}
```

| Switch | Value |
|--------|-------|
| Reachability | `server`, `desktop`, `mobile` |
| `storage_node` | yes |
| `revoke` | no |
| `admin` | no |
| Channels | `*` (all) |
| Heartbeat grace | `72h` (3 days) |
| Timeout action | quarantine |

---

### `mobile`

Phones and tablets. Full mesh access but **never holds storage** — phones
have limited disk, battery, and flaky connectivity.

```json
{
  "name": "mobile",
  "rules": [{"to": ["server", "desktop", "mobile"]}],
  "capabilities": ["chat_post"],
  "channels": ["*"]
}
```

| Switch | Value |
|--------|-------|
| Reachability | `server`, `desktop`, `mobile` |
| `storage_node` | **no** |
| `revoke` | no |
| `admin` | no |
| Channels | `*` (all) |
| Heartbeat grace | `168h` (7 days) — phones lose signal legitimately |
| Timeout action | quarantine |

---

### `guest`

Isolated access. Can only reach servers — no lateral movement to desktops,
phones, or other guests. No storage, no channels, no admin.

```json
{
  "name": "guest",
  "rules": [{"to": ["server"]}]
}
```

| Switch | Value |
|--------|-------|
| Reachability | `server` only |
| `storage_node` | no |
| `revoke` | no |
| `admin` | no |
| Channels | none |
| Heartbeat grace | `24h` — guest access is temporary |
| Timeout action | hard_revoke |

---

## Creating a custom role

A custom role uses the same switches. Example — a "contractor" role that
can reach servers and desktops, see the `#general` channel, but has no
storage or admin:

```json
{
  "name": "contractor",
  "rules": [{"to": ["server", "desktop"]}],
  "channels": ["general"]
}
```

Roles are defined in the **policy** section of the network config. They
are local config on every node, never gossiped — the policy decides who
may reach whom, and accepting it from the network would let a peer
weaken security.

A device can hold multiple roles. Permissions are additive: a device
with both `guest` and `contractor` gets the union of both — it can reach
`server` (from guest) and `desktop` (from contractor).

## Role assignment

Roles are bound to a device in its **certificate** at enrollment time.
An owner signs a cert specifying which roles the device holds. To change
roles, the owner signs a new cert. The device cannot self-assign roles
— that would be decided by the network, not by the device.
