# Ratlines

A WireGuard-based network platform connecting servers, phones, and PCs
into one mesh — designed to keep working even if individual nodes die.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design: mesh
networking, identity/enrollment, the coordination layer, the
role/permission model, messaging, storage, and the threat model.

## Status

Early. A Linux node can join a mesh, receive a role-scoped view of its
peers, and pass traffic — verified end-to-end against real kernel
WireGuard (see `testnet/`). The decentralized coordination layer
(libp2p + CRDT), OIDC enrollment, messaging, and storage are designed
but not built.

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
| `pkg/p2p`, `pkg/store`, `pkg/revocation` | Placeholders for the decentralized layer |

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

Serve network state to other nodes:

```
ratlines-coord -addr :8080 -state ./network.json -token SECRET
```

The coordinator sends each node only the peers its roles permit it to
see, so a compromised node cannot enumerate the rest of the mesh.

## Testing

Unit tests need no privileges:

```
go test ./...
```

`testnet/run.sh` spins up four containers — a server, a desktop, a
phone, and a guest — each running the real agent against real kernel
WireGuard, then asserts that permitted paths carry traffic, that denied
paths do not, that a guest never receives keys for peers it may not
reach, and that revoking a device drops it from its peers' tunnels.

```
./testnet/run.sh
```

It requires Docker usable by the current user, the `wireguard` kernel
module, and `/dev/net/tun`. Set `RATLINES_WORK` to place scratch files
off the root filesystem if space is tight.

## Known gaps

- **Role directionality is not enforced on live traffic.** A WireGuard
  tunnel needs both ends to hold the other's key, so peers are resolved
  by symmetric closure: a tunnel exists if *either* side may reach the
  other. Pairs with no grant in either direction are cryptographically
  isolated, but within an established tunnel traffic flows both ways.
  Enforcing direction needs a packet filter on the mesh interface.
- **Coordinator auth is a shared bearer token**, which cannot tell one
  device from another. It stands in for the per-device certificates
  issued at enrollment. Not production auth.
- **Revocation is coordinator-mediated**, not the signed-tombstone
  gossip described in ARCHITECTURE.md §7.
