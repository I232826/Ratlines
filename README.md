# Ratlines

A WireGuard-based network platform connecting servers, phones, and PCs
into one mesh — designed to keep working even if individual nodes die.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design: mesh
networking, identity/enrollment, the decentralized coordination layer,
the role/permission model, messaging, storage, and the threat model.

## Status

Early design/scaffolding stage — no working code yet.

## Layout

- `cmd/ratlines-agent` — the node daemon (server/desktop/mobile core).
- `cmd/ratlines-enroll` — the OIDC enrollment server.
- `pkg/mesh` — WireGuard interface management.
- `pkg/p2p` — libp2p host: peer discovery, pubsub, NAT traversal.
- `pkg/store` — CRDT-replicated state layer.
- `pkg/roles` — role/capability/ACL model.
- `pkg/identity` — keypair generation, cert issuance/verification, OIDC.
- `pkg/revocation` — revocation tombstones, panic-mode heartbeats.
