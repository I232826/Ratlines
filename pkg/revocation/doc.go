// Package revocation implements signed revocation tombstones, the
// always-on-node fast-path for broadcasting them, and the panic-mode
// dead-man's-switch liveness heartbeat (with per-role configurable
// quarantine vs. hard-revoke on timeout). See ARCHITECTURE.md section 7.
package revocation
