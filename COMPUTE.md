# Compute sharing and play sessions

Running other people's work on your hardware, without VMs: rootless
containers on the host's own kernel, for batch jobs and for cloud gaming
alike (SHARING.md, step 6). VMs cost too much power on the kind of
machines people pool.

## The sandbox

Every job and every play session is one rootless Podman container, run by
a dedicated unprivileged host account (`ratlines-guest`, with its own
subuid/subgid range), never by the host owner's account:

- separate user namespace (`--userns=auto`): root inside is nobody outside,
  and two guests never share IDs;
- `--cap-drop=all`, `no-new-privileges`, Podman's seccomp profile;
- read-only image, `/tmp` as tmpfs, one writable volume per guest owner and
  resource (`/data`: saves, game library, job output);
- cgroup limits: CPUs, memory, processes; I/O weight;
- no network of its own: none at all, or the namespace prepared for it
  (below);
- devices only when the offer says so: `/dev/dri` (GPU) for play sessions
  and GPU jobs, and the session's own input devices.

Honest limit: containers share the host's kernel. A kernel exploit is a way
out, so hosts keep their kernels updated, and decide whom they run jobs for
(offers and grants).

## Bring your own egress

A host's internet line never carries a guest's traffic. Before the job
starts, the agent makes an empty network namespace inside the sandbox
account's rootless user namespace and gives it exactly one interface: a
WireGuard interface created in the host's namespace and moved in. Its UDP
socket stays outside, so the tunnel runs over the mesh to **the guest's own
exit device** (a device the guest owns, or a community exit that granted
it). Only then does the container start, joining that namespace: the job
never runs a moment without its way out, or with any other. The
container's own user namespace is nested below, so it can't reconfigure
the interface.

    job ──wg (inside the container)──▶ mesh ──▶ guest's exit device ──▶ internet

The container has no other route. If the guest's exit is offline, the job
has no internet — it never falls back to the host's line. The guest's exit
accepts the job's key as a local, temporary handout for its exit share,
made by the guest's own agent when the job is submitted.

## Jobs

- A host offers compute (`kind: compute` offer: CPU, memory, GPU yes/no,
  max runtime) and grants it, like any share.
- The guest's agent submits: image, command, limits, and the job's egress
  config. Requests go to the host agent's mesh-facing API, signed by the
  guest's device and checked against the host's grants and quotas.
- Logs and output come back over the same API; `/data` persists per guest.
- Energy: the host's upkeep ledger books the job's share by its cgroup's
  CPU time.

## Play sessions (cloud gaming)

A booking of an exclusive resource (a gaming PC) starts the booker's play
container and the release stops it:

- **Picture:** a headless compositor in the container (gamescope) renders
  on the host GPU; GStreamer encodes it (VA-API H.264, as in Tunnelrat) and
  the access units stream over the mesh.
- **Input:** the agent creates the session's own uinput devices (pointer,
  keyboard, Xbox-style gamepad, as in Tunnelrat), tags them so the host's
  desktop ignores them, and hands them only to that container.
- **Clients:** the Ratlines Android app (Tunnelrat's cast decoder, touchpad
  and gamepad screens) and the desktop app (Tunnelrat's viewer).
- Everything per guest — their Steam, their saves — lives in their own
  volume; the host owner's desktop and accounts are never in reach.

## Build order

1. ✓ Job network: per-job WireGuard moved into a namespace; the guest's
   local job-exit handouts (`testnet/run-jobnet.sh`).
2. ✓ The sandbox runner (Podman), compute offers, the mesh-facing job API,
   `ratlines-agent -run` (`testnet/run-jobs.sh`, with a stand-in podman;
   real rootless Podman still to be tried on a real host).
3. Play sessions: session input devices, the streaming server, then the
   Android and desktop clients.
