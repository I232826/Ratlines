#!/usr/bin/env bash
# A small, long-running Ratlines network in Docker for working on the
# desktop app: coordinator, two machines offering storage for the private
# cloud, a server, a phone, and "laptop" — the device the app on this
# machine controls. laptop's control socket is mounted onto this machine and
# handed to your user, so `ratlines-app` can talk to it.
#
#   testnet/dev-desktop.sh up     start (prints how to run the app)
#   testnet/dev-desktop.sh down   stop and remove everything
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEV="${RATLINES_DEV_DIR:-$HOME/.cache/ratlines-dev}"
IMAGE=ratlines-test:latest
NET=rldev
P=rldev
NODES="laptop srv phone store1 store2"

down() {
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -d "$DEV" ] && docker run --rm -v "$DEV:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$DEV"
}

if [ "${1:-}" = "down" ]; then down; echo "dev network removed"; exit 0; fi
[ "${1:-}" = "up" ] || { echo "usage: $0 up|down"; exit 2; }
down
mkdir -p "$DEV/ctx/bin" "$DEV/run"

echo "=== building"
for b in ratlines-agent ratlines-coord; do
  ( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$DEV/ctx/bin/$b" ./cmd/$b ) || exit 1
done
# Podman can't run inside these containers: srv gets the test stand-in, so
# containers and rali ssh can be tried (no isolation: dev only).
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$DEV/ctx/fakepodman" ./testnet/fakepodman ) || exit 1
cp "$REPO_ROOT/testnet/fake-podman" "$DEV/ctx/fake-podman"
cp "$REPO_ROOT/testnet/Dockerfile" "$DEV/ctx/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$DEV/ctx" >/dev/null || exit 1
docker network create --subnet 172.31.90.0/24 "$NET" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$DEV/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }

echo "=== identities"
declare -A KEY SIG ROLE=([laptop]=owner [srv]=server [phone]=mobile [store1]=server [store2]=server) \
  IP=([laptop]=2 [srv]=1 [phone]=3 [store1]=11 [store2]=12)
# The owner key outlives the dev network (down/up), so devices enrolled by
# hand elsewhere (a test host) keep valid certificates.
mkdir -p "$HOME/.cache/ratlines-dev-owner"
ln -sfn "$HOME/.cache/ratlines-dev-owner" "$DEV/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$DEV/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  # The laptop and phone are rafe's; srv and the storage machines are mara's.
  owned=(); case "$n" in laptop|phone) owned=(-for-owner login:rafe -for-owner-name rafe);; srv|store1|store2) owned=(-for-owner login:mara -for-owner-name mara);; esac
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" "${owned[@]}" > "$DEV/$n/device.cert" || exit 1
done
# The laptop is rafe's main device: it holds the owner identity (add
# devices by QR code, choose guardians).
RAFEKEY=$(agent laptop -gen-owner-key) || exit 1
agent owner -sign-owner-cert -for-key "$RAFEKEY" -for-owner login:rafe -for-owner-name rafe \
  -for-roles owner,server,desktop,mobile > "$DEV/laptop/owner.cert" || exit 1

cat > "$DEV/network.json" <<JSON
{"policy": {"roles": [
  {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["admin","revoke","chat_post","chat_manage","storage_node"], "channels": ["*"], "heartbeat_grace": "168h0m0s"},
  {"name": "server",  "rules": [{"to": ["server","desktop","mobile","owner"]}], "capabilities": ["storage_node","chat_post"], "channels": ["*"], "heartbeat_grace": "15m0s"},
  {"name": "desktop", "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["chat_post"], "channels": ["*"], "heartbeat_grace": "72h0m0s"},
  {"name": "mobile",  "rules": [{"to": ["server","desktop","mobile","owner"]}], "capabilities": ["chat_post"], "channels": ["*"], "heartbeat_grace": "168h0m0s"},
  {"name": "guest",   "rules": [{"to": ["server"]}], "heartbeat_grace": "24h0m0s", "timeout_action": "hard_revoke"}
 ],
 "netshares": [
  {"name": "out",       "via": "srv", "kind": "exit", "for": ["mobile", "owner"]}
 ]},
 "devices": [
$(for n in $NODES; do echo "  {\"name\": \"$n\", \"public_key\": \"${KEY[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"roles\": [\"${ROLE[$n]}\"]},"; done | sed '$ s/,$//')
 ]}
JSON

echo "=== coordinator"
# Also on 127.0.0.1:8094, for the Android app over USB (adb reverse tcp:8094 tcp:8094).
docker run -d --name "$P-coord" --network "$NET" -p 127.0.0.1:8094:8080 -v "$DEV:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -token dev-admin-token -trust-anchors "$OWNER" >/dev/null || exit 1
sleep 1

start() { # start <node> [extra docker args...] -- [extra agent args...]
  local n="$1"; shift
  local dargs=() aargs=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do dargs+=("$1"); shift; done
  [ "${1:-}" = "--" ] && shift
  aargs=("$@")
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$DEV/$n:/state" "${dargs[@]}" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
      -advertise "$P-$n:51820" -sync-interval 3s "${aargs[@]}" >/dev/null || exit 1
}

echo "=== nodes"
# The laptop is where the desktop app (and its player) runs; it may be the
# exit for its own jobs and play sessions.
start laptop --sysctl net.ipv4.ip_forward=1 -v "$DEV/run:/run/ratlines" -- -control-socket /run/ratlines/agent.sock -control-owner "$(id -u)" -allow-exit \
  -zk-k 1 -zk-m 1 -sandbox-user ratlines-guest
mkdir -p "$DEV/srv"
# srv measures its upkeep (a stand-in meter: always 150 W at the wall).
echo '{"price_per_kwh":0.38,"meter":{"kind":"command","command":["echo","150"]},"wear":{"price":600,"years":4},"split":"even"}' > "$DEV/srv/energy.json"
start srv --sysctl net.ipv4.ip_forward=1 --privileged -v "$DEV/ctx/fake-podman:/usr/local/lib/fake-podman.sh:ro" -- \
  -allow-exit -energy /state/energy.json -sandbox-user ratlines-guest -sandbox-podman /usr/local/bin/fake-podman
docker exec "$P-srv" adduser -D ratlines-guest 2>/dev/null
docker cp "$DEV/ctx/fakepodman" "$P-srv:/usr/local/bin/fake-podman" >/dev/null
docker exec "$P-srv" sh -c "chown root:root /usr/local/bin/fake-podman && chmod 4755 /usr/local/bin/fake-podman"
start phone
start store1
start store2

echo "=== a little life: chat, and storage for rafe's private cloud"
sleep 6
docker exec "$P-phone" ratlines-agent -state-dir /state -chat post ask-the-network "anyone know why the NAS fan is so loud?" >/dev/null
docker exec "$P-srv" ratlines-agent -state-dir /state -chat post ask-the-network "it's the weekly scrub, done by 3" >/dev/null
for n in store1 store2; do
  docker exec "$P-$n" curl -sf --unix-socket /state/agent.sock -X PUT -H "Content-Type: application/json" \
    --data '{"gb":20,"per_person_gb":5,"for":["*"]}' http://agent/offers/storage >/dev/null || echo "  $n: storage offer failed"
done

cat <<EOF

Dev network is up.
  Run the app:   RATLINES_SOCKET=$DEV/run/agent.sock desktop/ratlines-app
  Android app:   adb reverse tcp:8094 tcp:8094, coordinator http://127.0.0.1:8094
                 (admin token dev-admin-token; owner key in $DEV/owner)
  Stop:          testnet/dev-desktop.sh down
EOF
