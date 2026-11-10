#!/usr/bin/env bash
# Spin up a virtual Ratlines mesh in Docker and assert its behaviour.
#
# Each node is a container with CAP_NET_ADMIN running the real agent
# against real kernel WireGuard — no mocks, no simulated networking.
#
# Nodes: srv (server), pc (desktop), phone (mobile), visitor (guest).
# The policy lets server/desktop/mobile reach each other, and lets
# guests reach servers only.
#
# Requires: docker (usable by the current user), the wireguard kernel
# module, /dev/net/tun, and a Go toolchain on PATH.
#
# Set RATLINES_WORK to place scratch files somewhere other than the
# default temp dir — useful when the root filesystem is short on space.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"

NET=ratlines-test
IMAGE=ratlines-test:latest
TOKEN=test-token

PASS=0
FAIL=0

cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo
    echo "--- node logs (failures above) ---"
    for c in srv pc phone visitor; do
      echo "[$c]"
      docker logs "ratlines-$c" 2>&1 | head -8 | sed 's/^/  /'
      docker exec "ratlines-$c" wg show rat0 2>&1 | sed 's/^/  /'
    done
  fi
  echo
  echo "--- cleaning up ---"
  for c in coord srv pc phone visitor; do
    docker rm -f "ratlines-$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

# check <description> <expect:yes|no> <cmd...>
check() {
  local desc="$1" expect="$2" out; shift 2
  if out=$("$@" 2>&1); then
    if [[ "$expect" == yes ]]; then ok "$desc"; else bad "$desc (expected failure, but it succeeded)"; echo "$out" | tail -4 | sed 's/^/      /'; fi
  else
    if [[ "$expect" == no ]]; then ok "$desc"; else bad "$desc (expected success, but it failed)"; echo "$out" | tail -4 | sed 's/^/      /'; fi
  fi
}

echo "=== building binaries ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"

echo "=== building image ==="
# --network=host: buildkit's default build sandbox has no working DNS on
# some hosts, which breaks apk. The build needs no isolation here.
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1

echo "=== creating network ==="
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.77.0/24 "$NET" >/dev/null || exit 1

# Generate a real keypair per node via the agent's own -show-key path,
# exactly as a real device would on first start.
echo "=== generating device identities ==="
declare -A KEY
for n in srv pc phone visitor; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(docker run --rm -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -show-key -state-dir /state) || exit 1
  echo "  $n: ${KEY[$n]}"
done

echo "=== writing network state ==="
cat > "$WORK/network.json" <<JSON
{
  "policy": {
    "roles": [
      {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["storage_node","revoke","admin"], "channels": ["*"]},
      {"name": "server",  "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["storage_node"], "channels": ["*"]},
      {"name": "desktop", "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["storage_node"], "channels": ["*"]},
      {"name": "mobile",  "rules": [{"to": ["server","desktop","mobile"]}], "channels": ["*"]},
      {"name": "guest",   "rules": [{"to": ["server"]}]}
    ]
  },
  "devices": [
    {"name": "srv",     "public_key": "${KEY[srv]}",     "mesh_ip": "10.44.0.1", "endpoint": "ratlines-srv:51820",     "roles": ["server"]},
    {"name": "pc",      "public_key": "${KEY[pc]}",      "mesh_ip": "10.44.0.2", "endpoint": "ratlines-pc:51820",      "roles": ["desktop"]},
    {"name": "phone",   "public_key": "${KEY[phone]}",   "mesh_ip": "10.44.0.3", "endpoint": "ratlines-phone:51820",   "roles": ["mobile"]},
    {"name": "visitor", "public_key": "${KEY[visitor]}", "mesh_ip": "10.44.0.4", "endpoint": "ratlines-visitor:51820", "roles": ["guest"]}
  ]
}
JSON

echo "=== starting coordinator ==="
docker run -d --name ratlines-coord --network "$NET" \
  -v "$WORK/network.json:/network.json:ro" \
  "$IMAGE" ratlines-coord -addr :8080 -state /network.json -token "$TOKEN" >/dev/null || exit 1

for _ in $(seq 1 30); do
  docker run --rm --network "$NET" "$IMAGE" \
    curl -sf http://ratlines-coord:8080/healthz >/dev/null 2>&1 && break
  sleep 0.5
done

echo "=== starting nodes ==="
for n in srv pc phone visitor; do
  docker run -d --name "ratlines-$n" --network "$NET" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/$n:/state" \
    "$IMAGE" ratlines-agent \
      -name "$n" -state-dir /state -iface rat0 \
      -coordinator http://ratlines-coord:8080 -token "$TOKEN" \
      -port 51820 -advertise "ratlines-$n:51820" -sync-interval 5s >/dev/null || exit 1
done

echo "=== waiting for tunnels ==="
sleep 15

echo
echo "=== wg state ==="
for n in srv visitor; do
  echo "--- $n ---"
  docker exec "ratlines-$n" wg show rat0 2>&1 | sed 's/^/  /'
  docker exec "ratlines-$n" ip -brief addr show rat0 2>&1 | sed 's/^/  /'
done

echo
echo "=== connectivity: allowed paths should work ==="
ping4() { docker exec "ratlines-$1" ping -c 3 -W 3 "$2"; }
check "pc -> srv (desktop may reach server)"     yes ping4 pc      10.44.0.1
check "pc -> phone (desktop may reach mobile)"   yes ping4 pc      10.44.0.3
check "phone -> srv (mobile may reach server)"   yes ping4 phone   10.44.0.1
check "visitor -> srv (guest may reach server)"  yes ping4 visitor 10.44.0.1

echo
echo "=== isolation: denied paths must fail ==="
check "visitor -X-> pc (guest denied desktop)"   no  ping4 visitor 10.44.0.2
check "visitor -X-> phone (guest denied mobile)" no  ping4 visitor 10.44.0.3
# srv and visitor share a tunnel (the guest may reach the server), so only
# the packet filter on the guest stops the server from initiating to it.
check "srv -X-> visitor (filter: server may not initiate to guest)" no ping4 srv 10.44.0.4

echo
echo "=== key confinement: guest must not hold denied peers' keys ==="
GUEST_PEERS=$(docker exec ratlines-visitor wg show rat0 peers 2>/dev/null)
grep -q "${KEY[pc]}"    <<<"$GUEST_PEERS" && bad "guest holds the desktop's public key" || ok "guest never received the desktop's public key"
grep -q "${KEY[phone]}" <<<"$GUEST_PEERS" && bad "guest holds the phone's public key"   || ok "guest never received the phone's public key"
grep -q "${KEY[srv]}"   <<<"$GUEST_PEERS" && ok "guest holds the server's key (its one permitted peer)" || bad "guest is missing the server's key"

echo
echo "=== coordinator does not leak denied peers over the wire ==="
GUEST_VIEW=$(docker run --rm --network "$NET" "$IMAGE" \
  curl -sf -H "Authorization: Bearer $TOKEN" \
  "http://ratlines-coord:8080/v1/network?device=visitor")
grep -q "${KEY[pc]}" <<<"$GUEST_VIEW" && bad "coordinator sent the desktop's key to the guest" || ok "coordinator withheld the desktop's key from the guest"

echo
echo "=== revocation: revoked device is dropped from peers ==="
jq --arg k "${KEY[phone]}" '.revoked = [$k]' "$WORK/network.json" > "$WORK/n.tmp" && mv "$WORK/n.tmp" "$WORK/network.json"
docker restart ratlines-coord >/dev/null
sleep 12
docker exec ratlines-pc wg show rat0 peers 2>/dev/null | grep -q "${KEY[phone]}" \
  && bad "desktop still holds the revoked phone as a peer" \
  || ok "desktop dropped the revoked phone"
check "pc -X-> phone after revocation" no ping4 pc 10.44.0.3

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
