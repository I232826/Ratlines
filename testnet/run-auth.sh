#!/usr/bin/env bash
# Per-device login: a coordinator with trust anchors and NO shared token.
# Every node signs its requests with the key its owner-signed certificate
# binds. Checks that certified nodes mesh, and that a node with no
# certificate, or with one from an untrusted "owner", gets nothing.
#
# Requires: docker, the wireguard kernel module, a Go toolchain.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rlauth
P=rlauth
NODES="pc phone nocert rogue"

PASS=0
FAIL=0

cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo
    echo "--- node logs (failures above) ---"
    for c in $NODES; do
      echo "[$c]"; docker logs "$P-$c" 2>&1 | grep -v "msg=synced" | head -6 | sed 's/^/  /'
    done
  fi
  echo
  echo "--- cleaning up ---"
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check() {
  local desc="$1" expect="$2" out; shift 2
  if out=$("$@" 2>&1); then
    if [[ "$expect" == yes ]]; then ok "$desc"; else bad "$desc (expected failure, but it succeeded)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  else
    if [[ "$expect" == no ]]; then ok "$desc"; else bad "$desc (expected success, but it failed)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  fi
}
agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.78.0/24 "$NET" >/dev/null || exit 1

echo "=== owners and device identities ==="
mkdir -p "$WORK/owner" "$WORK/fakeowner"
OWNER=$(agent owner -gen-signing-key) || exit 1
agent fakeowner -gen-signing-key >/dev/null || exit 1
declare -A WG SIG
for n in $NODES; do
  mkdir -p "$WORK/$n"
  WG[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
done

echo "=== signing certificates (nocert gets none, rogue gets one from an untrusted owner) ==="
sign() { agent "$1" -sign-cert -for-name "$2" -for-key "${WG[$2]}" -for-signing-key "${SIG[$2]}" -for-roles "$3" > "$WORK/$2/device.cert"; }
sign owner     pc    desktop || exit 1
sign owner     phone mobile  || exit 1
sign fakeowner rogue owner   || exit 1

cat > "$WORK/network.json" <<JSON
{
  "policy": {"roles": [
    {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["admin"]},
    {"name": "desktop", "rules": [{"to": ["desktop","mobile"]}]},
    {"name": "mobile",  "rules": [{"to": ["desktop","mobile"]}]}
  ]},
  "devices": [
    {"name": "pc",     "public_key": "${WG[pc]}",     "mesh_ip": "10.44.0.1", "roles": ["desktop"]},
    {"name": "phone",  "public_key": "${WG[phone]}",  "mesh_ip": "10.44.0.2", "roles": ["mobile"]},
    {"name": "nocert", "public_key": "${WG[nocert]}", "mesh_ip": "10.44.0.3", "roles": ["mobile"]},
    {"name": "rogue",  "public_key": "${WG[rogue]}",  "mesh_ip": "10.44.0.4", "roles": ["owner"]}
  ]
}
JSON

echo "=== coordinator: trust anchors, no token ==="
docker run -d --name "$P-coord" --network "$NET" -v "$WORK/network.json:/network.json:ro" \
  "$IMAGE" ratlines-coord -addr :8080 -state /network.json -trust-anchors "$OWNER" >/dev/null || exit 1
sleep 1

for n in $NODES; do
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/$n:/state" "$IMAGE" ratlines-agent -name "$n" -state-dir /state \
    -coordinator "http://$P-coord:8080" -sync-interval 3s >/dev/null || exit 1
done
sleep 12

echo
echo "=== certified devices mesh with no shared token ==="
check "pc -> phone" yes docker exec "$P-pc" ping -c 3 -W 3 10.44.0.2
check "phone -> pc" yes docker exec "$P-phone" ping -c 3 -W 3 10.44.0.1

echo
echo "=== uncertified devices get nothing ==="
check "nocert was refused by the coordinator" yes bash -c "docker logs $P-nocert 2>&1 | grep -q '401 Unauthorized'"
check "nocert holds no peers"   yes bash -c "[ -z \"\$(docker exec $P-nocert wg show rat0 peers 2>/dev/null)\" ]"
check "rogue (cert from an untrusted owner) was refused" yes bash -c "docker logs $P-rogue 2>&1 | grep -q '401 Unauthorized'"
check "rogue holds no peers"    yes bash -c "[ -z \"\$(docker exec $P-rogue wg show rat0 peers 2>/dev/null)\" ]"
check "pc did not get a tunnel to rogue" yes bash -c "! docker exec $P-pc wg show rat0 endpoints | grep -q '${WG[rogue]}.*[0-9]'"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
