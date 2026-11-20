#!/usr/bin/env bash
# Federation (SHARING.md 7): two networks, alpha and beta, each with its
# own coordinator, owner and mesh range. alpha's gateway offers a NAS on
# its LAN and grants it to "network:beta"; beta's user reaches it, alpha's
# own user (no grant) doesn't, and beta sees nothing else of alpha.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rlfed
LAN=rlfed-lan
P=rlfed
TOKEN=alpha-beta-shared-secret-0123456789

PASS=0
FAIL=0
cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo; echo "--- diagnostics ---"
    for c in alpha-coord beta-coord a-gw b-user; do docker logs "$P-$c" 2>&1 | grep -iE "fed|warn|error|netshare" | tail -4 | sed "s/^/  [$c] /"; done
  fi
  echo; echo "--- cleaning up ---"
  for c in alpha-coord beta-coord a-gw a-user a-other b-user nas; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" "$IMAGE" sh -c 'rm -rf /w/*' >/dev/null 2>&1 || true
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
eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
for b in ratlines-agent ratlines-coord; do
  ( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/$b" ./cmd/$b ) || exit 1
done
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.84.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 192.168.84.0/24 "$LAN" >/dev/null || exit 1

# network <name> <mesh prefix> <device:ip>...: an owner, certificates, state
network() {
  local net="$1" prefix="$2"; shift 2
  mkdir -p "$WORK/$net"
  local anchor; anchor=$(agent "$net" -gen-signing-key) || exit 1
  local devs=""
  for spec in "$@"; do
    local n="${spec%%:*}" ip="${spec##*:}"
    mkdir -p "$WORK/$n"
    local k s; k=$(agent "$n" -show-key) || exit 1; s=$(agent "$n" -gen-signing-key) || exit 1
    agent "$net" -sign-cert -for-name "$n" -for-key "$k" -for-signing-key "$s" -for-roles member -for-owner "login:$n" -for-owner-name "$n" > "$WORK/$n/device.cert" || exit 1
    devs="$devs{\"name\": \"$n\", \"public_key\": \"$k\", \"mesh_ip\": \"$prefix.$ip\", \"roles\": [\"member\"]},"
  done
  echo "{\"policy\": {\"roles\": [{\"name\": \"member\"}]}, \"devices\": [${devs%,}]}" > "$WORK/$net/network.json"
  echo "$anchor" > "$WORK/$net/anchor"
}
network alpha 10.44.0 a-gw:1 a-user:2 a-other:3
network beta 10.46.0 b-user:1
echo "{\"name\": \"alpha\", \"peers\": [{\"name\": \"beta\", \"url\": \"http://$P-beta-coord:8080\", \"token\": \"$TOKEN\"}]}" > "$WORK/alpha/fed.json"
echo "{\"name\": \"beta\", \"peers\": [{\"name\": \"alpha\", \"url\": \"http://$P-alpha-coord:8080\", \"token\": \"$TOKEN\"}]}" > "$WORK/beta/fed.json"
for net in alpha beta; do
  docker run -d --name "$P-$net-coord" --network "$NET" -v "$WORK/$net:/work" "$IMAGE" \
    ratlines-coord -addr :8080 -state /work/network.json -token t -trust-anchors "$(cat "$WORK/$net/anchor")" -federation /work/fed.json >/dev/null || exit 1
done
docker run -d --name "$P-nas" --network "$LAN" --ip 192.168.84.20 alpine:3.20 sh -c \
  'while true; do echo "NAS-OF-ALPHA" | nc -l -p 80; done' >/dev/null || exit 1
sleep 1
start() { # start <node> <network> [docker args...]
  local n="$1" net="$2"; shift 2
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$n:/state" "$@" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -coordinator "http://$P-$net-coord:8080" -port 51820 \
      -advertise "$P-$n:51820" -sync-interval 3s -relay=false >/dev/null || exit 1
}
start a-gw alpha --sysctl net.ipv4.ip_forward=1
docker network connect "$LAN" "$P-a-gw"
start a-user alpha
start a-other alpha
start b-user beta
cli() { docker exec "$P-$1" ratlines-agent -state-dir /state "${@:2}"; }
reach() { docker exec "$P-$1" sh -c 'nc -w 3 10.45.84.80 80 < /dev/null' | grep -q NAS-OF-ALPHA; }
beta_sees() { docker exec "$P-b-user" curl -s --unix-socket /state/agent.sock http://agent/devices | jq -r '.[].name' | sort | tr '\n' ' '; }
export P; export -f beta_sees

echo
echo "=== alpha's gateway offers its NAS to beta ==="
sleep 5
check "a-gw offers the NAS" yes cli a-gw -add-offer '{"name":"nas","kind":"port","target":"192.168.84.20","ports":["80/tcp"],"address":"10.45.84.80"}'
check "nobody reaches it before a grant" no reach b-user
OUT=$(cli a-gw -grant nas -to network:beta); GID=$(echo "$OUT" | awk '{print $3}')
check "a-gw grants it to the network beta" yes bash -c "[ -n '$GID' ]"
check "the coordinators exchange what they share" yes eventually 40 bash -c "docker exec $P-beta-coord curl -sf -H 'Authorization: Bearer $TOKEN' http://$P-alpha-coord:8080/v1/federation/export | jq -e '.grants | length == 1'"
check "a stranger without the token gets nothing" no docker exec "$P-beta-coord" curl -sf http://$P-alpha-coord:8080/v1/federation/export
check "beta's user reaches alpha's NAS" yes eventually 60 reach b-user
check "alpha's own user doesn't (no grant)" no reach a-user
check "beta sees only alpha's gateway, nothing else of alpha" yes bash -c "[ \"\$(beta_sees)\" = 'alpha/a-gw b-user ' ]"
check "a-gw's own LAN is all beta reaches" no docker exec "$P-b-user" sh -c "nc -w 3 -z 10.44.0.2 22 || ping -c1 -W2 10.44.0.3"
check "revoking the grant ends it" yes cli a-gw -revoke-grant "$GID"
check "beta's user is out" yes eventually 60 bash -c "! docker exec $P-b-user sh -c 'nc -w 3 10.45.84.80 80 < /dev/null' | grep -q NAS-OF-ALPHA"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
