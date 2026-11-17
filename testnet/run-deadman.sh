#!/usr/bin/env bash
# Dead-man's switch and panic, with a coordinator (grace cut to 15s).
#
#   phone (mobile, 15s grace, quarantine)  goes silent -> quarantined;
#                                          comes back -> still out until an admin restores it
#   visitor (guest, 15s grace, hard_revoke) goes silent -> revoked for good
#   pc (desktop, no switch) runs -panic    -> revoked network-wide, keys wiped
#
# Requires: docker, the wireguard kernel module, a Go toolchain.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rldead
P=rldead
TOKEN=dead-token
NODES="srv pc phone visitor"

PASS=0
FAIL=0

cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo
    echo "--- diagnostics (failures above) ---"
    docker logs "$P-coord" 2>&1 | grep -iE "switch|warn|error" | tail -8 | sed 's/^/  [coord] /'
    for c in $NODES; do docker logs "$P-$c" 2>&1 | grep -v "msg=synced" | tail -4 | sed "s/^/  [$c] /"; done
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
ping4() { docker exec "$P-$1" ping -c 2 -W 3 "$2"; }
devs() { docker exec "$P-coord" curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/v1/admin/devices; }
field() { devs | jq -r --arg n "$1" ".[] | select(.name==\$n) | $2"; }
export P TOKEN
export -f devs field
# eventually <seconds> <cmd...>: retry until it succeeds
eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.79.0/24 "$NET" >/dev/null || exit 1

echo "=== identities and certificates ==="
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
declare -A WG SIG ROLE=([srv]=server [pc]=desktop [phone]=mobile [visitor]=guest) IP=([srv]=1 [pc]=2 [phone]=3 [visitor]=4)
for n in $NODES; do
  mkdir -p "$WORK/$n"
  WG[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${WG[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

cat > "$WORK/network.json" <<JSON
{
  "policy": {"roles": [
    {"name": "server",  "rules": [{"to": ["server","desktop","mobile"]}]},
    {"name": "desktop", "rules": [{"to": ["server","desktop","mobile"]}]},
    {"name": "mobile",  "rules": [{"to": ["server","desktop","mobile"]}], "heartbeat_grace": "15s", "timeout_action": "quarantine"},
    {"name": "guest",   "rules": [{"to": ["server"]}],                     "heartbeat_grace": "15s", "timeout_action": "hard_revoke"}
  ]},
  "devices": [
$(for n in $NODES; do echo "    {\"name\": \"$n\", \"public_key\": \"${WG[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"roles\": [\"${ROLE[$n]}\"]},"; done | sed '$ s/,$//')
  ]
}
JSON

echo "=== coordinator (watchdog every 2s) and nodes ==="
docker run -d --name "$P-coord" --network "$NET" -v "$WORK:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -token "$TOKEN" -trust-anchors "$OWNER" -watchdog-interval 2s >/dev/null || exit 1
sleep 1
for n in $NODES; do
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/$n:/state" "$IMAGE" ratlines-agent -name "$n" -state-dir /state \
    -coordinator "http://$P-coord:8080" -port 51820 -advertise "$P-$n:51820" -sync-interval 2s >/dev/null || exit 1
done
sleep 8

echo
echo "=== baseline ==="
check "pc -> phone"       yes ping4 pc 10.44.0.3
check "visitor -> srv"    yes ping4 visitor 10.44.0.1

echo
echo "=== phone and visitor go silent ==="
docker stop "$P-phone" "$P-visitor" >/dev/null
check "phone quarantined after its 15s grace"   yes eventually 30 bash -c "[ \"\$(field phone '.quarantine != null')\" = true ]"
check "visitor revoked after its 15s grace"     yes eventually 30 bash -c "[ \"\$(field visitor .revoked)\" = true ]"
check "phone is quarantined, not revoked"       yes bash -c "[ \"\$(field phone .revoked)\" != true ]"
check "pc dropped the quarantined phone"        yes eventually 10 bash -c "! docker exec $P-pc wg show rat0 peers | grep -q '${WG[phone]}'"
check "quarantine was written to the state file" yes bash -c "jq -e '.quarantined[] | select(.name==\"phone\")' '$WORK/network.json'"

echo
echo "=== phone comes back: still out until an admin decides ==="
docker start "$P-phone" >/dev/null
check "phone checks in again"         yes eventually 20 bash -c "[ \"\$(field phone .status)\" = online ]"
check "...but stays quarantined"      yes bash -c "[ \"\$(field phone '.quarantine != null')\" = true ]"
check "...and holds no peers"         yes eventually 10 bash -c "[ -z \"\$(docker exec $P-phone wg show rat0 peers)\" ]"
check "pc -X-> phone while quarantined" no ping4 pc 10.44.0.3

echo
echo "=== admin restores the phone ==="
check "restore"                       yes docker exec "$P-coord" curl -sf -X POST -H "Authorization: Bearer $TOKEN" -d "{\"public_key\":\"${WG[phone]}\"}" http://localhost:8080/v1/admin/restore
check "pc -> phone works again"       yes eventually 20 ping4 pc 10.44.0.3
check "revoked visitor can't be restored" no docker exec "$P-coord" curl -sf -X POST -H "Authorization: Bearer $TOKEN" -d "{\"public_key\":\"${WG[visitor]}\"}" http://localhost:8080/v1/admin/restore

echo
echo "=== pc panics ==="
check "pc runs -panic"                yes docker exec "$P-pc" ratlines-agent -state-dir /state -coordinator "http://$P-coord:8080" -panic
check "pc is revoked network-wide"    yes bash -c "[ \"\$(field pc .revoked)\" = true ]"
check "pc's private key is gone"      yes bash -c "[ ! -e '$WORK/pc/private.key' ] && [ ! -e '$WORK/pc/signing.key' ] && [ ! -e '$WORK/pc/device.cert' ]"
check "phone dropped pc"              yes eventually 10 bash -c "! docker exec $P-phone wg show rat0 peers | grep -q '${WG[pc]}'"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
