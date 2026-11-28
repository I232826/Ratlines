#!/usr/bin/env bash
# Autopanic, end to end, with real agents (coordinator mode), on short
# timers so it runs in a few minutes:
#
#   - a server unplugged from the network wipes its own keys and stops;
#   - a laptop that loses sight of its trusted "home" device quarantines
#     itself (the coordinator records it); an admin restores it before
#     its wipe_after, so it keeps its keys;
#   - a countdown is stopped with -autopanic-cancel.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-ap
IMAGE=ratlines-test:latest
P=ratlines-ap
NODES="owner srv home lappy desk"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
eventually() { # eventually <desc> <seconds> <cmd...>
  local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then ok "$desc"; return 0; fi
    sleep 1
  done
  bad "$desc"; return 1
}
never() { # never <desc> <seconds> <cmd...>: cmd must not succeed for that long
  local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then bad "$desc"; return 1; fi
    sleep 1
  done
  ok "$desc"
}

echo "=== building ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.83.0/24 "$NET" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([owner]=1 [srv]=2 [home]=3 [lappy]=4 [desk]=5) ROLE=([owner]=owner [srv]=server [home]=desktop [lappy]=laptop [desk]=desktop)
mkdir -p "$WORK/ownerkey"
OWNER=$(agent ownerkey -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent ownerkey -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

# Short timers for the test. desktop: a countdown on "unseen" (to cancel).
cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [
  {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["admin","revoke"]},
  {"name": "server",  "rules": [{"to": ["*"]}], "autopanic": {"unseen": {"after": "30s", "action": "wipe"}}},
  {"name": "desktop", "rules": [{"to": ["*"]}], "autopanic": {"unseen": {"after": "20s", "action": "panic", "countdown": "1m"}}},
  {"name": "laptop",  "rules": [{"to": ["*"]}], "autopanic": {
     "untrusted": {"after": "20s", "action": "quarantine", "wipe_after": "50s"}, "trusted_devices": ["home"]}}
 ]},
 "devices": [
$(for n in $NODES; do echo "  {\"name\": \"$n\", \"public_key\": \"${KEY[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"roles\": [\"${ROLE[$n]}\"]},"; done | sed '$ s/,$//')
 ]}
JSON

docker run -d --name "$P-coord" --network "$NET" -v "$WORK:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -token test-token -trust-anchors "$OWNER" >/dev/null || exit 1
sleep 1
start() {
  docker run -d --name "$P-$1" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$1:/state" "$IMAGE" \
    ratlines-agent -name "$1" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
      -advertise "$P-$1:51820" -sync-interval 3s -relay=false >/dev/null
}
for n in $NODES; do start "$n" || exit 1; done

coord() { docker exec "$P-owner" sh -c "curl -s -H 'Authorization: Bearer test-token' $*"; }
quarantined() { coord "http://$P-coord:8080/v1/admin/network" | jq -e --arg k "${KEY[$1]}" '.quarantined // [] | map(.public_key) | index($k) != null'; }
keys_gone() { [ ! -e "$WORK/$1/private.key" ] && [ ! -e "$WORK/$1/signing.key" ]; }
stopped() { [ "$(docker inspect -f '{{.State.Running}}' "$P-$1")" = false ]; }
ap() { docker exec "$P-$1" ratlines-agent -state-dir /state -autopanic; }
pending() { ap "$1" | jq -e '.pending | length > 0'; }

echo
echo "=== everyone up ==="
eventually "owner reaches srv"   60 docker exec "$P-owner" ping -c 1 -W 2 10.44.0.2
eventually "lappy reaches home"  30 docker exec "$P-lappy" ping -c 1 -W 2 10.44.0.3
srv_settings() { ap srv | jq -e '.settings.unseen.action == "wipe"'; }
eventually "srv knows its autopanic settings" 20 srv_settings
ap lappy | jq -e '.settings.no_unlock == null' >/dev/null && ok "Linux leaves out triggers it can't observe" || bad "unobservable triggers active"

echo
echo "=== a server unplugged from the network wipes itself ==="
docker network disconnect "$NET" "$P-srv"
eventually "srv wiped its keys within ~30s" 70 keys_gone srv
beacon_only() { stopped "$1" || docker logs "$P-$1" 2>&1 | grep -q 'LOST MODE\|lost mode: no beacon'; }
eventually "srv is only a lost-mode beacon now" 20 beacon_only srv

echo
echo "=== the laptop away from 'home': self-quarantine, then restored in time ==="
docker stop "$P-home" >/dev/null
eventually "lappy quarantined itself (the coordinator says so)" 60 quarantined lappy
coord "-X POST -d '{\"public_key\":\"${KEY[lappy]}\"}' http://$P-coord:8080/v1/admin/restore" >/dev/null
restored() { ! quarantined lappy; }
eventually "admin restored lappy" 15 restored
never "lappy keeps its keys past wipe_after (restored)" 70 keys_gone lappy

echo
echo "=== a countdown, cancelled by the owner ==="
docker network disconnect "$NET" "$P-desk"
eventually "desk starts a countdown (unseen → panic in 1m)" 45 pending desk
docker exec "$P-desk" ratlines-agent -state-dir /state -autopanic-cancel >/dev/null && ok "-autopanic-cancel" || bad "-autopanic-cancel"
docker network connect "$NET" "$P-desk"
never "desk keeps its keys (cancelled)" 70 keys_gone desk

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
