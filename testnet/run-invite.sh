#!/usr/bin/env bash
# Invite a friend, without a coordinator, answered by another device of
# the inviter.
#
#   mesh (decentralized): boot (always-on), rafe-pc and rafe-srv (both
#   carry rafe's identity), and later mara's new laptop.
#
# rafe makes an invite on his PC. His server learns it from the PC (an
# owner's devices share what they know). The PC goes off. Mara's laptop
# takes the invite: it makes her own identity, joins the network with the
# key in the invite and asks rafe's devices; the server lets her in. Her
# laptop runs with what the invite brought, and the invite works once.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-iv
IMAGE=ratlines-test:latest
P=ratlines-iv
NODES="boot rafe-pc rafe-srv"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in $NODES mara eve; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$WORK"
}
[ "${KEEP:-}" = 1 ] || trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check() { local desc="$1" expect="$2"; shift 2
  if "$@" >/dev/null 2>&1; then [ "$expect" = yes ] && ok "$desc" || bad "$desc (it worked, but shouldn't)"
  else [ "$expect" = no ] && ok "$desc" || bad "$desc (it failed)"; fi; }
eventually() { local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do "$@" >/dev/null 2>&1 && { ok "$desc"; return 0; }; sleep 1; done; bad "$desc"; return 1; }

echo "=== building ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.94.0/24 "$NET" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
mkdir -p "$WORK/anchor" "$WORK/mara" "$WORK/eve"
for n in $NODES; do mkdir -p "$WORK/$n"; done
PSK=$(agent anchor -gen-network-key) || exit 1
ANCHOR=$(agent anchor -gen-signing-key) || exit 1
declare -A IP=([boot]=10.44.0.1 [rafe-pc]=10.44.0.2 [rafe-srv]=10.44.0.3) ROLE=([boot]=server [rafe-pc]=desktop [rafe-srv]=server)
# rafe's identity: made on his PC, certified by the network, carried by his server too.
LK=$(agent rafe-pc -gen-owner-key) || exit 1
agent anchor -sign-owner-cert -for-key "$LK" -for-owner login:rafe -for-owner-name rafe -for-roles desktop,server > "$WORK/rafe-pc/owner.cert" || exit 1
docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'cp /w/rafe-pc/owner.key /w/rafe-pc/owner.cert /w/rafe-srv/' || exit 1
for n in $NODES; do
  K=$(agent "$n" -show-key) || exit 1
  S=$(agent "$n" -gen-signing-key) || exit 1
  own=(); [ "$n" != boot ] && own=(-for-owner login:rafe -for-owner-name rafe)
  agent anchor -sign-cert -for-name "$n" -for-key "$K" -for-signing-key "$S" -for-roles "${ROLE[$n]}" "${own[@]}" > "$WORK/$n/device.cert" || exit 1
done
POLICY='{"roles": [
  {"name": "server",  "rules": [{"to": ["server","desktop"]}], "capabilities": ["chat_post"]},
  {"name": "desktop", "rules": [{"to": ["server","desktop"]}], "capabilities": ["chat_post"]}]}'
writeconf() { cat > "$WORK/$1/p2p.json" <<JSON
{"network_key": "$PSK", "bootstrap": $2, "listen": ["/ip4/0.0.0.0/tcp/4001"], "dht_server": $3,
 "mesh_ip": "${IP[$1]}", "roles": ["${ROLE[$1]}"], "policy": $POLICY, "trust_anchors": ["$ANCHOR"]}
JSON
}
start() { local n="$1"; shift
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-$n:51820" -sync-interval 3s "$@" >/dev/null || exit 1; }
writeconf boot '[]' true
start boot
BOOT=""
for _ in $(seq 1 60); do
  BOOT=$(docker logs "$P-boot" 2>&1 | grep -o '/ip4/172[^" ]*/tcp/4001/p2p/[A-Za-z0-9]*' | head -1); [ -n "$BOOT" ] && break; sleep 1; done
[ -n "$BOOT" ] || { echo "no bootstrap address"; exit 1; }
for n in rafe-pc rafe-srv; do writeconf "$n" "[\"$BOOT\"]" false; start "$n"; done

api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" ${4:+-H "Content-Type: application/json" --data "$4"} "http://agent$3"; }
knows() { api rafe-srv GET /invites | jq -e '.[] | select(.name=="mara")'; }

echo
echo "=== rafe invites mara, on his PC ==="
eventually "rafe's devices see each other" 60 docker exec "$P-rafe-pc" ping -c1 -W2 10.44.0.3
check "he may not give a role he doesn't have" no api rafe-pc POST /invites '{"name":"mara","roles":["owner"],"days":2}'
INV=$(api rafe-pc POST /invites '{"name":"mara","roles":["desktop"],"days":2}')
CODE=$(jq -r .code <<<"$INV")
[[ "$CODE" == ratlines-invite:v2:* ]] && ok "an invite that carries the network ($(wc -c <<<"$CODE") bytes)" || bad "invite: $INV"
eventually "his server learns of it from the PC" 60 knows
docker stop "$P-rafe-pc" >/dev/null
ok "the PC is off"

echo
echo "=== mara's new laptop takes it ==="
docker run --rm --network "$NET" -v "$WORK/mara:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$CODE" -name mara-laptop > "$WORK/mara.out" 2>&1
grep -q "You're in as mara" "$WORK/mara.out" && ok "she's in: $(grep -o "You're in as[^,]*" "$WORK/mara.out")" || { bad "accept: $(cat "$WORK/mara.out")"; }
check "her identity is hers (made on her laptop)" yes bash -c "docker run --rm -v '$WORK/mara:/state' $IMAGE sh -c 'test -s /state/owner.key && test -s /state/cloud.key && jq -e \".owner | startswith(\\\"user:\\\")\" /state/owner.cert'"
check "certified through rafe" yes bash -c "docker run --rm -v '$WORK/mara:/state' $IMAGE jq -e '.via.owner == \"login:rafe\"' /state/owner.cert"
check "rafe's server says it let her in" yes bash -c "docker logs $P-rafe-srv 2>&1 | grep -q 'a friend took the invite'"
docker run -d --name "$P-mara" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/mara:/state" "$IMAGE" \
  ratlines-agent -name mara-laptop -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-mara:51820" -sync-interval 3s >/dev/null || exit 1
eventually "her laptop reaches rafe's server over the mesh" 90 docker exec "$P-mara" ping -c1 -W2 10.44.0.3
check "the server sees her as mara" yes bash -c "docker exec $P-rafe-srv curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"mara-laptop\" and (.owner|startswith(\"mara \")))'"

echo
echo "=== the invite worked once ==="
docker start "$P-rafe-pc" >/dev/null
eventually "rafe's PC is back" 60 docker exec "$P-rafe-pc" ping -c1 -W2 10.44.0.3
docker run --rm --network "$NET" -v "$WORK/eve:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$CODE" -name eve > "$WORK/eve.out" 2>&1
grep -q "used already" "$WORK/eve.out" && ok "a second taker is told it's used" || bad "second taker: $(tail -2 "$WORK/eve.out")"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
