#!/usr/bin/env bash
# Starting a network from nothing, and someone joining it.
#
# founder runs -start-network (no coordinator, no config written by hand),
# starts its agent, and invites mara; mara's laptop takes the invite.
# Checks: the founder's identity and device; mara in with her own
# identity, certified through the founder; the two reach each other.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-st0
IMAGE=ratlines-test:latest
P=ratlines-st0
PASS=0
FAIL=0
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in founder mara pc; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
mkdir -p "$CTX/bin" "$WORK/founder" "$WORK/mara" "$WORK/pc"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.96.0/24 "$NET" >/dev/null || exit 1

echo
echo "=== rafe starts a network ==="
check "refused without a name for himself" no docker run --rm -v "$WORK/founder:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name founder
OUT=$(docker run --rm -v "$WORK/founder:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name founder -owner-name rafe 2>&1)
grep -q "A new network" <<<"$OUT" && ok "a new network: $(head -1 <<<"$OUT" | cut -c1-70)…" || bad "start: $OUT"
check "not twice" no docker run --rm -v "$WORK/founder:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name founder -owner-name rafe
docker run -d --name "$P-founder" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/founder:/state" "$IMAGE" \
  ratlines-agent -name founder -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-founder:51820" -sync-interval 3s >/dev/null
api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" -H "Content-Type: application/json" ${4:+--data "$4"} "http://agent$3"; }
eventually "his agent runs, carrying his identity" 30 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/identity | jq -e '.carries and .owner_name==\"rafe\"'"

echo
echo "=== he invites mara ==="
sleep 5
CODE=$(api founder POST /invites '{"name":"mara","roles":["member"],"days":1}' | jq -r .code)
[[ "$CODE" == ratlines-invite:v2:* ]] && ok "an invite into a network without a coordinator" || bad "invite: $CODE"
docker run --rm --network "$NET" -v "$WORK/mara:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$CODE" -name mara-laptop > "$WORK/mara.out" 2>&1
grep -q "You're in as mara" "$WORK/mara.out" && ok "mara is in" || bad "accept: $(tail -3 "$WORK/mara.out")"
docker run -d --name "$P-mara" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/mara:/state" "$IMAGE" \
  ratlines-agent -name mara-laptop -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-mara:51820" -sync-interval 3s >/dev/null
eventually "mara's laptop reaches rafe's machine" 90 docker exec "$P-mara" ping -c1 -W2 10.44.0.1
check "certified through rafe" yes bash -c "docker run --rm -v '$WORK/mara:/state' $IMAGE jq -e '.via.owner_name == \"rafe\"' /state/owner.cert"

echo
echo "=== he adds his own PC (no coordinator) ==="
OWN=$(api founder POST /pair | jq -r .code)
[[ "$OWN" == ratlines-invite:v2:* ]] && ok "a code for his own device" || bad "pair: $OWN"
docker run -d --name "$P-pc" --network "$NET" -v "$WORK/pc:/state" "$IMAGE" ratlines-agent -state-dir /state -join "$OWN" -name rafe-pc >/dev/null
eventually "the founder sees the PC asking" 60 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/pair | jq -e '.joined.name == \"rafe-pc\"'"
check "he confirms" yes api founder POST /pair/approve '{}'
eventually "the PC has joined" 60 bash -c "docker logs $P-pc 2>&1 | grep -q 'Joined as'"
docker rm -f "$P-pc" >/dev/null
check "it carries his identity" yes bash -c "docker run --rm -v '$WORK/pc:/state' $IMAGE jq -e '.owner_name == \"rafe\" and .via == null' /state/owner.cert"
docker run -d --name "$P-pc" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/pc:/state" "$IMAGE" \
  ratlines-agent -name rafe-pc -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-pc:51820" -sync-interval 3s >/dev/null
eventually "the PC reaches the founder" 90 docker exec "$P-pc" ping -c1 -W2 10.44.0.1

echo
echo "=== he sets up the PC from his laptop ==="
eventually "storage on the PC, offered from the laptop" 60 api founder PUT /machines/rafe-pc/manage/offers/storage '{"gb":1}'
check "the PC offers it" yes bash -c "docker exec $P-pc curl -sf --unix-socket /state/agent.sock http://agent/offers | jq -e '.storage.gb == 1'"
check "the laptop sees it there" yes bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/machines/rafe-pc/manage/offers | jq -e '.storage.gb == 1'"
check "but not what isn't an offer (its identity)" no api founder POST /machines/rafe-pc/manage/identity/backup '{}'
check "mara can't set up his PC" no api mara PUT /machines/rafe-pc/manage/offers/storage '{"gb":2}'

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
