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
  for c in founder mara pc laptop tablet dup; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
mkdir -p "$CTX/bin" "$WORK/founder" "$WORK/mara" "$WORK/pc" "$WORK/laptop" "$WORK/tablet" "$WORK/dup"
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
docker run --rm --network "$NET" -e RATLINES_CHASSIS=mobile -v "$WORK/mara:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$CODE" -name mara-laptop > "$WORK/mara.out" 2>&1
grep -q "You're in as mara" "$WORK/mara.out" && ok "mara is in" || bad "accept: $(tail -3 "$WORK/mara.out")"
docker run -d --name "$P-mara" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/mara:/state" "$IMAGE" \
  ratlines-agent -name mara-laptop -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-mara:51820" -sync-interval 3s >/dev/null
eventually "mara's laptop reaches rafe's machine" 90 docker exec "$P-mara" ping -c1 -W2 10.44.0.1
check "her laptop, her first device, is mobile" yes bash -c "docker run --rm -v '$WORK/mara:/state' $IMAGE jq -e '.mobile' /state/device.cert"
check "and keeps her key (no stationary machine of hers yet)" yes test -f "$WORK/mara/owner.key"
check "her laptop, her only device, keeps her key locked" yes bash -c "docker exec $P-mara curl -sf --unix-socket /state/agent.sock http://agent/identity/lock | jq -e '.locked'"
check "so it can't invite anyone while locked" no api mara POST /invites '{"name":"eve","roles":["member"],"days":1}'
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
docker run -d --name "$P-pc" --restart on-failure --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/pc:/state" "$IMAGE" \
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
echo "=== his laptop: a mobile device ==="
OWN=$(api founder POST /pair | jq -r .code)
docker run -d --name "$P-laptop" --network "$NET" -e RATLINES_CHASSIS=mobile -v "$WORK/laptop:/state" "$IMAGE" ratlines-agent -state-dir /state -join "$OWN" -name rafe-laptop >/dev/null
eventually "the founder sees a mobile device asking" 60 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/pair | jq -e '.joined.name == \"rafe-laptop\" and .joined.mobile'"
check "he confirms" yes api founder POST /pair/approve '{}'
eventually "the laptop has joined" 60 bash -c "docker logs $P-laptop 2>&1 | grep -q 'Joined as'"
docker rm -f "$P-laptop" >/dev/null
check "its certificate says mobile" yes bash -c "docker run --rm -v '$WORK/laptop:/state' $IMAGE jq -e '.mobile and .owner_name == \"rafe\"' /state/device.cert"
check "it carries his owner certificate" yes test -f "$WORK/laptop/owner.cert"
check "but not his key" no test -e "$WORK/laptop/owner.key"
docker run -d --name "$P-laptop" --restart on-failure --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -e RATLINES_CHASSIS=mobile -v "$WORK/laptop:/state" "$IMAGE" \
  ratlines-agent -name rafe-laptop -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-laptop:51820" -sync-interval 3s >/dev/null
eventually "the laptop reaches the founder" 90 docker exec "$P-laptop" ping -c1 -W2 10.44.0.1
eventually "the PC sees the laptop as mobile" 60 bash -c "docker exec $P-pc curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"rafe-laptop\")' >/dev/null"
check "the laptop can't set up the PC" no api laptop PUT /machines/rafe-pc/manage/offers/storage '{"gb":3}'
check "nor restart it" no api laptop POST /machines/rafe-pc/manage/machine/restart '{}'
check "nor add devices" no api laptop POST /pair '{}'
check "nor back up the identity" no api laptop POST /identity/backup '{}'
check "nor certify a machine" no api laptop POST /machine/recertify '{"device":"rafe-pc","name":"evil"}'
check "the PC's offer is unchanged" yes bash -c "docker exec $P-pc curl -sf --unix-socket /state/agent.sock http://agent/offers | jq -e '.storage.gb == 1'"
sleep 25
check "the laptop never got the key from the PC" no test -e "$WORK/laptop/owner.key"

echo
echo "=== a name that's taken, and a device that says it's stationary ==="
OWN=$(api founder POST /pair | jq -r .code)
docker run -d --name "$P-dup" --network "$NET" -v "$WORK/dup:/state" "$IMAGE" ratlines-agent -state-dir /state -join "$OWN" -name rafe-pc >/dev/null
eventually "a device calling itself rafe-pc asks" 60 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/pair | jq -e '.joined.name == \"rafe-pc\"'"
check "the taken name is refused" no api founder POST /pair/approve '{}'
api founder DELETE /pair >/dev/null; docker rm -f "$P-dup" >/dev/null
OWN=$(api founder POST /pair | jq -r .code)
docker run -d --name "$P-tablet" --network "$NET" -e RATLINES_CHASSIS=stationary -v "$WORK/tablet:/state" "$IMAGE" ratlines-agent -state-dir /state -join "$OWN" -name rafe-tablet >/dev/null
eventually "a tablet that says it's stationary asks" 60 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/pair | jq -e '.joined.name == \"rafe-tablet\" and (.joined.mobile | not)'"
check "he adds it as mobile anyway" yes api founder POST /pair/approve '{"mobile":true}'
eventually "the tablet has joined" 60 bash -c "docker logs $P-tablet 2>&1 | grep -q 'Joined as'"
docker rm -f "$P-tablet" >/dev/null
check "its certificate says mobile" yes bash -c "docker run --rm -v '$WORK/tablet:/state' $IMAGE jq -e '.mobile' /state/device.cert"
check "and it got no key" no test -e "$WORK/tablet/owner.key"

echo
echo "=== the machine itself, from the founder ==="
check "what the PC is" yes bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/machines/rafe-pc/manage/machine | jq -e '.name == \"rafe-pc\" and (.mobile | not) and .version.arch'"
check "its own autopanic rules, set from here" yes api founder PUT /machines/rafe-pc/manage/machine/autopanic '{"preset":"desktop"}'
eventually "the PC goes by them" 30 bash -c "docker exec $P-pc curl -sf --unix-socket /state/agent.sock http://agent/autopanic | jq -e '.settings.unseen.action == \"quarantine\"'"
check "nonsense rules are refused" no api founder PUT /machines/rafe-pc/manage/machine/autopanic '{"unseen":{"action":"explode","after":"1h"}}'
check "back to its roles'" yes api founder PUT /machines/rafe-pc/manage/machine/autopanic 'null'
check "same agent: nothing to update" yes bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock -X POST -H 'Content-Type: application/json' --data '{\"from\":\"founder\"}' http://agent/machines/rafe-pc/manage/machine/update | jq -e '.updated == false'"
check "not from the laptop" no api founder POST /machines/rafe-pc/manage/machine/update '{"from":"rafe-laptop","force":true}'
check "no network B to leave" no api founder DELETE /machines/rafe-pc/manage/machine/networks/b
check "mara can't rename his PC" no api mara POST /machine/recertify '{"device":"rafe-pc","name":"maras"}'
RC0=$(docker inspect -f '{{.RestartCount}}' "$P-pc")
check "restart it from here" yes api founder POST /machines/rafe-pc/manage/machine/restart '{}'
eventually "it starts again" 60 bash -c "[ \$(docker inspect -f '{{.RestartCount}}' $P-pc) -gt $RC0 ]"
eventually "and is back" 90 docker exec "$P-pc" ping -c1 -W2 10.44.0.1
check "a name already taken is refused" no api founder POST /machine/recertify '{"device":"rafe-pc","name":"founder"}'
eventually "renamed from here" 60 api founder POST /machine/recertify '{"device":"rafe-pc","name":"rafe-tower"}'
eventually "it comes back under its new name" 120 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"rafe-tower\")'"
check "its certificate has the new name" yes bash -c "docker run --rm -v '$WORK/pc:/state' $IMAGE jq -e '.name == \"rafe-tower\" and (.mobile | not)' /state/device.cert"
eventually "and it's set up from here under it" 90 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/machines/rafe-tower/manage/offers | jq -e '.storage.gb == 1'"

echo
echo "=== the laptop becomes a home server, and a laptop again ==="
check "made stationary from the founder" yes api founder POST /machine/recertify '{"device":"rafe-laptop","mobile":false}'
eventually "it carries his key now" 120 test -f "$WORK/laptop/owner.key"
check "its certificate says stationary" yes bash -c "docker run --rm -v '$WORK/laptop:/state' $IMAGE jq -e '(.mobile | not)' /state/device.cert"
eventually "and it sets up his other machines" 90 api laptop PUT /machines/rafe-tower/manage/offers/storage '{"gb":2}'
check "made mobile again" yes api founder POST /machine/recertify '{"device":"rafe-laptop","mobile":true}'
eventually "it lets the key go" 120 bash -c "! test -e '$WORK/laptop/owner.key'"
eventually "and can't set up his machines any more" 60 bash -c "! docker exec $P-laptop curl -sf --unix-socket /state/agent.sock -X PUT -H 'Content-Type: application/json' --data '{\"gb\":3}' http://agent/machines/rafe-tower/manage/offers/storage"

echo
echo "=== a machine switched off stays listed, as last seen ==="
check "the founder knows when it last saw the laptop" yes bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"rafe-laptop\") | .last_seen'"
docker stop "$P-laptop" >/dev/null
eventually "after the network forgets it, it's still listed: offline, with when it was last seen" 150 bash -c "docker exec $P-founder curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"rafe-laptop\" and .offline and (.last_seen | startswith(\"20\")) and .mine)'"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
