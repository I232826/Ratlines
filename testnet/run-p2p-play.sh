#!/usr/bin/env bash
# Paid gaming without a coordinator: the machine keeps its own calendar.
#
#   mesh (decentralized): srv (bootstrap), pc (mara's, shares itself for
#   gaming at 2.00 an hour), laptop (rafe's)
#
# Checks: rafe sees mara's PC with its price; without credit he can't
# book; mara records his top-up on her PC; he books what it covers and no
# more; the PC tells the network he holds it; his time is charged and his
# device accepts it; mara's own booking is free; releasing works.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-pp
IMAGE=ratlines-test:latest
P=ratlines-pp
NODES="srv pc laptop"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/fakepodman" ./testnet/fakepodman ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.93.0/24 "$NET" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
mkdir -p "$WORK/owner" "$WORK/srv" "$WORK/pc" "$WORK/laptop"
PSK=$(agent owner -gen-network-key) || exit 1
ANCHOR=$(agent owner -gen-signing-key) || exit 1
declare -A IP=([srv]=10.44.0.1 [pc]=10.44.0.2 [laptop]=10.44.0.3) ROLE=([srv]=server [pc]=desktop [laptop]=desktop) \
  WHO=([srv]="" [pc]="login:mara" [laptop]="login:rafe")
for n in $NODES; do
  mkdir -p "$WORK/$n"
  K=$(agent "$n" -show-key) || exit 1
  S=$(agent "$n" -gen-signing-key) || exit 1
  own=(); [ -n "${WHO[$n]}" ] && own=(-for-owner "${WHO[$n]}" -for-owner-name "${WHO[$n]#login:}")
  agent owner -sign-cert -for-name "$n" -for-key "$K" -for-signing-key "$S" -for-roles "${ROLE[$n]}" "${own[@]}" > "$WORK/$n/device.cert" || exit 1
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
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
    -e RATLINES_CREDITS_EVERY=10s -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-$n:51820" -sync-interval 3s "$@" >/dev/null || exit 1; }

writeconf srv '[]' true
start srv
BOOT=""
for _ in $(seq 1 60); do
  BOOT=$(docker logs "$P-srv" 2>&1 | grep -o '/ip4/172[^" ]*/tcp/4001/p2p/[A-Za-z0-9]*' | head -1); [ -n "$BOOT" ] && break; sleep 1; done
[ -n "$BOOT" ] || { echo "no bootstrap address"; exit 1; }
writeconf pc "[\"$BOOT\"]" false
writeconf laptop "[\"$BOOT\"]" false
start pc -sandbox-user rlguest -sandbox-podman /usr/local/bin/fake-podman
docker cp "$CTX/fakepodman" "$P-pc:/usr/local/bin/fake-podman" >/dev/null
start laptop

api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" ${4:+-H "Content-Type: application/json" --data "$4"} "http://agent$3"; }
apimsg() { docker exec "$P-$1" curl -s --unix-socket /state/agent.sock -X "$2" -H "Content-Type: application/json" --data "$4" "http://agent$3"; }
sees_game() { api laptop GET /resources | jq -e '.[] | select(.name=="mara-pc" and .price_per_hour==2)'; }
holds_it() { api "$1" GET /status >/dev/null && docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock http://agent/resources | jq -e '.[] | select(.name=="mara-pc") | .hold.mine'; }
book() { api laptop POST /bookings "{\"resource\":\"mara-pc\",\"minutes\":$1}"; }
charged() { api laptop GET /credits | jq -e '[.entries[] | select(.kind=="charge" and .guest=="login:rafe" and .state=="ok")] | length > 0'; }
left_hours() { api laptop GET /resources | jq -r '.[] | select(.name=="mara-pc") | .my_credit_left'; }

echo
echo "=== mara shares her PC for gaming, 2.00 an hour ==="
eventually "the PC's agent is up" 30 api pc GET /status
check "she sets it up" yes api pc PUT /offers/play '{"name":"mara-pc","for":["*"],"price_per_hour":2,"currency":"EUR","play":{}}'
eventually "rafe sees it, with its price, from the PC itself" 60 sees_game

echo
echo "=== credit ==="
MSG=$(apimsg laptop POST /bookings '{"resource":"mara-pc","minutes":60}')
grep -q "credit" <<<"$MSG" && ok "no credit: no booking ($MSG)" || bad "booked without credit: $MSG"
check "mara records his 5.00 on her PC" yes api pc POST /credits/topup '{"guest":"login:rafe","amount":5,"note":"cash"}'
check "3 h for 5.00 is refused" no book 180
check "2 h is fine" yes book 120
eventually "the PC tells the network rafe holds it" 30 holds_it laptop
check "1.00 left doesn't make another hour" no api laptop POST /bookings '{"resource":"mara-pc","from":"'"$(date -u -d '+5 hours' +%Y-%m-%dT%H:%M:%SZ)"'","minutes":60}'

echo
echo "=== charging ==="
docker exec "$P-pc" sh -c 'true'
eventually "his time is charged and his device accepts it" 60 charged
echo "    credit left: $(left_hours) cents"

echo
echo "=== releasing ==="
BID=$(api laptop GET /resources | jq -r '.[] | select(.name=="mara-pc") | .hold.booking')
check "rafe releases it" yes api laptop DELETE "/bookings/$BID"
nohold() { ! holds_it laptop; }
eventually "and no longer holds it" 30 nohold

echo
echo "=== rafe's space on mara's PC: files in 1 MB pieces ==="
docker exec "$P-pc" sh -c 'id rlguest >/dev/null 2>&1 || adduser -D rlguest' >/dev/null  # the sandbox account (sessions never run here)
sp() { docker exec "$P-laptop" curl -sf --unix-socket /state/agent.sock "$@"; }
check "his space lists" yes bash -c "docker exec $P-laptop curl -sf --unix-socket /state/agent.sock 'http://agent/play-space/pc/mara-pc?path=' | jq -e '.entries | type == \"array\"'"
docker exec "$P-laptop" sh -c 'dd if=/dev/urandom of=/tmp/big.bin bs=1000000 count=3 2>/dev/null; printf tail >> /tmp/big.bin'
up() { docker exec "$P-laptop" sh -c '
  size=$(stat -c %s /tmp/big.bin); off=0
  while [ $off -lt $size ]; do
    dd if=/tmp/big.bin bs=1048576 skip=$((off / 1048576)) count=1 2>/dev/null > /tmp/piece
    curl -sf --unix-socket /state/agent.sock -X PUT --data-binary @/tmp/piece "http://agent/play-space/pc/mara-pc/file?path=games/big.bin&offset=$off" || exit 1
    off=$((off + 1048576))
  done'; }
check "he uploads a 3 MB file in pieces" yes up
down() { docker exec "$P-laptop" sh -c '
  rm -f /tmp/back.bin; off=0
  while :; do
    curl -sf --unix-socket /state/agent.sock "http://agent/play-space/pc/mara-pc/file?path=games/big.bin&offset=$off&length=1048576" > /tmp/piece || exit 1
    n=$(stat -c %s /tmp/piece); [ "$n" = 0 ] && break
    cat /tmp/piece >> /tmp/back.bin; off=$((off + n))
  done
  [ "$(sha256sum < /tmp/big.bin)" = "$(sha256sum < /tmp/back.bin)" ]'; }
check "and gets the very same file back" yes down
check "it's listed in his folder, with its size" yes bash -c "docker exec $P-laptop curl -sf --unix-socket /state/agent.sock 'http://agent/play-space/pc/mara-pc?path=games' | jq -e '.entries[] | select(.name==\"big.bin\" and .size == 3000004)'"
check "a path out of his space stays in it" yes sp -X PUT --data-binary nope "http://agent/play-space/pc/mara-pc/file?path=../../../etc/escaped.txt&offset=0"
check "(it landed inside, not in /etc)" yes bash -c "docker exec $P-laptop curl -sf --unix-socket /state/agent.sock 'http://agent/play-space/pc/mara-pc?path=etc' | jq -e '.entries[] | select(.name==\"escaped.txt\")' && ! docker exec $P-pc test -e /etc/escaped.txt"
check "he makes a folder" yes sp -X POST "http://agent/play-space/pc/mara-pc/dir?path=mods/new"
check "and deletes" yes sp -X DELETE "http://agent/play-space/pc/mara-pc/file?path=games"
check "gone" no bash -c "docker exec $P-laptop curl -sf --unix-socket /state/agent.sock 'http://agent/play-space/pc/mara-pc?path=' | jq -e '.entries[] | select(.name==\"games\")'"
check "no space on a machine that doesn't host that game" no sp "http://agent/play-space/pc/nobody-pc?path="

echo
echo "=== just for herself ==="
check "mara shares her PC with nobody else (to play on it from elsewhere)" yes api pc PUT /offers/play '{"name":"mara-pc","for":[],"play":{}}'
gone_for_rafe() { ! api laptop POST /bookings '{"resource":"mara-pc","minutes":30}'; }
eventually "rafe can't book it now" 30 gone_for_rafe

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
