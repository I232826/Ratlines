#!/usr/bin/env bash
# Offers and grants, end to end: the machine's owner decides.
#
#   mesh:  coordinator, srv (offers the NAS), alice, bob (both "member")
#   LAN behind srv: nas, serving 2 MB on :80
#
# No admin share at all. srv's owner offers the NAS from srv and grants it
# to alice with a 1 MB-a-day quota. Checks: nobody gets in before the
# grant; alice does after, bob doesn't; a grant forged into the network
# policy (as a compromised coordinator might) doesn't open srv's gateway;
# alice's quota cuts her off; revoking and withdrawing work.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-of
LAN=ratlines-of-lan
IMAGE=ratlines-test:latest
P=ratlines-of
NODES="srv alice bob"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord nas $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$WORK"
}
[ "${KEEP:-}" = 1 ] || trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check() { # check <desc> yes|no <cmd...>
  local desc="$1" expect="$2"; shift 2
  if "$@" >/dev/null 2>&1; then
    [ "$expect" = yes ] && ok "$desc" || bad "$desc (it worked, but shouldn't)"
  else
    [ "$expect" = no ] && ok "$desc" || bad "$desc (it failed)"
  fi
}
eventually() { local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do "$@" >/dev/null 2>&1 && { ok "$desc"; return 0; }; sleep 1; done; bad "$desc"; return 1; }

echo "=== building ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.87.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 192.168.80.0/24 "$LAN" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([srv]=1 [alice]=2 [bob]=3) ROLE=([srv]=server [alice]=member [bob]=member)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

docker run -d --name "$P-nas" --network "$LAN" --ip 192.168.80.20 alpine:3.20 sh -c \
  'dd if=/dev/zero of=/big bs=1000 count=2000 2>/dev/null; while true; do nc -l -p 80 < /big; done' >/dev/null || exit 1

cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "server"}, {"name": "member"}]},
 "devices": [
$(for n in $NODES; do echo "  {\"name\": \"$n\", \"public_key\": \"${KEY[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"roles\": [\"${ROLE[$n]}\"]},"; done | sed '$ s/,$//')
 ]}
JSON

docker run -d --name "$P-coord" --network "$NET" -v "$WORK:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -token t -trust-anchors "$OWNER" >/dev/null || exit 1
sleep 1
start() { # start <node> [docker args...] -- [agent args...]
  local n="$1"; shift; local d=() a=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do d+=("$1"); shift; done; [ "${1:-}" = "--" ] && shift; a=("$@")
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$n:/state" "${d[@]}" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
      -advertise "$P-$n:51820" -sync-interval 3s -relay=false "${a[@]}" >/dev/null || exit 1
}
start srv --sysctl net.ipv4.ip_forward=1
docker network connect "$LAN" "$P-srv"
for n in alice bob; do start "$n"; done

cli()  { docker exec "$P-$1" ratlines-agent -state-dir /state "${@:2}"; }
got()  { docker exec "$P-$1" sh -c 'nc -w 3 10.45.80.80 80 < /dev/null | wc -c'; }
reach() { [ "$(got "$1")" -gt 0 ]; }
notreach() { ! reach "$1"; }
policy() { docker exec "$P-coord" curl -sf -H "Authorization: Bearer t" http://127.0.0.1:8080/v1/admin/policy; }
offered() { policy | grep -q '"offered_by":"srv"'; }
unoffered() { ! offered; }
forged() { policy | grep -q forged; }
listing() { cli srv -offers | grep -q "$1"; }

echo
echo "=== the owner offers the NAS from srv ==="
sleep 5
check "a share with an unknown role is refused" no cli srv -add-offer '{"name":"nas","kind":"port","target":"192.168.80.20","ports":["80/tcp"],"address":"10.45.80.80","for":["nope"]}'
check "srv offers the NAS" yes cli srv -add-offer '{"name":"nas","kind":"port","target":"192.168.80.20","ports":["80/tcp"],"address":"10.45.80.80"}'
eventually "the network knows the offer" 20 offered
check "nobody gets in before a grant" no reach alice

echo
echo "=== a grant for alice, 1 MB a day ==="
OUT=$(cli srv -grant nas -to device:alice -quota-mb 1 -period day -expires 24h); echo "    $OUT"
GID=$(echo "$OUT" | awk '{print $3}')
[ -n "$GID" ] && ok "grant made" || bad "grant failed: $OUT"
eventually "alice gets in" 30 reach alice
check "bob doesn't" no reach bob

echo
echo "=== a forged grant in the network policy doesn't open the gateway ==="
policy | jq '.grants += [{"id":"forged","share":"nas","to":["*"],"issued_by":"srv"}]' > "$WORK/forged.json"
docker cp "$WORK/forged.json" "$P-coord:/forged.json"
docker exec "$P-coord" curl -sf -X PUT -H "Authorization: Bearer t" -H "Content-Type: application/json" --data @/forged.json http://127.0.0.1:8080/v1/admin/policy >/dev/null
check "the coordinator took the forged grant" yes forged
sleep 8
check "bob still can't get in (srv enforces its own grants)" no reach bob

echo
echo "=== the quota ==="
for _ in 1 2 3; do got alice >/dev/null; done
eventually "srv counts alice's use" 60 listing "device:alice used"
eventually "over 1 MB: alice is cut off" 90 notreach alice
check "the listing says so" yes listing "quota used up"

echo
echo "=== revoking and withdrawing ==="
check "revoke alice's grant" yes cli srv -revoke-grant "$GID"
check "grant bob without a quota" yes cli srv -grant nas -to device:bob
eventually "bob gets in" 30 reach bob
check "withdraw the offer" yes cli srv -remove-offer nas
eventually "bob is out again" 30 notreach bob
eventually "and the network forgot it" 20 unoffered

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
