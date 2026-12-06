#!/usr/bin/env bash
# Meeting points whose address changes, with no domain to point at.
#
# mp1 starts the network (a meeting point, as servers are by default);
# mara's server mp2 is one too; carol's laptop isn't (and nobody can dial
# it). Then mp1's address changes. Checks: mp1 learns its new address
# from its peers and announces it; carol learns it through mp2 (she
# couldn't have reached mp1 itself) and reaches mp1 again; an invite made
# before the change works with the new address typed in by hand.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-mp0
IMAGE=ratlines-test:latest
P=ratlines-mp0
PASS=0
FAIL=0
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in mp1 mp2 carol dave; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" -H "Content-Type: application/json" ${4:+--data "$4"} "http://agent$3"; }
run_agent() { # name, then docker run options
  local n=$1; shift
  docker run -d --name "$P-$n" --network "$NET" "$@" --cap-add NET_ADMIN --device /dev/net/tun -e RATLINES_TEST_PRIVATE_IS_PUBLIC=1 -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -p2p-config /state/p2p.json -port 4001 -sync-interval 3s >/dev/null
}

echo "=== building ==="
mkdir -p "$CTX/bin" "$WORK/mp1" "$WORK/mp2" "$WORK/carol" "$WORK/dave"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.99.0/24 "$NET" >/dev/null || exit 1

echo
echo "=== a network with two meeting points ==="
docker run --rm -v "$WORK/mp1:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name mp1 -owner-name rafe >/dev/null 2>&1
run_agent mp1 --ip 172.31.99.10
eventually "mp1 runs" 30 api mp1 GET /invites  # inviting is switched on last
check "a server: a meeting point by default" yes bash -c "docker exec $P-mp1 curl -sf --unix-socket /state/agent.sock http://agent/meeting-point | jq -e .on"
sleep 3
CM=$(api mp1 POST /invites '{"name":"mara","roles":["member","server"],"days":1}' | jq -r .code)
CC=$(api mp1 POST /invites '{"name":"carol","roles":["member"],"days":1}' | jq -r .code)
CD=$(api mp1 POST /invites '{"name":"dave","roles":["member"],"days":1}' | jq -r .code)
for x in "mp2:$CM" "carol:$CC"; do
  n=${x%%:*}; code=${x#*:}
  docker run --rm --network "$NET" -v "$WORK/$n:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$code" -name "$n" > "$WORK/$n.out" 2>&1
  grep -q "You're in" "$WORK/$n.out" && ok "$n is in" || bad "$n: $(tail -2 "$WORK/$n.out")"
done
run_agent mp2 --ip 172.31.99.11
run_agent carol --ip 172.31.99.12
eventually "carol reaches mp1" 90 docker exec "$P-carol" ping -c1 -W2 10.44.0.1
eventually "mp1 learned its address from its peers" 120 bash -c "docker exec $P-mp1 curl -sf --unix-socket /state/agent.sock http://agent/meeting-point | jq -e '.public_addr == \"172.31.99.10\"'"
check "carol isn't a meeting point (no server role)" no bash -c "docker exec $P-carol curl -sf --unix-socket /state/agent.sock http://agent/meeting-point | jq -e .on"
check "the devices list shows the meeting points" yes bash -c "docker exec $P-carol curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '[.[] | select(.meeting_point) | .name] | sort == [\"mp1\",\"mp2\"]'"
# Nobody can dial carol (like a phone behind carrier NAT): only she dials out.
docker exec "$P-carol" sh -c 'iptables -I INPUT -p tcp --dport 4001 --syn -j DROP'

echo
echo "=== mp1's address changes ==="
docker network disconnect "$NET" "$P-mp1"
docker network connect --ip 172.31.99.20 "$NET" "$P-mp1"
eventually "mp1 learns its new address" 180 bash -c "docker exec $P-mp1 curl -sf --unix-socket /state/agent.sock http://agent/meeting-point | jq -e '.public_addr == \"172.31.99.20\"'"
newaddr() { docker exec "$P-carol" grep -q 172.31.99.20 /state/known-peers.json; }
eventually "carol hears of it (through mp2: she can't be dialed)" 120 newaddr
eventually "carol reaches mp1 again" 120 docker exec "$P-carol" ping -c1 -W2 10.44.0.1
check "mp2 too" yes docker exec "$P-mp2" ping -c1 -W2 10.44.0.1

echo
echo "=== an invite from before the change ==="
docker run --rm --network "$NET" -v "$WORK/dave:/state" "$IMAGE" timeout 60 ratlines-agent -state-dir /state -accept-invite "$CD" -name dave > "$WORK/dave1.out" 2>&1
check "doesn't get dave in by itself (its address is out of date)" no grep -q "You're in" "$WORK/dave1.out"
docker run --rm --network "$NET" -v "$WORK/dave:/state" "$IMAGE" sh -c 'rm -f /state/owner.key /state/owner.cert'
docker run --rm --network "$NET" -v "$WORK/dave:/state" "$IMAGE" timeout 90 ratlines-agent -state-dir /state -accept-invite "$CD" -meeting-point 172.31.99.20:4001 -name dave > "$WORK/dave2.out" 2>&1
grep -q "You're in" "$WORK/dave2.out" && ok "with the new address typed in, it does" || bad "manual: $(tail -2 "$WORK/dave2.out")"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
