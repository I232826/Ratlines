#!/usr/bin/env bash
# One person in two networks with one identity, the networks apart.
#
# alice starts network A, bob network B: both put their devices at
# 10.44.x.y. carol is invited into both and runs both on one machine:
# A as it is, B in its own local range (10.101.0.0/16) so the two don't
# collide. Checks: carol is the same person in both; she reaches alice
# (A) and bob (B); alice and bob don't see or reach each other.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-nw0
IMAGE=ratlines-test:latest
P=ratlines-nw0
PASS=0
FAIL=0
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in alice bob carol dave; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
api() { docker exec "$P-$1" curl -sf --unix-socket "$2/agent.sock" -X "$3" -H "Content-Type: application/json" ${5:+--data "$5"} "http://agent$4"; }

echo "=== building ==="
mkdir -p "$CTX/bin" "$WORK/alice" "$WORK/bob" "$WORK/carol/a" "$WORK/carol/b" "$WORK/dave" "$WORK/units" "$WORK/fake"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.98.0/24 "$NET" >/dev/null || exit 1

echo
echo "=== two networks, both at 10.44 ==="
for f in alice bob; do
  docker run --rm -v "$WORK/$f:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name "$f" -owner-name "$f" >/dev/null 2>&1
  docker run -d --name "$P-$f" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$f:/state" "$IMAGE" \
    ratlines-agent -name "$f" -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-$f:51820" -sync-interval 3s >/dev/null
done
eventually "alice's and bob's networks run" 30 bash -c "docker exec $P-alice curl -sf --unix-socket /state/agent.sock http://agent/identity >/dev/null && docker exec $P-bob curl -sf --unix-socket /state/agent.sock http://agent/identity >/dev/null"
sleep 5
check "both founders are 10.44.0.1" yes bash -c "[ \$(docker exec $P-alice curl -sf --unix-socket /state/agent.sock http://agent/status | jq -r .mesh_ip) = 10.44.0.1 ] && [ \$(docker exec $P-bob curl -sf --unix-socket /state/agent.sock http://agent/status | jq -r .mesh_ip) = 10.44.0.1 ]"

echo
echo "=== carol joins both, one identity ==="
CA=$(api alice /state POST /invites '{"name":"carol","roles":["member"],"days":1}' | jq -r .code)
CB=$(api bob /state POST /invites '{"name":"carol","roles":["member"],"days":1}' | jq -r .code)
docker run --rm --network "$NET" -v "$WORK/carol:/state" "$IMAGE" ratlines-agent -state-dir /state/a -accept-invite "$CA" -name carol-pc > "$WORK/ca.out" 2>&1
grep -q "You're in" "$WORK/ca.out" && ok "carol is in A" || bad "A: $(tail -2 "$WORK/ca.out")"
docker run --rm --network "$NET" -v "$WORK/carol:/state" "$IMAGE" ratlines-agent -state-dir /state/b -accept-invite "$CB" -identity-from /state/a -name carol-pc > "$WORK/cb.out" 2>&1
grep -q "You're in" "$WORK/cb.out" && ok "and in B, as the same person" || bad "B: $(tail -2 "$WORK/cb.out")"
check "one owner ID in both" yes bash -c "docker run --rm -v '$WORK/carol:/state' $IMAGE sh -c '[ \"\$(jq -r .owner /state/a/owner.cert)\" = \"\$(jq -r .owner /state/b/owner.cert)\" ]'"
check "one cloud key in both" yes bash -c "docker run --rm -v '$WORK/carol:/state' $IMAGE cmp /state/a/cloud.key /state/b/cloud.key"
# B's libp2p on its own port; B in its own local range.
docker run --rm -v "$WORK/carol:/state" "$IMAGE" sh -c 'jq ".listen = [\"/ip4/0.0.0.0/tcp/4002\"]" /state/b/p2p.json > /tmp/p && cp /tmp/p /state/b/p2p.json'
docker run -d --name "$P-carol" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/carol:/state" "$IMAGE" sh -c \
  "ratlines-agent -name carol-pc -state-dir /state/a -p2p-config /state/a/p2p.json -iface ratA -port 51820 -advertise $P-carol:51820 -sync-interval 3s & \
   ratlines-agent -name carol-pc -state-dir /state/b -p2p-config /state/b/p2p.json -iface ratB -port 51821 -advertise $P-carol:51821 -local-range 10.101.0.0/16 -control-socket /state/a/b.sock -sync-interval 3s & wait" >/dev/null
eventually "carol reaches alice (A, at 10.44.0.1)" 90 docker exec "$P-carol" ping -c1 -W2 10.44.0.1
eventually "carol reaches bob (B, at 10.101.0.1 on her machine)" 90 docker exec "$P-carol" ping -c1 -W2 10.101.0.1
check "in her B view bob is at 10.101.0.1" yes bash -c "docker exec $P-carol curl -sf --unix-socket /state/a/b.sock http://agent/devices | jq -e '.[] | select(.name==\"bob\") | .mesh_ip == \"10.101.0.1\"'"
CBIP=$(docker run --rm -v "$WORK/carol:/state" "$IMAGE" jq -r .mesh_ip /state/b/p2p.json)
eventually "bob reaches carol at her B address ($CBIP)" 60 docker exec "$P-bob" ping -c1 -W2 "$CBIP"
check "she reaches both at once (A again)" yes docker exec "$P-carol" ping -c1 -W2 10.44.0.1

echo
echo "=== one private cloud across both ==="
check "bob offers storage in B" yes api bob /state PUT /offers/storage '{"gb":1,"for":["*"]}'
eventually "carol's cloud (kept by her A agent) finds bob's storage" 90 bash -c "docker exec $P-carol curl -sf --unix-socket /state/a/agent.sock http://agent/zk/storage | jq -e '.usable >= 1'"
check "she stores a file there" yes docker exec "$P-carol" sh -c "echo 'across networks' > /tmp/x.txt && curl -sf --unix-socket /state/a/agent.sock -X POST --data-binary @/tmp/x.txt 'http://agent/zk/files?name=x.txt'"
check "and gets it back" yes bash -c "docker exec $P-carol curl -sf --unix-socket /state/a/agent.sock http://agent/zk/files/x.txt | grep -q 'across networks'"
check "its pieces are on bob's machine" yes bash -c "[ \$(docker exec $P-bob sh -c 'find /state/storage/blobs -type f | wc -l') -gt 0 ]"

echo
echo "=== a new owner key reaches both networks ==="
OLDK=$(docker exec "$P-carol" curl -sf --unix-socket /state/a/agent.sock http://agent/identity | jq -r .key)
check "carol replaces her key (in A)" yes docker exec "$P-carol" curl -sf --unix-socket /state/a/agent.sock -X POST http://agent/identity/new-owner-key
sameKey() { a=$(docker exec "$P-carol" curl -sf --unix-socket /state/a/agent.sock http://agent/identity | jq -r .key); b=$(docker exec "$P-carol" curl -sf --unix-socket /state/a/b.sock http://agent/identity | jq -r .key); [ "$a" != "$OLDK" ] && [ "$a" = "$b" ]; }
eventually "B has the same new key, certified there" 60 sameKey
check "B's certificate succeeds the old key, from bob" yes bash -c "docker exec $P-carol jq -e --arg o '$OLDK' '.succeeds.key == \$o and .via.owner_name == \"bob\"' /state/b/owner.cert"

echo
echo "=== the networks stay apart ==="
check "alice doesn't see bob" no bash -c "docker exec $P-alice curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"bob\")'"
check "bob doesn't see alice" no bash -c "docker exec $P-bob curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e '.[] | select(.name==\"alice\")'"
check "alice can't reach into B through carol" no docker exec "$P-alice" ping -c1 -W2 10.101.0.1

echo
echo "=== dave: another network the way the app does it (-also-join) ==="
printf '#!/bin/sh\nexit 0\n' > "$WORK/fake/systemctl"; chmod +x "$WORK/fake/systemctl"
DA=$(api alice /state POST /invites '{"name":"dave","roles":["member"],"days":1}' | jq -r .code)
DB=$(api bob /state POST /invites '{"name":"dave","roles":["member"],"days":1}' | jq -r .code)
docker run --rm --network "$NET" -v "$WORK/dave:/var/lib/ratlines" "$IMAGE" ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$DA" -name dave-pc >/dev/null 2>&1
docker run --rm --network "$NET" -v "$WORK/dave:/var/lib/ratlines" -v "$WORK/units:/etc/systemd/system" -v "$WORK/fake/systemctl:/usr/local/bin/systemctl" "$IMAGE" \
  ratlines-agent -also-join "$DB" -name dave-pc -control-owner root > "$WORK/dave.out" 2>&1
grep -q "Network B runs too" "$WORK/dave.out" && ok "dave joins B next to A" || bad "also-join: $(tail -3 "$WORK/dave.out")"
check "B's service: its own range, tunnel and socket" yes grep -q -- "-iface ratb -local-range 10.101.0.0/16 -control-socket /run/ratlines/b.sock" "$WORK/units/ratlines-agent-b.service"
check "B's libp2p on its own port" yes bash -c "docker run --rm -v '$WORK/dave:/s' $IMAGE jq -e '.listen[0] == \"/ip4/0.0.0.0/tcp/4002\"' /s/networks/b/p2p.json"
check "the same person in both" yes bash -c "docker run --rm -v '$WORK/dave:/s' $IMAGE sh -c '[ \"\$(jq -r .owner /s/owner.cert)\" = \"\$(jq -r .owner /s/networks/b/owner.cert)\" ]'"
EXECB=$(grep '^ExecStart=' "$WORK/units/ratlines-agent-b.service" | cut -d= -f2-)
docker run -d --name "$P-dave" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/dave:/var/lib/ratlines" "$IMAGE" sh -c \
  "mkdir -p /run/ratlines; ratlines-agent -name dave-pc -state-dir /var/lib/ratlines -p2p-config /var/lib/ratlines/p2p.json -sync-interval 3s & $EXECB -sync-interval 3s & wait" >/dev/null
eventually "dave reaches alice (A)" 90 docker exec "$P-dave" ping -c1 -W2 10.44.0.1
eventually "and bob (B, 10.101.0.1)" 90 docker exec "$P-dave" ping -c1 -W2 10.101.0.1
check "B's control socket answers" yes docker exec "$P-dave" curl -sf --unix-socket /run/ratlines/b.sock http://agent/identity
DKEY=$(docker exec "$P-dave" curl -sf --unix-socket /run/ratlines/b.sock http://agent/status | jq -r .public_key)
docker exec "$P-dave" ratlines-agent -leave-network b > "$WORK/leave.out" 2>&1
grep -q "Left network B" "$WORK/leave.out" && ok "dave leaves B" || bad "leave: $(tail -2 "$WORK/leave.out")"
eventually "bob's side sees dave revoked" 30 bash -c "docker exec $P-bob curl -sf --unix-socket /state/agent.sock http://agent/devices | jq -e --arg k '$DKEY' '.[] | select(.public_key == \$k) | .revoked'"
check "what dave kept for B is gone" no docker exec "$P-dave" test -e /var/lib/ratlines/networks/b
check "A goes on" yes docker exec "$P-dave" ping -c1 -W2 10.44.0.1
check "the first network can't be left this way" no docker exec "$P-dave" ratlines-agent -leave-network a

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
