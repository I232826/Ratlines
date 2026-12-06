#!/usr/bin/env bash
# Every identity's private network: its own devices, nobody else.
#
# alice has two machines in a network she shares with bob (from before
# private networks): they get one private network between them, bob's
# machine one of its own. Then: nobody is invited into one, a revoked
# machine is out of it, and a new identity (-setup) starts with it.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-pv0
IMAGE=ratlines-test:latest
P=ratlines-pv0
PASS=0
FAIL=0
ALL="alice alice2 alicelap bob dave dave2 davelap erin"
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in $ALL; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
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
x() { local c="$1"; shift; docker exec "$P-$c" "$@"; }
# api MACHINE SOCKET METHOD PATH [BODY]; SOCKET: agent (the first network), b, …
api() { x "$1" curl -s --fail-with-body --unix-socket "/run/ratlines/$2.sock" -X "$3" -H "Content-Type: application/json" ${5:+--data "$5"} "http://agent$4"; }
names() { api "$1" "$2" GET /devices | jq -r '[.[] | select(.revoked|not) | .name] | sort | join(" ")'; }
hasnames() { [ "$(names "$1" "$2")" = "$3" ]; }
netkey() { x "$1" jq -r .network_key "$2"; }
PRIV=/var/lib/ratlines/networks/b/p2p.json

echo "=== building ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.97.0/24 "$NET" >/dev/null || exit 1
# systemd's part: start and stop a unit's ExecStart.
cat > "$WORK/systemctl" <<'S'
#!/bin/sh
for a; do u="$a"; done
u="${u%.service}"
case "$1" in
enable)
  cmd=$(sed -n 's/^ExecStart=//p' "/etc/systemd/system/$u.service" 2>/dev/null)
  [ -n "$cmd" ] || cmd="ratlines-agent -service"
  mkdir -p /run/ratlines /tmp/units
  setsid sh -c "while :; do $cmd -sync-interval 3s; [ \$? = 78 ] && exit; sleep 1; done" >"/tmp/units/$u.log" 2>&1 &
  echo $! > "/tmp/units/$u.pid" ;;
disable) kill -- "-$(cat "/tmp/units/$u.pid")" 2>/dev/null ;;
esac
exit 0
S
chmod +x "$WORK/systemctl"
for c in $ALL; do
  docker run -d --name "$P-$c" --hostname "$c" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/systemctl:/usr/local/bin/systemctl:ro" "$IMAGE" sh -c 'mkdir -p /run/systemd/system /run/ratlines /etc/systemd/system /var/lib/ratlines; exec sleep infinity' >/dev/null
done
sleep 2
# add OWNER NEW JSON: one of OWNER's devices more, approved with JSON.
add() {
  local code; code=$(api "$1" agent POST /pair | jq -r .code)
  docker exec -d "$P-$2" sh -c "ratlines-agent -state-dir /var/lib/ratlines -join '$code' -name $2 >/tmp/join.log 2>&1"
  for _ in $(seq 60); do api "$1" agent GET /pair 2>/dev/null | jq -e .joined >/dev/null && break; sleep 1; done
  api "$1" agent POST /pair/approve "$3" >/dev/null
  eventually "$2 is $1's" 60 x "$2" test -s /var/lib/ratlines/p2p.json
  first "$2"
}
first() { docker exec -d "$P-$1" sh -c "ratlines-agent -name $1 -state-dir /var/lib/ratlines -p2p-config /var/lib/ratlines/p2p.json -control-socket /run/ratlines/agent.sock -port 51820 -advertise $P-$1:51820 -sync-interval 3s >/tmp/first.log 2>&1"; }

echo
echo "=== a network from before: alice's two machines, and bob ==="
x alice ratlines-agent -state-dir /var/lib/ratlines -start-network -name alice -owner-name alice >/dev/null 2>&1
first alice
eventually "alice's network runs" 30 api alice agent GET /invites  # inviting is switched on last
INV=$(api alice agent POST /invites '{"name":"bob","roles":["member"],"days":1}' | jq -r .code)
x bob ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name bob >/dev/null 2>&1
first bob
add alice alice2 '{"roles":["member"]}'
add alice alicelap '{"roles":["member"],"mobile":true}'
eventually "all see each other" 90 hasnames bob agent "alice alice2 alicelap bob"

echo
echo "=== the private networks come by themselves ==="
eventually "alice has one" 240 api alice b GET /status
eventually "alice2 too" 180 api alice2 b GET /status
eventually "alicelap too, without a key" 180 x alicelap sh -c '[ -S /run/ratlines/b.sock ] && [ ! -e /var/lib/ratlines/networks/b/owner.key ]'
eventually "bob too" 180 api bob b GET /status
same() { [ "$(netkey alice $PRIV)" = "$(netkey alice2 $PRIV)" ]; }
eventually "alice's two machines are in the same one" 240 same
check "bob's is another" no bash -c "[ '$(netkey alice $PRIV)' = '$(netkey bob $PRIV)' ]"
check "it's marked private" yes bash -c "[ \$(docker exec $P-alice curl -s --unix-socket /run/ratlines/b.sock http://agent/status | jq .private) = true ]"
eventually "alice's has her machines, not bob" 120 hasnames alice b "alice alice2 alicelap"
eventually "bob's has only his" 60 hasnames bob b "bob"
A2=$(x alice2 jq -r .mesh_ip $PRIV); A2=10.101.${A2#10.44.}
eventually "alice reaches alice2 in it ($A2)" 120 x alice ping -c1 -W2 "$A2"
check "the first network goes on" yes hasnames bob agent "alice alice2 alicelap bob"
check "the same owner key in both" yes x alice sh -c '[ "$(jq -r .key /var/lib/ratlines/owner.cert)" = "$(jq -r .key /var/lib/ratlines/networks/b/owner.cert)" ]'

echo
echo "=== nobody comes in ==="
check "no invites into it" no api alice b POST /invites '{"name":"eve","roles":["member"],"days":1}'
check "invites into the first network as ever" yes api alice agent POST /invites '{"name":"eve","roles":["member"],"days":1}'
check "devices aren't added there" no api alice b POST /pair
check "it isn't left from afar" no api alice agent DELETE /machine/networks/b
check "what it takes to join isn't for the app's user" no x bob sh -c "adduser -D u 2>/dev/null; su u -c 'curl -sf --unix-socket /run/ratlines/b.sock http://agent/network-offer'"

echo
echo "=== a revoked machine is out of it too ==="
OLD=$(x alice jq -r .key /var/lib/ratlines/networks/b/owner.cert)
check "alice revokes alice2" yes api alice agent POST /devices/alice2/revoke
newkey() { k=$(x alice jq -r .key /var/lib/ratlines/networks/b/owner.cert); [ "$k" != "$OLD" ] && [ "$k" = "$(x alice jq -r .key /var/lib/ratlines/owner.cert)" ]; }
eventually "her new key is in both networks" 90 newkey
eventually "alice2 is gone from the private network" 120 hasnames alice b "alice alicelap"
check "alice doesn't reach it there" no x alice ping -c1 -W2 "$A2"

echo
echo "=== a new identity starts with it ==="
x dave env SUDO_USER= ratlines-agent -for-user root -owner-name dave -name dave -setup start > "$WORK/dave.out" 2>&1
eventually "dave is set up" 60 api dave agent GET /identity
check "his first network is the private one" yes bash -c "[ \$(docker exec $P-dave curl -s --unix-socket /run/ratlines/agent.sock http://agent/status | jq .private) = true ]"
check "nobody is invited there" no api dave agent POST /invites '{"name":"erin","roles":["member"],"days":1}'
x dave ratlines-agent -also-start -name dave -control-owner root > "$WORK/start.out" 2>&1
eventually "he starts a network to share" 60 api dave b GET /invites  # inviting is switched on last
sleep 5
INV=$(api dave b POST /invites '{"name":"erin","roles":["member"],"days":1}' | jq -r .code)
[ -n "$INV" ] && [ "$INV" != null ] && ok "and invites erin there" || bad "no invite"
x erin ratlines-agent -for-user root -name erin -setup invite "$INV" > "$WORK/erin.out" 2>&1 || cat "$WORK/erin.out"
eventually "erin is in (network B)" 60 api erin b GET /identity
check "with a private network of her own first" yes bash -c "[ \$(docker exec $P-erin curl -s --unix-socket /run/ratlines/agent.sock http://agent/status | jq .private) = true ]"
check "dave's and erin's private networks differ" no bash -c "[ '$(netkey dave /var/lib/ratlines/p2p.json)' = '$(netkey erin /var/lib/ratlines/p2p.json)' ]"
eventually "dave and erin see each other in B" 120 hasnames dave b "dave erin"
check "erin isn't in dave's private network" yes hasnames dave agent "dave"
check "a person's one ID in both" yes x erin sh -c '[ "$(jq -r .owner /var/lib/ratlines/owner.cert)" = "$(jq -r .owner /var/lib/ratlines/networks/b/owner.cert)" ]'
D=$(x dave jq -r .mesh_ip $PRIV); D=10.101.${D#10.44.}
eventually "erin reaches dave ($D)" 120 x erin ping -c1 -W2 "$D"

echo
echo "=== take with it ==="
add dave dave2 '{"roles":["member"]}'
add dave davelap '{"roles":["member"],"mobile":true}'
eventually "dave's private network has all three" 120 hasnames dave agent "dave dave2 davelap"
check "dave2 isn't in B by itself" yes hasnames dave b "dave erin"
comp() { api dave agent GET /machine/networks/b/companions | jq -e 'length == 2 and all(.[]; .in == false and (.error // "") == "")'; }
eventually "both can be taken into B" 90 comp
api dave agent POST /machine/networks/b/take '{"devices":["dave2"]}' > "$WORK/take.out"
check "dave takes dave2" yes jq -e 'length == 1 and (.[0].error // "") == ""' "$WORK/take.out"
eventually "erin sees dave2 in B, not davelap" 90 hasnames erin b "dave dave2 erin"
D2=$(x dave2 jq -r .mesh_ip $PRIV); D2=10.101.${D2#10.44.}
eventually "erin reaches dave2 ($D2)" 120 x erin ping -c1 -W2 "$D2"
api dave agent POST /machine/networks/b/take '{"devices":["davelap","dave2","erin"]}' > "$WORK/take.out"
check "then davelap, a mobile one" yes jq -e '.[0].device == "davelap" and (.[0].error // "") == ""' "$WORK/take.out"
check "dave2 again changes nothing" yes jq -e '(.[1].error // "") == ""' "$WORK/take.out"
check "erin's machine isn't his to take" yes jq -e '.[2].error != null' "$WORK/take.out"
eventually "davelap is in B" 90 hasnames erin b "dave dave2 davelap erin"
check "without an owner key" no x davelap test -e /var/lib/ratlines/networks/b/owner.key
check "a mobile one takes nobody" no api davelap agent POST /machine/networks/b/take '{"devices":["dave2"]}'
check "the private network isn't taken into" no api dave agent POST /machine/networks/a/take '{"devices":["dave2"]}'
check "erin isn't in dave's private network still" yes hasnames dave agent "dave dave2 davelap"

echo
echo "=== panic reaches all of a machine's networks ==="
x erin curl -s --unix-socket /run/ratlines/agent.sock -X POST http://agent/panic >/dev/null 2>&1
eventually "erin's keys are gone, in both" 60 x erin sh -c '[ ! -e /var/lib/ratlines/owner.key ] && [ ! -e /var/lib/ratlines/networks/b/owner.key ]'
eventually "dave sees erin revoked" 60 hasnames dave b "dave dave2 davelap"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
