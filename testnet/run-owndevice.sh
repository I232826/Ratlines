#!/usr/bin/env bash
# Someone's own device becomes co-owned.
#
# ann's machine ann2 becomes hers and bea's: founded as it is, signed by
# both; it waits for another of ann's computers, then takes an identity of
# its own. It keeps its place in the network; ann's keys it knew are
# replaced, dana (whom it let in) stays, and it leaves ann's private
# network. A device with the network's root key can't.
#
# Also: taking an offline device off the list, not showing that one's
# devices are on, and the network's inventory.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-ow0
IMAGE=ratlines-test:latest
P=ratlines-ow0
PASS=0
FAIL=0
ALL="ann ann2 bea nils dana"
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
docker network create --subnet 172.31.93.0/24 "$NET" >/dev/null || exit 1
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
first() { docker exec -d "$P-$1" sh -c "while :; do ratlines-agent -name $1 -state-dir /var/lib/ratlines -p2p-config /var/lib/ratlines/p2p.json -control-socket /run/ratlines/agent.sock -port 51820 -advertise $P-$1:51820 -sync-interval 3s >>/tmp/first.log 2>&1; sleep 1; done"; }
step() { api "$1" agent POST /coown/ann2 "{\"kind\":\"$2\",\"body\":$3}" | jq -r '.id? // empty' 2>/dev/null; }
seen() { api "$1" agent GET /coown | jq -e ".[] | select(.device == \"ann2\") | $2"; }
id() { x "$1" jq -r .owner /var/lib/ratlines/owner.cert; }
key() { x "$1" jq -r .key /var/lib/ratlines/owner.cert; }
hash() { x "$1" sha256sum "/var/lib/ratlines/$2" 2>/dev/null | cut -d' ' -f1; }

echo
echo "=== ann's two machines, bea, nils, and dana (let in by ann2) ==="
x ann ratlines-agent -state-dir /var/lib/ratlines -start-network -name ann -owner-name ann >/dev/null 2>&1
first ann
eventually "ann's network runs" 30 api ann agent GET /invites  # inviting is switched on last
SHORT=$(api ann agent POST /pair | jq -r .short)
check "ann shows a short code: five words, three numbers" yes bash -c "[ \$(echo '$SHORT' | wc -w) = 8 ]"
# Typed as someone would: unquoted, the words cut to four letters.
TYPED=$(echo "$SHORT" | awk '{for (i = 1; i <= NF; i++) printf "%s ", (i <= 5 ? substr($i, 1, 4) : $i)}')
docker exec -d "$P-ann2" sh -c "ratlines-agent -state-dir /var/lib/ratlines -name ann2 -join $TYPED >/tmp/join.log 2>&1"
eventually "ann2 finds the long code nearby" 120 x ann2 grep -q 'Found it' /tmp/join.log
for _ in $(seq 60); do api ann agent GET /pair 2>/dev/null | jq -e .joined >/dev/null && break; sleep 1; done
api ann agent POST /pair/approve '{"roles":["member"]}' >/dev/null
eventually "ann2 is hers" 60 x ann2 test -s /var/lib/ratlines/p2p.json
first ann2
for p in bea nils; do
  INV=$(api ann agent POST /invites "{\"name\":\"$p\",\"roles\":[\"member\"],\"days\":1}" | jq -r .code)
  x $p ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name $p >/dev/null 2>&1
  first $p
done
sleep 5
INV=$(api ann2 agent POST /invites '{"name":"dana","roles":["member"],"days":1}' | jq -r .code)
x dana ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name dana >/dev/null 2>&1
first dana
eventually "everyone sees everyone" 150 hasnames bea agent "ann ann2 bea dana nils"
eventually "ann's private network has both" 300 hasnames ann b "ann ann2"
A=$(id ann); B=$(id bea); N=$(id nils); K0=$(key ann); CLOUD=$(hash ann cloud.key); C2=$(hash ann2 cloud.key); WG=$(x ann2 sha256sum /var/lib/ratlines/private.key)
check "ann2 has ann's identity and cloud key" yes bash -c "[ '$(id ann2)' = '$A' ] && [ '$CLOUD' = '$C2' ]"

echo
echo "=== founding it as it is ==="
x ann sh -c 'mkdir -p /var/lib/ratlines.x && cp -a /var/lib/ratlines/network-anchor /var/lib/ratlines.x/'
x ann2 test ! -e /var/lib/ratlines/network-anchor && ok "only ann holds the network's root key" || bad "root key"
docker cp "$P-ann:/var/lib/ratlines/network-anchor" "$WORK/anchor" && docker cp "$WORK/anchor" "$P-ann2:/var/lib/ratlines/network-anchor" && x ann sh -c 'rm -rf /var/lib/ratlines/network-anchor'
ok "(for the test: ann2 holds it, as if it had started the network)"
check "bea can't allow it on ann2" no api bea agent PUT /machines/ann2/manage/coown/open '{"open":true,"own":true}'
check "ann allows it from her other machine" yes api ann agent PUT /machines/ann2/manage/coown/open '{"open":true,"own":true}'
NOONE="{\"title\":\"x\",\"currency\":\"EUR\",\"neutral\":\"\",\"parts\":[{\"kind\":\"RAM\",\"spec\":\"x\"}],\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":1},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":1}]}"
noone() { local out; out=$(api ann agent POST /coown/ann2 "{\"kind\":\"found\",\"body\":$NOONE}" 2>&1); [[ $out == *"settles disputes"* ]]; }
check "with others in the network, someone else settles disputes" yes noone
check "ann2 tells ann its parts" yes bash -c "docker exec $P-ann curl -sf --unix-socket /run/ratlines/agent.sock http://agent/machines/ann2/manage/machine/specs | jq -e 'any(.[]; .kind == \"Processor\")'"
check "not bea" no api bea agent GET /machines/ann2/manage/machine/specs
CH="{\"title\":\"ann2 for two\",\"currency\":\"EUR\",\"neutral\":\"$N\",\"parts\":[{\"kind\":\"RAM\",\"spec\":\"DDR4, 2 x 8 GB\"}],\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":60000},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":40000}]}"
FID=$(step ann found "$CH")
[ -n "$FID" ] && ok "ann founds it" || bad "founding"
eventually "bea sees the terms" 90 seen bea '.state.charter.title == "ann2 for two"'
check "nothing changed yet" yes bash -c "[ '$(id ann2)' = '$A' ]"
x ann sh -c 'kill -STOP $(pidof ratlines-agent)'
step bea sign "{\"ID\":\"$FID\"}" >/dev/null
eventually "all signed, but no other machine of ann's is on: it waits" 60 bash -c "docker exec $P-ann2 curl -s --unix-socket /run/ratlines/agent.sock http://agent/coown | jq -e '.[0].wait | test(\"another of your computers\")'"
check "and is still ann's" yes bash -c "[ '$(id ann2)' = '$A' ]"
x ann sh -c 'kill -CONT $(pidof ratlines-agent)'

echo
echo "=== it takes an identity of its own ==="
other() { [ "$(id ann2)" != "$A" ]; }
eventually "ann2 isn't ann's anymore" 120 other
eventually "its certificate is its own" 60 bash -c "[ \$(docker exec $P-ann2 jq -r .owner /var/lib/ratlines/device.cert) = \$(docker exec $P-ann2 jq -r .owner /var/lib/ratlines/owner.cert) ]"
check "the machine's own keys stayed" yes bash -c "[ '$(x ann2 sha256sum /var/lib/ratlines/private.key)' = '$WG' ]"
check "ann's cloud key is gone from it" no bash -c "[ '$(hash ann2 cloud.key)' = '$C2' ]"
newk() { [ "$(key ann)" != "$K0" ]; }
eventually "ann's owner key is another" 120 newk
newc() { [ "$(hash ann cloud.key)" != "$CLOUD" ]; }
eventually "her cloud key too" 120 newc
eventually "everyone still sees everyone, dana too" 120 hasnames bea agent "ann ann2 bea dana nils"
eventually "ann2 is reached" 60 x bea ping -c1 -W2 "$(x ann2 jq -r .mesh_ip /var/lib/ratlines/p2p.json)"
eventually "ann2 left ann's private network" 90 hasnames ann b "ann"
check "the network's root key went to ann's other machine" yes bash -c "docker exec $P-ann test -s /var/lib/ratlines/network-anchor/signing.key && ! docker exec $P-ann2 test -e /var/lib/ratlines/network-anchor"
check "ann doesn't own it alone: no change from her" no api ann agent PUT /machines/ann2/manage/offers/storage '{"gb":2,"for":[]}'
check "nor on it" yes bash -c "[ \$(docker exec $P-ann2 curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/ratlines/agent.sock -X PUT -d '{\"gb\":2,\"for\":[]}' http://agent/offers/storage) = 403 ]"
P1=$(step ann propose '{"what":"do","do":{"method":"PUT","path":"/offers/storage","body":{"gb":3,"for":[]}}}')
eventually "bea sees the proposal" 60 seen bea ".state.proposals[] | select(.id == \"$P1\")"
step bea vote "{\"proposal\":\"$P1\",\"yes\":true}" >/dev/null
eventually "together they change it" 60 bash -c "docker exec $P-ann2 curl -s --unix-socket /run/ratlines/agent.sock http://agent/offers | jq -e '.storage.gb == 3'"
check "60 % is ann's" yes seen ann '(.state.members[] | select(.name == "ann") | .basis) == 60000'

echo
echo "=== handed back: ann takes it as her own ==="
G=$(step bea propose "{\"what\":\"give\",\"owner\":\"$A\"}")
step ann vote "{\"proposal\":\"$G\",\"yes\":true}" >/dev/null
eventually "ann2 is ann's own again" 120 bash -c "[ \$(docker exec $P-ann2 jq -r .owner /var/lib/ratlines/device.cert) = '$A' ]"
eventually "she changes it alone again" 90 api ann agent PUT /machines/ann2/manage/offers/storage '{"gb":5,"for":[]}'
check "bea doesn't" no api bea agent PUT /machines/ann2/manage/offers/storage '{"gb":6,"for":[]}'

echo
echo "=== taking an offline device off the list ==="
docker rm -f "$P-dana" >/dev/null 2>&1
eventually "dana is off" 200 bash -c "docker exec $P-ann curl -s --unix-socket /run/ratlines/agent.sock http://agent/devices | jq -e '.[] | select(.name == \"dana\") | .offline'"
check "one that's on isn't taken off" no api ann agent DELETE /seen/bea
check "dana is" yes api ann agent DELETE /seen/dana
eventually "gone from the list" 10 bash -c "! docker exec $P-ann curl -s --unix-socket /run/ratlines/agent.sock http://agent/devices | jq -e '.[] | select(.name == \"dana\")'"

echo
echo "=== not showing that one's devices are on ==="
peer() { api "$1" agent GET /status | jq -e --arg n "$2" ".peers[] | select(.name == \$n) | $3"; }
eventually "bea sees nils on" 60 peer bea nils '.online'
check "ann's is a meeting point: hiding it doesn't count" yes api ann agent PUT /owner/settings '{"quiet":true}'
check "nils hides his" yes api nils agent PUT /owner/settings '{"quiet":true}'
eventually "bea isn't shown" 60 peer bea nils '(.online | not) and .quiet'
NK=$(api nils agent GET /status | jq -r .public_key)
eventually "nor pings him (no keepalive)" 60 bash -c "docker exec $P-bea wg show all persistent-keepalive | grep -F '$NK' | grep -q off"
check "but reaches him" yes x bea ping -c1 -W3 "$(x nils jq -r .mesh_ip /var/lib/ratlines/p2p.json)"
check "ann's is shown" yes peer bea ann '.quiet | not'
eventually "ann2, hers again since it was handed back, is hidden too" 60 peer bea ann2 '.quiet'
check "ann shows ann2 alone" yes api ann agent PUT /owner/settings '{"quiet_devices":{"ann2":"show"}}'
eventually "bea sees ann2 again" 60 peer bea ann2 '.quiet | not'
check "the others still hidden" yes peer bea nils '.quiet'
check "not a choice" no api ann agent PUT /owner/settings '{"quiet_devices":{"ann2":"maybe"}}'
check "ann2 like the rest again" yes api ann agent PUT /owner/settings '{"quiet_devices":{"ann2":""}}'
eventually "hidden again" 60 peer bea ann2 '.quiet'

echo
echo "=== the inventory ==="
IT=$(api ann agent POST /inventory '{"name":"old router","kind":"network","where":"cellar","status":"spare"}' | jq -r .id)
[ -n "$IT" ] && ok "ann enters a thing" || bad "entering"
inv() { api "$1" agent GET /inventory | jq -e "$2"; }
eventually "bea sees it" 60 inv bea '.[] | select(.name == "old router") | (.mine | not) and .whose == "ann"'
check "nothing is in it by itself" yes inv bea 'length == 1'
check "bea doesn't remove it" no api bea agent DELETE "/inventory/$IT"
check "nor change it" no api bea agent POST /inventory "{\"id\":\"$IT\",\"name\":\"mine now\"}"
api nils agent POST /inventory '{"name":"drill","status":"lent","lent_to":"bea"}' >/dev/null
eventually "nils' drill, lent to bea" 60 inv ann '.[] | select(.name == "drill") | .lent_to == "bea"'
api ann agent POST /inventory "{\"id\":\"$IT\",\"name\":\"old router\",\"status\":\"broken\"}" >/dev/null
eventually "ann changes hers (broken is its condition)" 60 inv bea '.[] | select(.name == "old router") | .condition == "broken"'
check "ann removes it" yes api ann agent DELETE "/inventory/$IT"
eventually "gone everywhere, the drill stays" 60 inv bea 'length == 1 and .[0].name == "drill"'
CLI=$(x nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory add "ladder" kind=tool status=spare)
check "the command line enters things" yes bash -c "docker exec $P-nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory list ladder | grep -q spare"
check "and changes them" yes bash -c "docker exec $P-nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory set $CLI status=broken && docker exec $P-nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory list ladder | grep -q broken"
check "and takes them off" yes bash -c "docker exec $P-nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory rm $CLI && ! docker exec $P-nils ratlines-agent -state-dir /var/lib/ratlines -control-socket /run/ratlines/agent.sock -inventory list | grep -q ladder"
check "it's kept encrypted" no x bea grep -q drill /var/lib/ratlines/inventory.json

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
