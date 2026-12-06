#!/usr/bin/env bash
# One's own device becomes co-owned where the network they share isn't its
# first: set up anew, ann's machines are in her private network first and
# in network B (hers, with bea) next to it. ann2 becomes ann's and bea's:
# in B it takes an identity of its own, and its first network becomes a
# private network of its own; ann's private network drops it. Also: the
# shares of upkeep and booking hours, proposing an offer, handing it back.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-ol0
IMAGE=ratlines-test:latest
P=ratlines-ol0
PASS=0
FAIL=0
ALL="ann ann2 bea"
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
docker network create --subnet 172.31.92.0/24 "$NET" >/dev/null || exit 1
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
step() { api "$1" b POST /coown/ann2 "{\"kind\":\"$2\",\"body\":$3}" | jq -r '.id? // empty' 2>/dev/null; }
seen() { api "$1" b GET /coown | jq -e ".[] | select(.device == \"ann2\") | $2"; }
id() { x "$1" jq -r .owner /var/lib/ratlines/networks/b/owner.cert; }

echo
echo "=== ann: her private network, network B with bea, ann2 in both ==="
x ann ratlines-agent -for-user root -owner-name ann -name ann -setup start >/dev/null 2>&1
eventually "ann is set up" 60 api ann agent GET /invites  # inviting is switched on last
x ann ratlines-agent -also-start -name ann -control-owner root >/dev/null 2>&1
eventually "she starts network B" 60 api ann b GET /invites  # inviting is switched on last
CODE=$(api ann agent POST /pair | jq -r .code)
docker exec -d "$P-ann2" sh -c "ratlines-agent -for-user root -name ann2 -setup join '$CODE' >/tmp/join.log 2>&1"
for _ in $(seq 60); do api ann agent GET /pair 2>/dev/null | jq -e .joined >/dev/null && break; sleep 1; done
api ann agent POST /pair/approve '{"roles":["member"]}' >/dev/null
eventually "ann2 is hers, in her private network" 90 hasnames ann agent "ann ann2"
eventually "ann takes ann2 into B" 120 bash -c "docker exec $P-ann curl -sf --unix-socket /run/ratlines/agent.sock -X POST -H 'Content-Type: application/json' -d '{\"devices\":[\"ann2\"]}' http://agent/machine/networks/b/take | jq -e '.[0].error == null'"
sleep 5
INV=$(api ann b POST /invites '{"name":"bea","roles":["member"],"days":1}' | jq -r .code)
x bea ratlines-agent -for-user root -name bea -setup invite "$INV" >/dev/null 2>&1
eventually "B has ann, ann2 and bea" 150 hasnames bea b "ann ann2 bea"
A=$(id ann); B=$(id bea)
check "ann2's first network is ann's private one" yes bash -c "[ \$(docker exec $P-ann2 jq -r .private /var/lib/ratlines/p2p.json) = '$A' ]"

echo
echo "=== founding it in B ==="
check "ann allows it from her machine" yes api ann b PUT /machines/ann2/manage/coown/open '{"open":true,"own":true}'
SPECS=$(api ann b GET /machines/ann2/manage/machine/specs | jq -c '[.[] | select(.kind == "Processor")]')
[ "$SPECS" != "[]" ] && [ -n "$SPECS" ] && ok "its parts are filled in ($SPECS)" || { bad "no parts"; SPECS='[{"kind":"x","spec":"x"}]'; }
CH="{\"title\":\"ann2 for two\",\"currency\":\"EUR\",\"neutral\":\"\",\"parts\":$SPECS,\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":7500},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":2500}]}"
FID=$(step ann found "$CH")
[ -n "$FID" ] && ok "ann founds it, nobody else settles disputes: two people" || bad "founding: $(api ann b POST /coown/ann2 "{\"kind\":\"found\",\"body\":$CH}" 2>&1)"
eventually "bea sees it" 90 seen bea '.state.charter.title == "ann2 for two"'
step bea sign "{\"ID\":\"$FID\"}" >/dev/null
other() { [ "$(id ann2)" != "$A" ]; }
eventually "ann2 has an identity of its own in B" 150 other
own() { o=$(x ann2 jq -r .private /var/lib/ratlines/p2p.json); [ -n "$o" ] && [ "$o" != null ] && [ "$o" != "$A" ]; }
eventually "and a private network of its own first" 120 own
eventually "ann's private network drops it" 120 hasnames ann agent "ann"
eventually "everyone sees it in B" 120 hasnames bea b "ann ann2 bea"
check "nobody changes it alone" yes bash -c "[ \$(docker exec $P-ann2 curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/ratlines/agent.sock -X POST http://agent/machine/restart) = 403 ]"

echo
echo "=== shares: booking hours and proposing an offer ==="
P1=$(step ann propose '{"what":"do","note":"PUT /offers/storage","do":{"method":"PUT","path":"/offers/storage","body":{"gb":2,"for":[]}}}')
eventually "bea sees the proposal" 60 seen bea ".state.proposals[] | select(.id == \"$P1\")"
step bea vote "{\"proposal\":\"$P1\",\"yes\":true}" >/dev/null
eventually "both agree: it offers storage" 60 bash -c "docker exec $P-ann2 curl -s --unix-socket /run/ratlines/b.sock http://agent/offers | jq -e '.storage.gb == 2'"
check "each co-owner has their share for storage" yes bash -c "docker exec $P-ann2 curl -s --unix-socket /run/ratlines/b.sock http://agent/offers | jq -e '[.grants[] | select(.id == \"coowners-storage\")] | length == 1'"

echo
echo "=== handed back to ann ==="
G=$(step bea propose "{\"what\":\"give\",\"owner\":\"$A\"}")
step ann vote "{\"proposal\":\"$G\",\"yes\":true}" >/dev/null
given() { [ "$(id ann2)" = "$A" ]; }
eventually "ann2 is ann's own again in B" 150 given

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
