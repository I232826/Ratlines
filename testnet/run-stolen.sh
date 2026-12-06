#!/usr/bin/env bash
# A co-owned machine is stolen.
#
# ann, bea and cem own box. One of them cuts it off: every device drops it,
# though the thief has root on it, restarts it, gives its identity another
# key and lets a friend in with it; a device that comes later drops them
# too. Two of three bring it back; who was removed can't cut it off.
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
ALL="ann bea cem nils box thief late"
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
docker network create --subnet 172.31.94.0/24 "$NET" >/dev/null || exit 1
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
first() { docker exec -d "$P-$1" sh -c "ratlines-agent -name $1 -state-dir /var/lib/ratlines -p2p-config /var/lib/ratlines/p2p.json -control-socket /run/ratlines/agent.sock -port 51820 -advertise $P-$1:51820 -sync-interval 3s >/tmp/first.log 2>&1"; }
# step WHO KIND BODY: a step about box; prints its ID (or the error)
step() { api "$1" agent POST /coown/box "{\"kind\":\"$2\",\"body\":$3}" | jq -r '.id? // empty' 2>/dev/null; }
says() { api "$1" agent POST /coown/box "{\"kind\":\"$2\",\"body\":$3}" 2>&1; }
seen() { api "$1" agent GET /coown | jq -e ".[] | select(.device == \"box\") | $2"; }
onbox() { x box curl -s -o /dev/null -w '%{http_code}' --unix-socket "/run/ratlines/$1.sock" -X "$2" -H 'Content-Type: application/json' ${4:+--data "$4"} "http://agent$3"; }
id() { x "$1" jq -r .owner /var/lib/ratlines/owner.cert; }

echo
echo "=== the people and the machine ==="
x ann ratlines-agent -state-dir /var/lib/ratlines -start-network -name ann -owner-name ann >/dev/null 2>&1
first ann
eventually "ann's network runs" 30 api ann agent GET /invites  # inviting is switched on last
for p in bea cem nils; do
  INV=$(api ann agent POST /invites "{\"name\":\"$p\",\"roles\":[\"member\"],\"days\":1}" | jq -r .code)
  x $p ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name $p >/dev/null 2>&1
  first $p
done
INV=$(api ann agent POST /invites '{"name":"box","roles":["member"],"days":1}' | jq -r .code)
x box ratlines-agent -for-user root -name box -setup invite "$INV" > "$WORK/box.out" 2>&1 || cat "$WORK/box.out"
eventually "box runs, in its private network and theirs" 60 api box b GET /identity
eventually "everyone sees everyone" 120 hasnames cem agent "ann bea box cem nils"
A=$(id ann); B=$(id bea); C=$(id cem); N=$(id nils)


echo
echo "=== founding ==="
CH="{\"title\":\"the box\",\"currency\":\"EUR\",\"neutral\":\"$N\",\"parts\":[{\"kind\":\"GPU\",\"spec\":\"RX 7600, 8 GB\"}],\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":50000},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":30000},{\"owner\":\"$C\",\"name\":\"cem\",\"paid\":20000}]}"
x box curl -s --unix-socket /run/ratlines/b.sock -X PUT -d '{"open":true}' http://agent/coown/open
FID=$(step ann found "$CH")
step bea sign "{\"ID\":\"$FID\"}" >/dev/null; step cem sign "{\"ID\":\"$FID\"}" >/dev/null
eventually "box is co-owned" 60 seen ann '.state.active'
eventually "its key is replaced first" 60 x box sh -c 'grep -q "rekeyed\":true" /var/lib/ratlines/networks/b/coown-local.json'
rolled() { x "$1" jq -e --argjson n "$2" '[.rolls[] | select((.members | length) == $n and (.signed | length) >= 2)] | length > 0' /var/lib/ratlines/owner-cuts.json; }
eventually "who owns it is signed by its owners, and known" 180 rolled ann 3
eventually "to bea too" 120 rolled bea 3
BIP=$(x box jq -r .mesh_ip $PRIV)
eventually "nils reaches box ($BIP)" 60 x nils ping -c1 -W2 "$BIP"
dropped() { api "$1" agent GET /devices | jq -e --arg n "$2" '.[] | select(.name == $n) | .quarantined == true'; }

echo
echo "=== stolen ==="
step bea cutoff '{"reason":"stolen"}' >/dev/null
eventually "ann's device drops it" 60 dropped ann box
eventually "nils' too, who owns nothing of it" 60 dropped nils box
eventually "nils doesn't reach it" 30 bash -c "! docker exec $P-nils ping -c1 -W2 $BIP"
check "ann sees who cut it off" yes seen ann ".cut.by == \"$B\" and .cut.need == 2"
x box sh -c 'for p in /proc/[0-9]*; do tr "\\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*ratlines-agent .*networks/b" && kill -KILL $(basename $p); done; rm -f /var/lib/ratlines/networks/b/owner-cuts.json /var/lib/ratlines/networks/b/devices.json /var/lib/ratlines/coown.lock; rm -f /var/lib/ratlines/networks/b/coown*.json'
sleep 25
check "box wiped of it and restarted: still dropped" yes dropped nils box
check "and not reached" no x nils ping -c1 -W2 "$BIP"

echo
echo "=== the thief uses its identity ==="
INV=$(api box b POST /invites '{"name":"friend","roles":["member"],"days":1}' | jq -r .code)
[ -n "$INV" ] && [ "$INV" != null ] && ok "box (as the thief has it) makes an invite" || bad "no invite: $INV"
x thief ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name thief >"$WORK/thief.out" 2>&1
if grep -q "You're in" "$WORK/thief.out"; then
  first thief
  eventually "the friend let in with it is dropped by ann" 90 dropped ann thief
  eventually "and by nils" 60 dropped nils thief
  TIP=$(x thief jq -r .mesh_ip /var/lib/ratlines/p2p.json)
  check "and reaches nobody" no x nils ping -c1 -W2 "$TIP"
else echo "  (the thief's friend couldn't join: $(tail -1 "$WORK/thief.out"))"; fi
INV=$(api nils agent POST /invites '{"name":"late","roles":["member"],"days":1}' | jq -r .code)
x late ratlines-agent -state-dir /var/lib/ratlines -accept-invite "$INV" -name late >/dev/null 2>&1
first late
eventually "a device that comes later drops box too" 120 dropped late box

echo
echo "=== brought back ==="
step ann lift 'null' >/dev/null
sleep 10
check "one doesn't" yes dropped nils box
check "not a stranger" yes bash -c "! docker exec $P-nils curl -s --unix-socket /run/ratlines/agent.sock -X POST -H 'Content-Type: application/json' -d '{\"kind\":\"lift\"}' http://agent/coown/box | grep -q delivered"
step cem lift 'null' >/dev/null
eventually "two of three do" 90 bash -c "! docker exec $P-nils curl -s --unix-socket /run/ratlines/agent.sock http://agent/devices | jq -e '.[] | select(.name == \"box\") | .quarantined == true'"
eventually "nils reaches box again" 120 x nils ping -c1 -W2 "$BIP"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
