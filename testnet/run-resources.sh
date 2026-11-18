#!/usr/bin/env bash
# Exclusive resources, end to end: a shared gaming PC.
#
#   mesh:  coordinator, rig (the gaming PC: a "Sunshine" echo server on
#          its own LAN address), anna (co-owner), dora (member), eve (guest)
#
#   resource "rig": share "sunshine" (port 47989 on the rig itself),
#     classes: co-owners (anna) > members (3 h a week), volunteer mode,
#     1 minute's warning, idle release after 1 minute.
#
# Checks: only the holder reaches the share; booking needs the machine to
# be offered; a higher class takes over after the warning and the open
# stream of the one it ends is cut; idle sessions are released; taking
# the offer back ends guests' sessions; weekly hours and classes hold.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-rs
LAN=ratlines-rs-lan
IMAGE=ratlines-test:latest
P=ratlines-rs
NODES="rig anna dora eve"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
docker network create --subnet 172.31.86.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 192.168.79.0/24 "$LAN" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([rig]=1 [anna]=2 [dora]=3 [eve]=4) ROLE=([rig]=gamepc [anna]=member [dora]=member [eve]=guest)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "gamepc"}, {"name": "member"}, {"name": "guest"}],
 "netshares": [
  {"name": "sunshine", "via": "rig", "kind": "port", "target": "192.168.79.5", "ports": ["47989/tcp"], "address": "10.45.50.50"}
 ],
 "resources": [
  {"name": "rig", "device": "rig", "shares": ["sunshine"],
   "classes": [{"name": "co-owners", "for": ["device:anna"]}, {"name": "members", "for": ["member"], "weekly_hours": 3}],
   "volunteer": true, "warn_minutes": 1, "idle_release_minutes": 1}
 ]},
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
start rig --sysctl net.ipv4.ip_forward=1
docker network connect --ip 192.168.79.5 "$LAN" "$P-rig"
# "Sunshine": an echo server on the rig's own LAN address.
docker exec -d "$P-rig" sh -c 'nc -lk -s 192.168.79.5 -p 47989 -e /bin/cat'
for n in anna dora eve; do start "$n"; done

cli()   { docker exec "$P-$1" ratlines-agent -state-dir /state "${@:2}"; }
reach() { docker exec "$P-$1" sh -c 'echo hi | nc -w 2 10.45.50.50 47989 | grep -q hi'; }
held_by() { cli "$1" -resources | grep -q "$2"; }

echo
echo "=== booking needs the machine to be offered ==="
eventually "dora sees the rig" 30 held_by dora "rig on rig"
check "it isn't offered yet" yes held_by dora "not offered right now"
check "dora can't book it now" no cli dora -book rig:30
check "eve (guest) is in no class" no cli eve -book rig:30
check "nobody reaches sunshine yet" no reach dora

echo
echo "=== offered: dora books, only dora gets in ==="
cli rig -offer on >/dev/null
eventually "the rig is offered" 20 held_by dora "free"
check "dora books 30 min" yes cli dora -book rig:30
eventually "dora reaches sunshine" 30 reach dora
check "anna doesn't (not her session)" no reach anna
check "eve doesn't" no reach eve
check "the gateway counts dora's traffic" yes sh -c "docker exec $P-rig iptables -L RL-NS-ACCT -nvx | grep -q 10.44.0.3"
check "weekly hours: 200 more minutes is over 3 h" no cli dora -book "rig:200" -at "$(date -d '+2 hours' '+%Y-%m-%d %H:%M')"

echo
echo "=== a co-owner takes over after the warning, the stream is cut ==="
docker exec -d "$P-dora" sh -c '(while sleep 1; do echo ping; done) | nc 10.45.50.50 47989 > /tmp/stream.log'
eventually "dora's stream runs" 15 sh -c "[ \$(docker exec $P-dora sh -c 'wc -l < /tmp/stream.log') -gt 2 ]"
OUT=$(cli anna -book rig:30); echo "    $OUT"
[[ $OUT == booked* ]] && ok "anna's booking is taken (it starts after a minute's warning)" || bad "anna couldn't book: $OUT"
check "dora is told when her session ends" yes held_by dora "in use by\|yours until"
eventually "anna holds it (after the warning)" 100 reach anna
check "dora is out" no reach dora
a=$(docker exec "$P-dora" sh -c 'wc -l < /tmp/stream.log'); sleep 4; b=$(docker exec "$P-dora" sh -c 'wc -l < /tmp/stream.log')
[ "$a" = "$b" ] && ok "dora's open stream was cut ($a lines, no more)" || bad "dora's stream still flows ($a → $b)"

echo
echo "=== idle sessions are released ==="
eventually "anna's idle session is released" 150 held_by anna "free"
check "anna no longer reaches sunshine" no reach anna

echo
echo "=== the owner takes the machine back ==="
check "dora books again" yes cli dora -book rig:20
eventually "dora is back in" 30 reach dora
cli rig -offer off >/dev/null
eventually "taking the offer back ends her session" 30 held_by dora "not offered right now"
check "dora is out" no reach dora
check "dora can't book while it's not offered" no cli dora -book rig:20

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
