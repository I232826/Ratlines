#!/usr/bin/env bash
# Replacing an owner key after a lost device (no coordinator).
#
# rafe starts a network on his laptop (which holds the network's anchor),
# restores his identity onto his PC and phone from a backup, and invites
# mara. His phone is lost: he revokes it, and his laptop gets him a new
# owner key. Checks: the new key certified by the anchor; his PC fetches
# it; his PC and mara still count; whoever holds the phone (and the old
# key, or the old backup) can't add a device; a new backup works.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-su0
IMAGE=ratlines-test:latest
P=ratlines-su0
PASS=0
FAIL=0
ALL="laptop pc phone mara thief tab"
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in $ALL; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
run_agent() { # name state-dir
  docker run -d --name "$P-$1" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$1:/state" "$IMAGE" \
    ratlines-agent -name "$2" -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-$1:51820" -sync-interval 3s >/dev/null
}
restore() { # dir name backup
  mkdir -p "$WORK/$1"
  docker run --rm -v "$WORK:/w" alpine:3.20 cp "/w/$3" "/w/$1/id.backup"
  docker run --rm --network "$NET" -e RATLINES_PASSPHRASE= -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state -restore-backup /state/id.backup -name "$2" > "$WORK/$1.restore" 2>&1
}
ownerkey() { api "$1" GET /identity | jq -r .key; }
sees() { api "$1" GET /status | jq -e --arg d "$2" '[.peers[]?.name] | index($d) != null' >/dev/null; }
inview() { api "$1" GET /devices | jq -e --arg d "$2" '[.[]?.name] | index($d) != null' >/dev/null; }

echo "=== building ==="
mkdir -p "$CTX/bin" "$WORK/laptop" "$WORK/mara"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.97.0/24 "$NET" >/dev/null || exit 1

echo
echo "=== rafe: laptop, PC, phone; mara ==="
docker run --rm -v "$WORK/laptop:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name laptop -owner-name rafe >/dev/null 2>&1
run_agent laptop laptop
eventually "his laptop runs, carrying his identity" 30 bash -c "docker exec $P-laptop curl -sf --unix-socket /state/agent.sock http://agent/identity | jq -e .carries"
docker exec -e RATLINES_PASSPHRASE= "$P-laptop" ratlines-agent -state-dir /state -backup /state/id.backup >/dev/null 2>&1
docker cp "$P-laptop:/state/id.backup" "$WORK/old.backup" >/dev/null
for d in pc phone; do
  restore "$d" "$d" old.backup
  grep -q "Restored" "$WORK/$d.restore" && ok "his $d carries his identity (from the backup)" || bad "restore $d: $(tail -2 "$WORK/$d.restore")"
  run_agent "$d" "$d"
done
sleep 5
CODE=$(api laptop POST /invites '{"name":"mara","roles":["member"],"days":1}' | jq -r .code)
docker run --rm --network "$NET" -v "$WORK/mara:/state" "$IMAGE" ratlines-agent -state-dir /state -accept-invite "$CODE" -name mara-laptop > "$WORK/mara.out" 2>&1
grep -q "You're in as mara" "$WORK/mara.out" && ok "mara is in" || bad "accept: $(tail -3 "$WORK/mara.out")"
run_agent mara mara-laptop
eventually "the laptop sees his PC, phone and mara" 90 bash -c "$(declare -f api sees); P=$P; sees laptop pc && sees laptop phone && sees laptop mara-laptop"
OLD=$(ownerkey laptop)
[ -n "$OLD" ] && [ "$(ownerkey pc)" = "$OLD" ] && ok "one owner key on all his devices" || bad "keys differ: $OLD / $(ownerkey pc)"

echo
echo "=== the phone is lost ==="
check "he revokes it from the laptop" yes api laptop POST /devices/phone/revoke
newkey() { k=$(ownerkey laptop); [ -n "$k" ] && [ "$k" != "$OLD" ]; }
eventually "his laptop has a new owner key" 30 newkey
NEW=$(ownerkey laptop)
check "certified by the network's anchor, succeeding the old one" yes docker exec "$P-laptop" jq -e --arg o "$OLD" '.succeeds.key == $o and .owner_name == "rafe"' /state/owner.cert
pcnew() { [ "$(ownerkey pc)" = "$NEW" ]; }
eventually "his PC fetched it from the laptop" 90 pcnew
check "his PC knows the old key is retired" yes docker exec "$P-pc" jq -e --arg o "$OLD" 'map(.old) | index($o) != null' /state/successions.json
check "mara's laptop too (gossip)" yes bash -c "sleep 10; docker exec $P-mara jq -e --arg o '$OLD' 'map(.old) | index(\$o) != null' /state/successions.json"
check "his PC still counts" yes sees laptop pc
check "mara still counts" yes sees laptop mara-laptop
eventually "mara still reaches his laptop" 30 docker exec "$P-mara" ping -c1 -W2 10.44.0.1

echo
echo "=== whoever has the phone (or the old backup) ==="
restore thief thief old.backup
run_agent thief thief
sleep 25
check "a device the old key certified isn't let in (laptop)" no inview laptop thief
check "nor at mara's" no inview mara thief
check "nor does it reach anyone" no docker exec "$P-thief" ping -c1 -W2 10.44.0.1
docker rm -f "$P-thief" >/dev/null 2>&1

echo
echo "=== a new backup works ==="
docker exec -e RATLINES_PASSPHRASE= "$P-laptop" ratlines-agent -state-dir /state -backup /state/new.backup >/dev/null 2>&1
docker cp "$P-laptop:/state/new.backup" "$WORK/new.backup" >/dev/null
restore tab tab new.backup
run_agent tab tab
eventually "his tablet, from the new backup, is in" 90 bash -c "$(declare -f api inview); P=$P; inview laptop tab"
eventually "and reaches his laptop" 60 docker exec "$P-tab" ping -c1 -W2 10.44.0.1

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
