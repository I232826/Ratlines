#!/usr/bin/env bash
# True co-ownership of a machine.
#
# ann, bea and cem own "box" together; nils settles disputes. box has an
# identity of its own (-setup invite: its private network first, theirs
# next to it). Checks: founding takes everyone's signature, nobody changes
# the machine alone (not on it, not through its other agent), a majority
# does, the machine carries it out once; a step waits while the machine is
# off; a removed co-owner has no rights but a veto until paid.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-co0
IMAGE=ratlines-test:latest
P=ratlines-co0
PASS=0
FAIL=0
ALL="ann bea cem nils box"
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
docker network create --subnet 172.31.96.0/24 "$NET" >/dev/null || exit 1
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
# vote WHO PROPOSAL yes|no: once WHO's machine has the proposal (on a slow
# host it takes a moment to get there).
vote() { local i; for i in $(seq 60); do seen "$1" ".state.proposals[] | select(.id == \"$2\")" >/dev/null 2>&1 && break; sleep 1; done
  step "$1" vote "{\"proposal\":\"$2\",\"yes\":$3}" >/dev/null; }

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
CH="{\"title\":\"the box\",\"currency\":\"EUR\",\"neutral\":\"$N\",\"parts\":[{\"kind\":\"GPU\",\"spec\":\"RX 7600, 8 GB\"},{\"kind\":\"RAM\",\"spec\":\"DDR4, 2 x 8 GB\",\"owners\":[{\"owner\":\"$C\",\"paid\":4000}]}],\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":50000},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":30000},{\"owner\":\"$C\",\"name\":\"cem\",\"paid\":20000}]}"
check "not without allowing it on the machine" yes bash -c "echo '$(says ann found "$CH")' | grep -q 'allow it'"
x box curl -s --unix-socket /run/ratlines/b.sock -X PUT -d '{"open":true}' http://agent/coown/open
FID=$(step ann found "$CH")
[ -n "$FID" ] && ok "ann founds it" || bad "founding: $(says ann found "$CH")"
eventually "bea sees the terms" 90 seen bea '.state.charter.title == "the box"'
check "nothing is decided yet" yes bash -c "echo '$(says ann propose '{"what":"sell"}')' | grep -q 'signed'"
step bea sign "{\"ID\":\"$FID\"}" >/dev/null
eventually "cem sees them" 90 seen cem '.state.charter.title == "the box"'
check "still not active with cem missing" yes seen cem '.state.active == false'
check "changes on box are as before" yes bash -c "[ '$(onbox b PUT /offers/storage '{"gb":1,"for":[]}')' -lt 300 ]"
step cem sign "{\"ID\":\"$FID\"}" >/dev/null
eventually "all signed: it's co-owned" 60 seen ann '.state.active'
check "half is ann's" yes seen ann '(.state.members[0].basis / .total) == 0.5'

echo
echo "=== nobody decides alone ==="
check "not on the machine" yes bash -c "[ '$(onbox b PUT /offers/storage '{"gb":2,"for":["*"]}')' = 403 ]"
check "nor through its other agent" yes bash -c "[ '$(onbox agent POST /machine/restart)' = 403 ]"
check "nor with a header" yes bash -c "docker exec $P-box sh -c \"adduser -D u 2>/dev/null; chmod 666 /run/ratlines/agent.sock; su u -c 'curl -s -o /dev/null -w %{http_code} --unix-socket /run/ratlines/agent.sock -H \\\"X-Ratlines-Decided: 1\\\" -X POST http://agent/identity/new-owner-key'\" | grep -q 403"
check "using it goes on (chat)" yes bash -c "[ '$(onbox b POST /rooms/general/messages '{"text":"hi"}')' != 403 ]"
P1=$(step ann propose '{"what":"do","do":{"method":"PUT","path":"/offers/storage","body":{"gb":3,"for":["*"]}}}')
sleep 12
check "one vote doesn't do it" no bash -c "docker exec $P-box curl -s --unix-socket /run/ratlines/b.sock http://agent/offers | jq -e '.storage.gb == 3'"
vote bea $P1 true
eventually "two of three do: the machine carries it out" 40 bash -c "docker exec $P-box curl -s --unix-socket /run/ratlines/b.sock http://agent/offers | jq -e '.storage.gb == 3'"
P0=$(step ann propose '{"what":"sell"}')
novote() { local out; out=$(says nils vote "{\"proposal\":\"$P0\",\"yes\":true}"); [[ $out == *"don't vote"* ]]; }
check "nils has no vote" yes novote
eventually "cem reads how box is set up" 60 api cem agent GET /machines/box/manage/offers
eventually "box has a new owner key (no copy from before counts)" 120 x box sh -c 'jq -e .rekeyed /var/lib/ratlines/networks/b/coown-local.json | grep -q true'

echo
echo "=== steps wait while the machine is off ==="
x box sh -c 'kill -STOP $(pidof ratlines-agent)'
P2=$(api cem agent POST /coown/box '{"kind":"propose","body":{"what":"do","do":{"method":"PUT","path":"/offers/storage","body":{"gb":4,"for":["*"]}}}}')
check "cem's proposal waits" yes bash -c "echo '$P2' | jq -e '.delivered == false'"
x box sh -c 'kill -CONT $(pidof ratlines-agent)'
P2=$(echo "$P2" | jq -r .id)
eventually "it arrives when it's back" 120 seen ann ".state.proposals[] | select(.id == \"$P2\")"

echo
echo "=== cut off ==="
rolled() { x "$1" jq -e '[.rolls[] | select((.members | length) == 3 and (.signed | length) >= 2)] | length > 0' /var/lib/ratlines/owner-cuts.json; }
eventually "its owners signed who they are" 180 rolled bea
step bea cutoff '{}' >/dev/null
eventually "any co-owner cuts it off, in the whole network" 40 seen ann '.cut.need == 2'
step ann lift 'null' >/dev/null
check "one alone doesn't bring it back" yes seen ann '.cut != null'
step cem lift 'null' >/dev/null
eventually "a majority does" 40 seen ann '.cut == null'
BIP=$(x box jq -r .mesh_ip $PRIV)
eventually "it's reached again" 120 x ann ping -c1 -W2 "$BIP"

echo
echo "=== removing, and the veto until paid ==="
P4=$(step ann propose "{\"what\":\"remove\",\"owner\":\"$C\"}")
vote bea $P4 true
eventually "two of three remove cem" 40 seen ann '.state.members | length == 2'
check "cem proposes nothing anymore" yes bash -c "echo '$(says cem propose '{"what":"sell"}')' | grep -q 'only co-owners'"
eventually "cem's own RAM is being decided" 30 seen ann '.state.deals[0].state == "open" and .state.deals[0].part == 1'
check "and isn't in cem's share" yes seen ann '.state.payouts[0].parts | length == 1'
D=$(api ann agent GET /coown | jq -r '.[] | select(.device == "box") | .state.deals[0].id')
O=$(step ann propose "{\"what\":\"buy-part\",\"deal\":\"$D\",\"cents\":3000}")
eventually "bea sees the offer" 30 seen bea ".state.proposals[] | select(.id == \"$O\")"
vote bea $O true
eventually "they offer cem 30 € for it" 30 seen ann '.state.deals[0].state == "offered" and .state.deals[0].offer == 3000'
ANS=$(says ann accept "{\"deal\":\"$D\"}"); [[ $ANS == *"offer to you"* ]] && ok "nobody but cem answers" || bad "nobody but cem answers: $ANS"
step cem decline "{\"deal\":\"$D\"}" >/dev/null
eventually "cem declines: the RAM is theirs to take out" 30 seen ann '.state.deals[0].state == "taken" and .state.parts[1].taken > 0'
P5=$(step ann propose '{"what":"dissolve"}')
vote bea $P5 true
check "dissolving waits for cem" yes seen ann '.state.ended == null'
vote cem $P5 false
for w in ann:60000 bea:70000 cem:90000; do step ${w%:*} price "{\"payout\":\"$P4\",\"part\":0,\"cents\":${w#*:}}" >/dev/null; done
eventually "the median price counts: cem gets 140 €" 30 seen ann '.state.payouts[0].amount == 14000'
for w in ann bea; do step $w pay "{\"payout\":\"$P4\"}" >/dev/null; done
step cem confirm "{\"payout\":\"$P4\",\"from\":\"$A\"}" >/dev/null
check "half paid isn't paid" yes seen ann '.state.former | length == 1'
step cem confirm "{\"payout\":\"$P4\",\"from\":\"$B\"}" >/dev/null
eventually "paid: cem's share is ann's and bea's" 30 seen ann '(.state.former // [] | length == 0) and .total == 100000'
P6=$(step ann propose '{"what":"dissolve"}')
vote bea $P6 true
eventually "now they dissolve it" 30 seen ann '.state.ended == "dissolved"'
eventually "and box is its own again" 30 bash -c "[ \$(docker exec $P-box curl -s -o /dev/null -w '%{http_code}' --unix-socket /run/ratlines/b.sock -X PUT -d '{\"gb\":1,\"for\":[]}' http://agent/offers/storage) -lt 300 ]"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
