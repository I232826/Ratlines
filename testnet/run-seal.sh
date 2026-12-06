#!/usr/bin/env bash
# The seal of a co-owned machine, with an emulated TPM.
#
# ann, bea and cem own box. Sealing takes everyone; root's ordinary work
# doesn't break it; a program opening Ratlines' keys, a changed service or
# the agent stopped by hand do, and the others are told, not who did it;
# planned work doesn't; a rolled back list is noticed; sealing anew takes
# everyone again.
#
# Requires: docker, the wireguard kernel module, Go, swtpm.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-se0
IMAGE=ratlines-test:latest
P=ratlines-se0
PASS=0
FAIL=0
ALL="ann bea cem nils box"
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in $ALL; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -n "${SWTPM:-}" ] && kill "$SWTPM" 2>/dev/null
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
docker network create --subnet 172.31.95.0/24 "$NET" >/dev/null || exit 1
# systemd's part: start and stop a unit's ExecStart.
cat > "$WORK/systemctl" <<'S'
#!/bin/sh
for a; do u="$a"; done
u="${u%.service}"
case "$1" in
is-system-running) echo running ;;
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
command -v swtpm >/dev/null || { echo "needs swtpm"; exit 2; }
mkdir -p "$WORK/tpm"; chmod 755 "$WORK" "$WORK/tpm"
swtpm socket --tpm2 --tpmstate dir="$WORK/tpm" --server type=unixio,path="$WORK/tpm/s",mode=0666 --flags not-need-init,startup-clear >/dev/null 2>&1 &
SWTPM=$!
for c in $ALL; do
  EXTRA=; [ "$c" = box ] && EXTRA="--cap-add SYS_ADMIN --cap-add AUDIT_CONTROL --security-opt label=disable -v $WORK/tpm:/tpm -e RATLINES_TPM_SOCKET=/tpm/s"
  docker run -d $EXTRA --name "$P-$c" --hostname "$c" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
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
echo "=== founding and sealing ==="
CH="{\"title\":\"the box\",\"currency\":\"EUR\",\"neutral\":\"$N\",\"parts\":[{\"kind\":\"GPU\",\"spec\":\"RX 7600, 8 GB\"}],\"founders\":[{\"owner\":\"$A\",\"name\":\"ann\",\"paid\":50000},{\"owner\":\"$B\",\"name\":\"bea\",\"paid\":30000},{\"owner\":\"$C\",\"name\":\"cem\",\"paid\":20000}]}"
x box curl -s --unix-socket /run/ratlines/b.sock -X PUT -d '{"open":true}' http://agent/coown/open
FID=$(step ann found "$CH")
step bea sign "{\"ID\":\"$FID\"}" >/dev/null; step cem sign "{\"ID\":\"$FID\"}" >/dev/null
eventually "box is co-owned" 60 seen ann '.state.active'
eventually "its key is replaced first" 60 x box sh -c 'grep -q "rekeyed\":true" /var/lib/ratlines/networks/b/coown-local.json'
decide() { # WHO KIND-JSON VOTERS…
  local id; id=$(step "$1" propose "$2"); shift 2; for v; do step "$v" vote "{\"proposal\":\"$id\",\"yes\":true}" >/dev/null; done; echo "$id"; }
x box adduser -D -u 1234 beas
SEAL="{\"what\":\"seal\",\"hours\":24,\"accounts\":{\"beas\":\"$B\"}}"
decide ann "$SEAL" bea >/dev/null
sleep 15
check "two of three don't seal it" yes seen ann '.sealed == null'
decide ann "$SEAL" bea cem >/dev/null
eventually "everyone does: sealed in the TPM" 60 seen ann '.sealed == "tpm"'
eventually "it proves its state to ann" 60 seen ann '.proved != null and (.alerts // [] | length == 0)'
eventually "and to cem" 60 seen cem '.proved != null and (.alerts // [] | length == 0)'

echo
echo "=== root's ordinary work ==="
x box sh -c 'apk info >/dev/null; touch /root/x; adduser -D someone; echo hi > /etc/motd; ls -la /var/lib/ratlines/networks/b >/dev/null; kill -0 1'
x box curl -s --unix-socket /run/ratlines/b.sock http://agent/status >/dev/null
sleep 25
check "doesn't break it" yes seen ann '(.state.seal.broken // []) | length == 0'

echo
echo "=== what hits Ratlines does ==="
x box cat /var/lib/ratlines/networks/b/owner.key >/dev/null
eventually "a program opened a key: ann is told" 60 seen ann '.alerts | any(.what | test("opened Ratlines. owner.key"))'
eventually "bea too" 60 seen bea '.alerts | length > 0'
check "nothing is locked: box goes on" yes x box curl -sf --unix-socket /run/ratlines/b.sock http://agent/status
x box sh -c 'sh -c "echo 1234 > /proc/self/loginuid && cat /var/lib/ratlines/networks/b/signing.key" >/dev/null 2>&1 || true'
if x box sh -c 'sh -c "echo 1234 > /proc/self/loginuid" 2>/dev/null'; then
  eventually "by bea's account: ann and cem are told" 60 seen cem '.alerts | any(.what | test("signing.key"))'
  check "bea isn't" yes seen bea '.alerts | any(.what | test("signing.key")) | not'
else echo "  (login IDs can't be set here: who caused it isn't tested)"; fi
x box sh -c 'echo "# x" >> /etc/systemd/system/ratlines-agent-b.service'
eventually "its service was changed: told" 60 seen ann '.alerts | any(.what | test("service was changed"))'
x box sh -c 'cp /usr/local/bin/ratlines-agent /tmp/a; echo x >> /tmp/a; mv /tmp/a /usr/local/bin/ratlines-agent'
eventually "its program was changed: told" 60 seen ann '.alerts | any(.what | test("program was changed"))'
x box sh -c 'kill -TERM $(cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\\0" " " >/dev/null; for p in /proc/[0-9]*; do tr "\\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*ratlines-agent .*networks/b" && basename $p; done)'
eventually "it was stopped by hand: told" 90 seen ann '.alerts | any(.what | test("stopped by hand"))'

echo
echo "=== sealed anew, and planned work ==="
decide bea "$SEAL" ann >/dev/null
check "not by two" yes seen ann '.state.seal.broken | length > 0'
decide bea "$SEAL" ann cem >/dev/null
eventually "by everyone: no alerts" 60 seen ann '(.alerts // [] | length == 0) and (.state.seal.broken // [] | length == 0)'
decide ann '{"what":"service","hours":1}' bea >/dev/null
sleep 12
x box sh -c 'echo "# y" >> /etc/systemd/system/ratlines-agent-b.service'
eventually "what planned work changes is noted" 60 seen ann '.state.seal.changed | length == 1'
check "and isn't a break" yes seen ann '(.state.seal.broken // [] | length == 0) and (.alerts // [] | length == 0)'

echo
echo "=== the list can't go back ==="
x box cat /var/lib/ratlines/networks/b/private.key >/dev/null
eventually "a break again" 60 seen ann '.alerts | length > 0'
x box sh -c 'cd /var/lib/ratlines/networks/b; for p in /proc/[0-9]*; do tr "\\0" " " < $p/cmdline 2>/dev/null | grep -q "^[^ ]*ratlines-agent .*networks/b" && kill -KILL $(basename $p); done; jq -c ".[:-1]" coown.json > c && mv c coown.json'
eventually "rolled back: ann's copy doesn't follow" 120 seen ann '.refused | any(test("another past"))'
check "and still shows the break" yes seen ann '.state.seal.broken | length > 0'

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
