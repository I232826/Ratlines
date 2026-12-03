#!/usr/bin/env bash
# Adding one's own machines, the smooth ways.
#
# Nearby: near announces itself; ann's machine sees it, answers, both show
# the same check, ann says they match, near gets the code and is added
# without another yes. Something claiming to be near can't answer.
# A short code from far away (DHT=1): far, on another network (no
# broadcast reaches it), finds the long code on the public DHT. Needs
# internet the containers can use fully: behind a VPN with a smaller MTU
# (Mullvad, say) libp2p's packets don't get through Docker's bridge.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-pa0
FAR=ratlines-pa1
IMAGE=ratlines-test:latest
P=ratlines-pa0
PASS=0
FAIL=0
ALL="ann near far"
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in $ALL; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$FAR" >/dev/null 2>&1 || true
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
api() { x "$1" curl -s --fail-with-body --unix-socket "/run/ratlines/$2.sock" -X "$3" -H "Content-Type: application/json" ${5:+--data "$5"} "http://agent$4"; }
names() { api "$1" "$2" GET /devices | jq -r '[.[] | select(.revoked|not) | .name] | sort | join(" ")'; }
export P; export -f x api names
first() { docker exec -d "$P-$1" sh -c "while :; do ratlines-agent -name $1 -state-dir /var/lib/ratlines -p2p-config /var/lib/ratlines/p2p.json -control-socket /run/ratlines/agent.sock -port 51820 -advertise $P-$1:51820 -sync-interval 3s >>/tmp/first.log 2>&1; sleep 1; done"; }

echo "=== building ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$FAR" >/dev/null 2>&1 || true
docker network create --subnet 172.31.94.0/24 "$NET" >/dev/null || exit 1
docker network create --subnet 172.31.95.0/24 "$FAR" >/dev/null || exit 1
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
  net=$NET; [ "$c" = far ] && net=$FAR
  docker run -d --name "$P-$c" --hostname "$c" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/systemctl:/usr/local/bin/systemctl:ro" "$IMAGE" sh -c 'mkdir -p /run/systemd/system /run/ratlines /etc/systemd/system /var/lib/ratlines; exec sleep infinity' >/dev/null
done
sleep 2

echo
echo "=== ann's network ==="
x ann ratlines-agent -state-dir /var/lib/ratlines -start-network -name ann -owner-name ann >/dev/null 2>&1
first ann
eventually "ann's network runs" 30 api ann agent GET /identity

echo
echo "=== near is added nearby, without a code ==="
docker exec -d "$P-near" sh -c "ratlines-agent -nearby -json -name near >/tmp/near.json 2>/tmp/near.err"
seen() { api ann agent GET /nearby | jq -e '.[] | select(.name == "near")'; }
eventually "ann's machine sees near" 30 seen
ID=$(api ann agent GET /nearby | jq -r '.[] | select(.name == "near") | .id')
check "not added before ann compared" no api ann agent POST "/nearby/$ID/add"
CHECK=$(api ann agent POST "/nearby/$ID/hello" | jq -r .check)
check "the check: three words, two numbers" yes bash -c "[ \$(echo '$CHECK' | wc -w) = 5 ]"
eventually "near shows the same check" 30 bash -c "docker exec $P-near grep -qF '\"check\":\"$CHECK\"' /tmp/near.json"
check "ann says they match" yes api ann agent POST "/nearby/$ID/add"
eventually "near gets the code" 30 x near grep -q '"code"' /tmp/near.json
CODE=$(x near sh -c "grep '\"code\"' /tmp/near.json | jq -r .code")
# What the app does then: set the machine up with it.
docker exec -d "$P-near" sh -c "ratlines-agent -for-user root -name near -setup join '$CODE' >/tmp/setup.log 2>&1"
eventually "near is added without another yes" 120 bash -c "api ann agent GET /nearby | jq -e '.[] | select(.name == \"near\") | .state == \"added\"'"
eventually "near runs, as one of ann's" 120 bash -c "[ \"\$(docker exec $P-near jq -r .owner /var/lib/ratlines/owner.cert 2>/dev/null)\" = \"\$(docker exec $P-ann jq -r .owner /var/lib/ratlines/owner.cert)\" ]"
eventually "ann sees near" 120 bash -c "names ann agent | grep -qw near"

if [ "${DHT:-}" = 1 ]; then
echo
echo "=== a short code from far away (the public DHT) ==="
SHORT=$(api ann agent POST /pair | jq -r .short)
check "a short code" yes bash -c "[ \$(echo '$SHORT' | wc -w) = 8 ]"
docker exec -d "$P-far" sh -c "ratlines-agent -state-dir /var/lib/ratlines -name far -join $SHORT >/tmp/join.log 2>&1"
eventually "far finds the long code, with no broadcast to reach it" 240 x far grep -q 'Found it' /tmp/join.log || x far cat /tmp/join.log
fi

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
