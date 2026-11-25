#!/usr/bin/env bash
# Containers people keep on someone else's machine, and rali ssh.
#
#   mesh:  coordinator, hostpc (mara's: offers containers to rafe),
#          guestpc (rafe's: its own way out to the internet), stranger (bob's)
#   WAN:   a web site
#
# The host runs a stand-in podman (testnet/fake-podman). Checks: rafe
# sees the machine that lets him; makes a container; only as many as mara
# lets one person; bob can't; rali ssh gets a shell in it (output and exit
# status come back); its internet goes out through rafe's PC; stop and
# start keep it; removing it closes its way out.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-ct
WAN=ratlines-ct-wan
IMAGE=ratlines-test:latest
P=ratlines-ct
NODES="hostpc guestpc stranger rafe-srv"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord site $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$WAN" >/dev/null 2>&1 || true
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
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/fakepodman" ./testnet/fakepodman ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/rali" ./cmd/rali ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
cp "$REPO_ROOT/testnet/fake-podman" "$CTX/fake-podman"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$WAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.95.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 198.51.101.0/24 "$WAN" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([hostpc]=1 [guestpc]=2 [stranger]=3 [rafe-srv]=4) ROLE=([hostpc]=server [guestpc]=desktop [stranger]=desktop [rafe-srv]=server) \
  WHO=([hostpc]=mara [guestpc]=rafe [stranger]=bob [rafe-srv]=rafe)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" \
    -for-owner "login:${WHO[$n]}" -for-owner-name "${WHO[$n]}" > "$WORK/$n/device.cert" || exit 1
done

docker run -d --name "$P-site" --network "$WAN" --ip 198.51.101.10 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nthe internet\n" | nc -l -p 80; done' >/dev/null || exit 1

# No role rules at all: the containers grant alone gives guestpc a tunnel to hostpc.
cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "server"}, {"name": "desktop"}]},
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
start hostpc  --privileged --sysctl net.ipv4.ip_forward=1 -v "$CTX/fake-podman:/usr/local/lib/fake-podman.sh:ro" -- \
  -sandbox-user rlguest -sandbox-podman /usr/local/bin/fake-podman
docker exec "$P-hostpc" adduser -D rlguest
docker cp "$CTX/fakepodman" "$P-hostpc:/usr/local/bin/fake-podman" >/dev/null
docker exec "$P-hostpc" sh -c "chown root:root /usr/local/bin/fake-podman && chmod 4755 /usr/local/bin/fake-podman"
start guestpc --sysctl net.ipv4.ip_forward=1 -- -allow-exit
start stranger --sysctl net.ipv4.ip_forward=1 -- -allow-exit
start rafe-srv --sysctl net.ipv4.ip_forward=1 -- -allow-exit
docker network connect "$WAN" "$P-hostpc"
docker network connect "$WAN" "$P-guestpc"
docker network connect "$WAN" "$P-rafe-srv"
docker network connect "$WAN" "$P-stranger"

for n in guestpc stranger; do docker cp "$CTX/rali" "$P-$n:/usr/local/bin/rali" >/dev/null; done
rali() { docker exec -e RATLINES_SOCKET=/state/agent.sock "$P-$1" rali "${@:2}"; }
hapi() { docker exec "$P-hostpc" curl -sf --unix-socket /state/agent.sock -X "$1" -H "Content-Type: application/json" ${3:+--data "$3"} "http://agent$2"; }
sees_host() { rali guestpc box | grep -q "keep containers: hostpc"; }
state() { rali guestpc box | awk -v n="$1" '$1==n {print $3}'; }
is_state() { [ "$(state "$1")" = "$2" ]; }
exits() { docker exec "$P-guestpc" sh -c 'grep -c "\"name\": \"ctr-" /state/offers.json 2>/dev/null || echo 0'; }

echo
echo "=== mara offers containers on hostpc, to rafe, one each ==="
sleep 4
check "offer them" yes hapi PUT /offers/containers '{"for":["login:rafe"],"per_person":1,"cpus":1,"memory_mb":512}'
eventually "rafe sees the machine that lets him" 60 sees_host
check "bob doesn't" no bash -c "docker exec -e RATLINES_SOCKET=/state/agent.sock $P-stranger rali box | grep -q 'keep containers: hostpc'"

echo
echo "=== rafe makes one ==="
check "rali box new hostpc web" yes rali guestpc box new hostpc web
check "it's running" yes is_state web running
check "a second is over mara's one each" no rali guestpc box new hostpc db
check "bob can't make one there" no rali stranger box new hostpc evil
check "its way out is rafe's PC (a handout there)" yes bash -c "[ \$(docker exec $P-guestpc sh -c 'grep -c \"\\\"name\\\": \\\"x-\" /state/offers.json') -ge 1 ]"

echo
echo "=== rali ssh ==="
OUT=$(printf 'echo hello-$((6*7)); hostname; exit 4\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock "$P-guestpc" rali ssh web 2>&1); CODE=$?
grep -q "hello-42" <<<"$OUT" && ok "a shell in it answers" || bad "shell output: $OUT"
[ "$CODE" = 4 ] && ok "its exit status comes back (4)" || bad "exit status $CODE"
check "ssh by machine/name too" yes bash -c "printf 'exit 0\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock $P-guestpc rali ssh hostpc/web"
check "no such container" no bash -c "printf 'exit\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock $P-guestpc rali ssh nope"
NET=$(printf 'wget -qO- -T 5 http://198.51.101.10/ ; exit\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock "$P-guestpc" rali ssh web 2>&1)
grep -q "the internet" <<<"$NET" && ok "it reaches the internet, through rafe's PC" || bad "internet from the container: $NET"

echo
echo "=== rafe's way out is his network: his server first, then his PC ==="
lapi() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" -H "Content-Type: application/json" ${4:+--data "$4"} "http://agent$3"; }
check "he sets it on his PC" yes lapi guestpc PUT /owner/settings '{"exits":["rafe-srv","guestpc"]}'
synced() { lapi rafe-srv GET /owner/settings | jq -e '.settings.exits == ["rafe-srv","guestpc"]'; }
eventually "his server has it too" 60 synced
check "his server is among his possible ways out" yes bash -c "docker exec $P-guestpc curl -sf --unix-socket /state/agent.sock http://agent/owner/settings | jq -e '.exit_candidates[] | select(.name==\"rafe-srv\")'"
check "mara lets him keep two" yes hapi PUT /offers/containers '{"for":["login:rafe"],"per_person":2,"cpus":1,"memory_mb":512}'
sleep 6
check "a container made now" yes rali guestpc box new hostpc api
via() { lapi guestpc GET /containers | jq -r '.containers[] | select(.name=="api") | .via'; }
via_is() { [ "$(via)" = "$1" ]; }
check "goes out through his server" yes via_is rafe-srv
net_ok() { printf 'wget -qO- -T 5 http://198.51.101.10/ ; exit\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock "$P-guestpc" rali ssh api 2>&1 | grep -q "the internet"; }
eventually "and reaches the internet" 30 net_ok
docker stop "$P-rafe-srv" >/dev/null
eventually "the server is off: within a minute, it moves to his PC" 60 via_is guestpc
eventually "and still reaches the internet" 30 net_ok
docker start "$P-rafe-srv" >/dev/null
eventually "the server is back: it moves back" 120 via_is rafe-srv
eventually "internet through the server again" 30 net_ok
check "remove it" yes rali guestpc box rm api

echo
echo "=== someone else's exit: bob shares his with rafe ==="
check "bob offers his internet" yes lapi stranger POST /offers '{"name":"bob-out","kind":"exit"}'
check "and grants it to rafe" yes lapi stranger POST /grants '{"share":"bob-out","to":["login:rafe"]}'
bobcand() { lapi guestpc GET /owner/settings | jq -e '.exit_candidates[] | select(.name=="stranger" and (.mine|not))'; }
eventually "rafe can pick bob's machine as a way out" 60 bobcand
check "he does: bob's first" yes lapi guestpc PUT /owner/settings '{"exits":["stranger","guestpc"]}'
check "a container made now" yes rali guestpc box new hostpc viabob
vb() { lapi guestpc GET /containers | jq -r '.containers[] | select(.name=="viabob") | .via'; }
eventually "goes out through bob's machine (once its tunnel is up)" 60 bash -c "[ \"\$(docker exec $P-guestpc curl -sf --unix-socket /state/agent.sock http://agent/containers | jq -r '.containers[] | select(.name==\"viabob\") | .via')\" = stranger ]"
netbob() { printf 'wget -qO- -T 5 http://198.51.101.10/ ; exit\n' | docker exec -i -e RATLINES_SOCKET=/state/agent.sock "$P-guestpc" rali ssh viabob 2>&1 | grep -q "the internet"; }
eventually "and reaches the internet" 30 netbob
check "remove it" yes rali guestpc box rm viabob

echo
echo "=== stop, start, remove ==="
check "stop" yes rali guestpc box stop web
eventually "stopped" 10 is_state web stopped
check "start (kept as it was)" yes rali guestpc box start web
eventually "running again" 10 is_state web running
check "remove" yes rali guestpc box rm web
gone() { ! rali guestpc box | grep -q "^web "; }
check "gone" yes gone
eventually "its way out on rafe's PC is closed" 10 bash -c "[ \$(docker exec $P-guestpc sh -c 'grep -c \"\\\"name\\\": \\\"x-\" /state/offers.json || true') = 0 ]"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
