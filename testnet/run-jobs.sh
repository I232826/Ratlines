#!/usr/bin/env bash
# Compute sharing, end to end (COMPUTE.md): granted guests run jobs on a
# host, with their own egress.
#
#   mesh:  coordinator, hostpc (offers compute, -sandbox-user), guestpc
#          (granted, -allow-exit), stranger (not granted); hostpc and
#          guestpc are also on "the internet"
#
# The host runs a stand-in podman (testnet/fake-podman): this tests the
# agents (signed requests, grants, limits, the network made before the
# job starts, logs, stopping), not Podman's isolation.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-jb
WAN=ratlines-jb-wan
IMAGE=ratlines-test:latest
P=ratlines-jb
NODES="hostpc guestpc stranger"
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
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
cp "$REPO_ROOT/testnet/fake-podman" "$CTX/fake-podman"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$WAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.89.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 198.51.100.0/24 "$WAN" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([hostpc]=1 [guestpc]=2 [stranger]=3) ROLE=([hostpc]=server [guestpc]=desktop [stranger]=desktop)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

docker run -d --name "$P-site" --network "$WAN" --ip 198.51.100.10 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nthe internet\n" | nc -l -p 80; done' >/dev/null || exit 1

# No role rules at all: the compute grant alone gives guestpc a tunnel to hostpc.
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
start stranger
docker network connect "$WAN" "$P-hostpc"
docker network connect "$WAN" "$P-guestpc"

cli() { docker exec "$P-$1" ratlines-agent -state-dir /state "${@:2}"; }
jobid() { cli guestpc -jobs | awk -v img="$1" '$2==img && /running/ {print $1; exit}'; }
logs_have() { cli guestpc -job-logs "$1" | grep -q "$2"; }
listed() { cli guestpc -jobs | grep -q "$1"; }
exits_open() { docker exec "$P-guestpc" sh -c 'grep -c "\"name\": \"job-" /state/offers.json 2>/dev/null || echo 0'; }

echo
echo "=== the host offers compute and grants it to guestpc ==="
sleep 6
check "hostpc offers compute" yes cli hostpc -offer-compute '{"cpus":1,"memory_mb":512,"max_minutes":10}'
check "and grants it to guestpc" yes cli hostpc -grant @compute -to device:guestpc
sleep 8

echo
echo "=== a job with egress through guestpc ==="
OUT=$(cli guestpc -run hostpc -image docker.io/library/alpine:3.20 -egress -- sh -c 'sleep 3; wget -q -T 5 -O- http://198.51.100.10/; echo exit=$?; sleep 60' 2>&1); echo "    $OUT"
[[ $OUT == started* ]] && ok "the job started" || bad "the job didn't start"
J=$(echo "$OUT" | awk '{print $2}')
eventually "it reached the internet through guestpc" 30 logs_have "$J" "the internet"
check "it ran locked down" yes sh -c "docker exec $P-hostpc cat /tmp/fakepod/runs | grep -- '--cap-drop=all' | grep -- '--userns=auto' | grep -q -- '--network=ns:/proc/'"
check "guestpc lists it" yes listed "$J"
check "guestpc has a job exit open for it" yes sh -c "[ \$(docker exec $P-guestpc sh -c 'grep -c job- /state/offers.json') -gt 0 ]"

echo
echo "=== a job without egress has no network ==="
OUT=$(cli guestpc -run hostpc -image docker.io/library/alpine:3.20 -- sh -c 'wget -q -T 3 -O- http://198.51.100.10/; echo exit=$?; ip -o link | wc -l; sleep 60' 2>&1); echo "    $OUT"
J2=$(echo "$OUT" | awk '{print $2}')
eventually "its wget failed" 20 logs_have "$J2" "exit=1"
check "it has only loopback" yes logs_have "$J2" "^1$"

echo
echo "=== limits and grants ==="
check "over the host's minutes: refused" no cli guestpc -run hostpc -image x -minutes 99 -- true
check "more jobs than offered at once: refused" no cli guestpc -run hostpc -image x -- true
check "stranger (no grant) can't run anything" no cli stranger -run hostpc -image x -- true

echo
echo "=== stopping ==="
check "guestpc stops the first job" yes cli guestpc -stop-job "$J"
check "its job exit is closed" yes sh -c "! docker exec $P-guestpc grep -q 'job-' /state/offers.json"
check "guestpc stops the second" yes cli guestpc -stop-job "$J2"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
