#!/usr/bin/env bash
# Bring your own egress for jobs, end to end (COMPUTE.md).
#
#   mesh:  coordinator, hostpc (runs the job), guestpc (the job's owner,
#          -allow-exit), both also on "the internet" with a website
#
# The job is a network namespace on hostpc whose only interface is the
# guest's job exit. Checks: the job reaches the internet through guestpc;
# it can't reach the host's networks; when guestpc's line goes, the job
# has no internet even though hostpc's own line still works; closing the
# exit cuts it.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-jn
WAN=ratlines-jn-wan
IMAGE=ratlines-test:latest
P=ratlines-jn
NODES="hostpc guestpc"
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
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" "$WAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.88.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 198.51.100.0/24 "$WAN" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([hostpc]=1 [guestpc]=2) ROLE=([hostpc]=server [guestpc]=desktop)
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

cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "server"}, {"name": "desktop", "rules": [{"to": ["server"]}]}]},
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
start hostpc  --privileged --sysctl net.ipv4.ip_forward=1
start guestpc --sysctl net.ipv4.ip_forward=1 -- -allow-exit
docker network connect "$WAN" "$P-hostpc"
docker network connect "$WAN" "$P-guestpc"

cli() { docker exec "$P-$1" ratlines-agent -state-dir /state "${@:2}"; }
job() { docker exec "$P-hostpc" ip netns exec job1 "$@"; }
job_web()  { job wget -q -T 3 -O- http://198.51.100.10/ | grep -q "the internet"; }
no_web()   { ! job_web; }
host_web() { docker exec "$P-hostpc" wget -q -T 3 -O- http://198.51.100.10/ | grep -q "the internet"; }

echo
echo "=== the guest opens a job exit; the host gives a namespace only that ==="
sleep 6
if cli guestpc -job-exit job1 > "$WORK/job1.json"; then ok "guestpc made a job exit"; else bad "no job exit: $(cat "$WORK/job1.json")"; fi
docker cp "$WORK/job1.json" "$P-hostpc:/tmp/job1.json" >/dev/null
docker exec "$P-hostpc" ip netns add job1
check "the host attaches it" yes cli hostpc -attach-job /run/netns/job1 -job-config /tmp/job1.json
check "the job has only lo and its exit" yes sh -c "[ \$(docker exec $P-hostpc ip netns exec job1 ip -o link | wc -l) = 2 ]"
eventually "the job reaches the internet through guestpc" 40 job_web
check "it can't reach the coordinator (the host's network)" no job wget -q -T 3 -O- "http://$P-coord:8080/healthz"
check "nor the host's mesh address" no job ping -c1 -W2 10.44.0.1

echo
echo "=== the guest's line goes: no internet for the job, though the host has one ==="
docker network disconnect "$WAN" "$P-guestpc"
check "the host's own line works" yes host_web
eventually "the job has no internet" 15 no_web
docker network connect "$WAN" "$P-guestpc"
eventually "back with the guest's line" 40 job_web

echo
echo "=== closing the exit cuts the job off ==="
check "guestpc closes it" yes cli guestpc -close-job-exit job1
eventually "the job has no internet" 30 no_web

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
