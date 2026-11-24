#!/usr/bin/env bash
# Storage offered by a machine's owner, end to end.
#
#   mesh:  coordinator, srv (offers storage), alice, bob (both "member")
#
# srv's owner offers 1 GB of storage from srv's own app (the agent API)
# and grants it to alice. Checks: before the grant alice's cloud has no
# storage; after it, her private cloud stores and brings back a file on
# srv, which holds only pieces it can't read; bob can neither use the
# cloud nor reach srv's storage port; withdrawing the offer ends it.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-st
IMAGE=ratlines-test:latest
P=ratlines-st
NODES="srv alice bob"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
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
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.88.0/24 "$NET" >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([srv]=1 [alice]=2 [bob]=3) ROLE=([srv]=server [alice]=member [bob]=member)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "server"}, {"name": "member"}]},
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
start srv
for n in alice bob; do start "$n"; done

api() { # api <node> <method> <path> [data]
  docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" ${4:+-H "Content-Type: application/json" --data "$4"} "http://agent$3"; }
cloud_ok() { api "$1" GET /zk/files; }
nocloud() { ! cloud_ok "$1"; }
put() { docker exec "$P-$1" sh -c "head -c 300000 /dev/urandom > /tmp/f && sha256sum < /tmp/f | cut -c1-64 > /tmp/f.sum && curl -sf --unix-socket /state/agent.sock -X POST --data-binary @/tmp/f 'http://agent/zk/files?name=$2'"; }
same() { docker exec "$P-$1" sh -c "curl -sf --unix-socket /state/agent.sock 'http://agent/zk/files/$2' | sha256sum | cut -c1-64 | cmp -s - /tmp/f.sum"; }
port() { docker exec "$P-$1" sh -c 'curl -s -m 3 -o /dev/null -w "%{http_code}" http://10.44.0.1:7174/health'; }
port_is() { [ "$(port "$1")" = "$2" ]; }
pieces() { docker exec "$P-srv" sh -c 'find /state/storage/blobs -type f | wc -l'; }
has_pieces() { [ "$(pieces)" -gt 0 ]; }
plain() { docker exec "$P-srv" sh -c 'grep -rl secret.txt /state/storage/blobs'; }
granted() { policy | grep -q '"share":"@storage"'; }
policy() { docker exec "$P-coord" curl -sf -H "Authorization: Bearer t" http://127.0.0.1:8080/v1/admin/policy; }

echo
echo "=== before anything is offered ==="
sleep 5
check "alice's cloud has no storage yet" no cloud_ok alice

echo
echo "=== srv's owner offers 1 GB and grants it to alice ==="
check "nothing under 1 GB" no api srv PUT /offers/storage '{"gb":0}'
check "offer 1 GB" yes api srv PUT /offers/storage '{"gb":1}'
check "grant it to alice" yes api srv POST /grants '{"share":"@storage","to":["device:alice"]}'
check "the offer shows on srv" yes sh -c "docker exec $P-srv curl -sf --unix-socket /state/agent.sock http://agent/offers | grep -q '\"storage\":{\"gb\":1}'"
eventually "the network knows the grant" 20 granted
eventually "alice's tunnel to srv's storage opens" 60 port_is alice 200
check "alice's cloud finds srv" yes cloud_ok alice
check "alice stores a file" yes put alice secret.txt
check "and gets the same bytes back" yes same alice secret.txt
check "srv holds pieces" yes has_pieces
check "but not the name (encrypted)" no plain

echo
echo "=== bob has no grant ==="
check "bob's cloud has no storage" yes nocloud bob
check "bob can't reach srv's storage port" no port_is bob 200

echo
echo "=== withdrawing ==="
check "withdraw the offer" yes api srv PUT /offers/storage ''
eventually "srv's storage port closes" 20 sh -c "! docker exec $P-alice curl -s -m 2 -o /dev/null http://10.44.0.1:7174/health"
eventually "alice's cloud has no storage again" 30 nocloud alice

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
