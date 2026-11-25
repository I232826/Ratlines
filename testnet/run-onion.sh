#!/usr/bin/env bash
# Onion routing end to end (SHARING.md 8b): four relays, a hidden service
# and a client, in a network whose roles let nobody reach anybody. The
# profile turns onion routing on, which gives relays tunnels to everyone
# for the onion port only.
#
#   svc offers a web page as a hidden service (3 hops to its meeting relay)
#   client reaches it through a local port (3 hops), and with 1 (near relay)
#   no relay sees the page; other ports stay closed
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rlonion
P=rlonion
NODES="r1 r2 r3 r4 svc client other"

PASS=0
FAIL=0
cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo; echo "--- diagnostics ---"
    for n in svc client r1; do docker logs "$P-$n" 2>&1 | grep -iE "onion|hidden|relay|error|warn" | tail -5 | sed "s/^/  [$n] /"; done
    jq -c '[.devices[] | {name, k: (.onion_key // "" | length)}], .policy.profile' "$WORK/network.json" | sed 's/^/  [state] /'
    docker logs "$P-svc" 2>&1 | tail -8 | sed 's/^/  [svc-all] /'
  fi
  echo; echo "--- cleaning up ---"
  for c in coord $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" "$IMAGE" sh -c 'rm -rf /w/*' >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check() {
  local desc="$1" expect="$2" out; shift 2
  if out=$("$@" 2>&1); then
    if [[ "$expect" == yes ]]; then ok "$desc"; else bad "$desc (expected failure, but it succeeded)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  else
    if [[ "$expect" == no ]]; then ok "$desc"; else bad "$desc (expected success, but it failed)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  fi
}
eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
for b in ratlines-agent ratlines-coord; do
  ( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/$b" ./cmd/$b ) || exit 1
done
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.82.0/24 "$NET" >/dev/null || exit 1

echo "=== a network where roles let nobody reach anybody ==="
mkdir -p "$WORK/anchor"
ANCHOR=$(agent anchor -gen-signing-key) || exit 1
declare -A KEY IP=([r1]=11 [r2]=12 [r3]=13 [r4]=14 [svc]=20 [client]=30 [other]=40)
DEVS=""
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG=$(agent "$n" -gen-signing-key) || exit 1
  agent anchor -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "$SIG" -for-roles member \
    -for-owner "login:$n" -for-owner-name "$n" > "$WORK/$n/device.cert" || exit 1
  DEVS="$DEVS{\"name\": \"$n\", \"public_key\": \"${KEY[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"roles\": [\"member\"]},"
done
# The client carries its owner's identity: its private cloud opens with it.
CK=$(agent client -gen-owner-key) || exit 1
agent anchor -sign-owner-cert -for-key "$CK" -for-owner login:client -for-owner-name client -for-roles member > "$WORK/client/owner.cert" || exit 1
cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "member", "rules": []}], "profile": {"preset": "friends", "onion": true}},
 "devices": [${DEVS%,}]}
JSON
docker run -d --name "$P-coord" --network "$NET" -v "$WORK:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -trust-anchors "$ANCHOR" >/dev/null || exit 1
sleep 1
start() { # start <node> [agent args...]
  local n="$1"; shift
  docker run -d --name "$P-$n" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -name "$n" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
    -advertise "$P-$n:51820" -sync-interval 2s "$@" >/dev/null || exit 1
}
for r in r1 r2 r3 r4 other; do start "$r"; done
# The service: a page on 127.0.0.1:8080, offered as a hidden service.
docker run -d --name "$P-svc" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/svc:/state" -e RATLINES_STORAGE_TOKEN=onion-store-token "$IMAGE" sh -c \
  "(while true; do printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nSECRET-PAGE from the hidden service\n' | nc -l -s 127.0.0.1 -p 8080 >/dev/null; done) & \
   exec ratlines-agent -name svc -state-dir /state -coordinator http://$P-coord:8080 -port 51820 -advertise $P-svc:51820 -sync-interval 2s \
     -storage-dir /state/blobs -storage-listen 127.0.0.1:7070 \
     -onion-serve 'web=127.0.0.1:8080;guarded=127.0.0.1:8080,tokens;store=127.0.0.1:7070'" >/dev/null || exit 1

check "every relay announces its onion key" yes eventually 30 bash -c "[ \$(jq '[.devices[] | select(.onion_key != null and .onion_key != \"\")] | length' '$WORK/network.json') -ge 6 ]"
check "the service publishes its address" yes eventually 40 bash -c "docker logs $P-svc 2>&1 | grep -q 'hidden service'"
check "and the guarded one, and the storage node" yes eventually 20 bash -c "[ \$(docker logs $P-svc 2>&1 | grep -c 'hidden service') -ge 3 ]"
ADDR=$(docker logs "$P-svc" 2>&1 | grep 'name=web ' | grep -o 'address=[0-9a-f]*' | head -1 | cut -d= -f2)
GADDR=$(docker logs "$P-svc" 2>&1 | grep 'name=guarded ' | grep -o 'address=[0-9a-f]*' | head -1 | cut -d= -f2)
start client -onion-connect "$ADDR=127.0.0.1:9000;$ADDR=127.0.0.1:9001@1;$GADDR=127.0.0.1:9002,tokens"
docker rm -f "$P-other" >/dev/null; start other -onion-connect "$GADDR=127.0.0.1:9002,tokens"

echo
echo "=== reaching the hidden service ==="
check "roles let the client reach nobody: svc's mesh address is closed" no docker exec "$P-client" sh -c "timeout 3 nc -z 10.44.0.20 22 || timeout 3 curl -s http://10.44.0.20:8080/"
check "through 3 relays, the page arrives" yes eventually 60 bash -c "docker exec $P-client curl -s -m 10 http://127.0.0.1:9000/ | grep -q SECRET-PAGE"
check "and again (a fresh circuit)" yes eventually 20 bash -c "docker exec $P-client curl -s -m 10 http://127.0.0.1:9000/ | grep -q SECRET-PAGE"
check "through the near relay (1 hop)" yes eventually 30 bash -c "docker exec $P-client curl -s -m 10 http://127.0.0.1:9001/ | grep -q SECRET-PAGE"
check "a relay's port is open, nothing else on it" no docker exec "$P-other" sh -c "timeout 3 nc -z 10.44.0.11 7171 || timeout 3 nc -z 10.44.0.11 22"
check "relays reach each other only on the onion port" yes docker exec "$P-r1" sh -c "timeout 3 nc -z 10.44.0.12 7173"

echo
echo "=== anonymous tokens: only granted clients get in, without saying who ==="
check "no grant: no tokens, no page" no bash -c "docker exec $P-client curl -s -m 15 http://127.0.0.1:9002/ | grep -q SECRET-PAGE"
check "svc grants the client its guarded service" yes docker exec "$P-svc" curl -sf --unix-socket /state/agent.sock -X POST \
  -d '{"share":"onion:guarded","to":["login:client"]}' http://agent/grants
check "the client gets tokens and the page" yes eventually 40 bash -c "docker exec $P-client curl -s -m 15 http://127.0.0.1:9002/ | grep -q SECRET-PAGE"
check "it holds the rest of its tokens" yes bash -c "docker run --rm -v '$WORK/client:/state' $IMAGE sh -c 'jq length /state/onion-tokens/*' | grep -qE '^[0-9]+$'"
check "each visit spends one" yes bash -c "docker exec $P-client curl -s -m 15 http://127.0.0.1:9002/ >/dev/null; [ \$(docker run --rm -v '$WORK/svc:/state' $IMAGE sh -c 'cat /state/onion-services/guarded.spent | wc -l') -ge 2 ]"
check "a device without a grant still gets nothing" no bash -c "docker exec $P-other curl -s -m 15 http://127.0.0.1:9002/ | grep -q SECRET-PAGE"

echo
echo "=== the private cloud on a hidden storage node ==="
SADDR=$(docker logs "$P-svc" 2>&1 | grep 'name=store ' | grep -o 'address=[0-9a-f]*' | head -1 | cut -d= -f2)
docker rm -f "$P-client" >/dev/null
docker run -d --name "$P-client" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/client:/state" \
  -e RATLINES_STORAGE_TOKEN=onion-store-token "$IMAGE" ratlines-agent -name client -state-dir /state -coordinator "http://$P-coord:8080" \
  -port 51820 -advertise "$P-client:51820" -sync-interval 2s -zk-nodes "http://$SADDR.onion:7070" -zk-k 1 -zk-m 0 >/dev/null || exit 1
zk() { docker exec "$P-client" curl -sf --unix-socket /state/agent.sock "$@"; }
export -f zk
check "a file goes into the cloud, through 3 relays to a node nobody can locate" yes eventually 60 bash -c \
  "docker exec $P-client sh -c 'test -f /tmp/f || head -c 200000 /dev/urandom > /tmp/f; curl -sf --unix-socket /state/agent.sock -X POST --data-binary @/tmp/f \"http://agent/zk/files?name=f.bin\"'"
check "and comes back the same" yes bash -c "docker exec $P-client sh -c 'curl -sf --unix-socket /state/agent.sock http://agent/zk/files/f.bin -o /tmp/g && [ \"\$(sha256sum < /tmp/g)\" = \"\$(sha256sum < /tmp/f)\" ]'"
check "the storage node holds it encrypted" yes bash -c "docker exec $P-svc sh -c 'ls /state/blobs/blobs/ | grep -q .'"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
