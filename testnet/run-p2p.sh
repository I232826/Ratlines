#!/usr/bin/env bash
# Spin up a virtual Ratlines mesh with NO coordinator.
#
# Nodes find each other over libp2p (private network + DHT) and learn
# the device list by gossip. Each device holds a certificate signed by
# the network's owner — unsigned or forged records are rejected.
#
# Nodes: srv (server), pc (desktop), phone (mobile), visitor (guest).
#
# Requires: docker, the wireguard kernel module, /dev/net/tun, and a Go
# toolchain. Set RATLINES_WORK to place scratch files off the root
# filesystem if space is tight.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"

NET=ratlines-p2p
IMAGE=ratlines-test:latest

PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in srv pc phone visitor; do
    docker rm -f "ratlines-$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NET" >/dev/null 2>&1 || true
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

echo "=== building binaries ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"

echo "=== building image ==="
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1

echo "=== creating network ==="
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.78.0/24 "$NET" >/dev/null || exit 1

PSK=$(docker run --rm "$IMAGE" ratlines-agent -gen-network-key) || exit 1
echo "  network key: ${PSK:0:16}…"

declare -A KEY MESHIP ROLE SIGKEY
MESHIP=([srv]=10.44.0.1 [pc]=10.44.0.2 [phone]=10.44.0.3 [visitor]=10.44.0.4)
ROLE=([srv]=server [pc]=desktop [phone]=mobile [visitor]=guest)

echo "=== generating owner signing key ==="
mkdir -p "$WORK/owner"
OWNER_SIGKEY=$(docker run --rm -v "$WORK/owner:/state" "$IMAGE" \
  ratlines-agent -gen-signing-key -state-dir /state) || exit 1
echo "  owner signing key: ${OWNER_SIGKEY:0:16}…"

echo "=== generating device identities and certificates ==="
for n in srv pc phone visitor; do
  mkdir -p "$WORK/$n"

  # WireGuard key
  KEY[$n]=$(docker run --rm -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -show-key -state-dir /state) || exit 1

  # Ed25519 signing key
  SIGKEY[$n]=$(docker run --rm -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -gen-signing-key -state-dir /state) || exit 1

  # Certificate signed by the owner
  docker run --rm -v "$WORK/owner:/state" "$IMAGE" \
    ratlines-agent -state-dir /state -sign-cert \
      -for-name "$n" -for-key "${KEY[$n]}" \
      -for-signing-key "${SIGKEY[$n]}" \
      -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1

  echo "  $n: wg=${KEY[$n]:0:12}… sig=${SIGKEY[$n]:0:12}… cert=ok"
done

# The policy is local config on every node, never gossiped.
POLICY='{
    "roles": [
      {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["storage_node","revoke","admin","chat_post","chat_manage"], "channels": ["*"]},
      {"name": "server",  "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["storage_node","chat_post"], "channels": ["*"]},
      {"name": "desktop", "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["storage_node","chat_post"], "channels": ["*"]},
      {"name": "mobile",  "rules": [{"to": ["server","desktop","mobile"]}], "capabilities": ["chat_post"], "channels": ["*"]},
      {"name": "guest",   "rules": [{"to": ["server"]}]}
    ]
  }'

writeconf() { # writeconf <node> <bootstrap-json-array> <dht_server>
  local n="$1" boot="$2" dht="$3"
  cat > "$WORK/$n/p2p.json" <<JSON
{
  "network_key": "$PSK",
  "bootstrap": $boot,
  "listen": ["/ip4/0.0.0.0/tcp/4001"],
  "dht_server": $dht,
  "mesh_ip": "${MESHIP[$n]}",
  "roles": ["${ROLE[$n]}"],
  "policy": $POLICY,
  "trust_anchors": ["$OWNER_SIGKEY"]
}
JSON
}

start() { # start <node>
  local n="$1"
  docker run -d --name "ratlines-$n" --network "$NET" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/$n:/state" \
    "$IMAGE" ratlines-agent \
      -name "$n" -state-dir /state -iface rat0 \
      -p2p-config /state/p2p.json \
      -port 51820 -advertise "ratlines-$n:51820" -sync-interval 5s >/dev/null
}

# srv comes up first with no bootstrap peers and serves the DHT.
echo "=== starting bootstrap node (srv) ==="
writeconf srv '[]' true
start srv || exit 1

# Wait for srv to report its libp2p address, then use it to bootstrap.
BOOT=""
for _ in $(seq 1 60); do
  BOOT=$(docker logs ratlines-srv 2>&1 \
    | grep -o '/ip4/172[^" ]*/tcp/4001/p2p/[A-Za-z0-9]*' | head -1)
  [[ -n "$BOOT" ]] && break
  sleep 1
done
if [[ -z "$BOOT" ]]; then
  echo "  could not determine srv's libp2p address"
  docker logs ratlines-srv 2>&1 | tail -20
  exit 1
fi
echo "  bootstrap addr: $BOOT"

echo "=== starting remaining nodes ==="
for n in pc phone visitor; do
  writeconf "$n" "[\"$BOOT\"]" false
  start "$n" || exit 1
done

echo "=== waiting for gossip convergence and tunnels ==="
sleep 30

echo
echo "=== wg state ==="
for n in pc visitor; do
  echo "--- $n ---"
  docker exec "ratlines-$n" wg show rat0 2>&1 | grep -E "peer|endpoint|handshake|allowed" | sed 's/^/  /'
done

echo
echo "=== discovery: nodes found each other with no coordinator ==="
PC_PEERS=$(docker exec ratlines-pc wg show rat0 peers 2>/dev/null)
for want in srv phone; do
  grep -q "${KEY[$want]}" <<<"$PC_PEERS" \
    && ok "pc discovered $want via gossip" \
    || bad "pc did not discover $want"
done

echo
echo "=== connectivity over the gossip-built mesh ==="
ping4() { docker exec "ratlines-$1" ping -c 3 -W 3 "$2"; }
check "pc -> srv"                              yes ping4 pc      10.44.0.1
check "pc -> phone"                            yes ping4 pc      10.44.0.3
check "visitor -> srv (guest may reach server)" yes ping4 visitor 10.44.0.1

echo
echo "=== isolation still enforced without a coordinator ==="
check "visitor -X-> pc (guest denied desktop)"   no ping4 visitor 10.44.0.2
check "visitor -X-> phone (guest denied mobile)" no ping4 visitor 10.44.0.3
check "srv -X-> visitor (filter: server may not initiate to guest)" no ping4 srv 10.44.0.4

GUEST_PEERS=$(docker exec ratlines-visitor wg show rat0 peers 2>/dev/null)
grep -q "${KEY[pc]}" <<<"$GUEST_PEERS" \
  && bad "guest holds the desktop's key" \
  || ok "guest never received the desktop's key over gossip"

echo
echo "=== chat replicates between nodes, with no server ==="
chatcmd() { docker exec "ratlines-$1" ratlines-agent -state-dir /state -chat "${@:2}"; }
# saw <node> <room> <text>: wait up to 25s for <text> to show up
saw() {
  for _ in $(seq 1 25); do
    chatcmd "$1" read "$2" 2>/dev/null | grep -qF "$3" && return 0
    sleep 1
  done
  return 1
}
check "pc posts to ask-the-network"        yes chatcmd pc post ask-the-network "hello from pc"
check "phone receives it"                  yes saw phone ask-the-network "hello from pc"
check "srv receives it"                    yes saw srv ask-the-network "hello from pc"
check "guest (no channels) can't read it"  no  saw visitor ask-the-network "hello from pc"
check "guest can't post"                   no  chatcmd visitor post ask-the-network "spam"
check "messages are end-to-end encrypted on disk (pc's replica)"    no docker exec ratlines-pc grep -q "hello from pc" /state/chat.json
check "...and on the phone, which can still read it"                 no docker exec ratlines-phone grep -q "hello from pc" /state/chat.json
check "the chat files hold room keys wrapped per member"             yes docker exec ratlines-phone grep -q '"kind":"key"' /state/chat.json
GUEST_CHAT=$(docker exec ratlines-visitor sh -c 'cat /state/chat.json 2>/dev/null')
[[ "$GUEST_CHAT" != *"hello from pc"* ]] && ok "guest's replica never received the message" || bad "guest's replica holds the message"

echo
echo "=== an offline node catches up on reconnect ==="
docker stop ratlines-phone >/dev/null
check "pc posts while phone is offline"    yes chatcmd pc post ask-the-network "while you were away"
docker start ratlines-phone >/dev/null
check "phone catches up after restarting"  yes saw phone ask-the-network "while you were away"
check "phone kept the earlier message too" yes saw phone ask-the-network "hello from pc"

echo
echo "=== surviving loss of the bootstrap node ==="
# srv is the DHT server and the peer everyone bootstrapped through.
# Killing it must not break tunnels between the remaining nodes.
docker rm -f ratlines-srv >/dev/null 2>&1
sleep 15
check "pc -> phone after bootstrap node died" yes ping4 pc 10.44.0.3
check "chat still flows after bootstrap died" yes chatcmd phone post ask-the-network "still here"
check "pc receives it without the bootstrap"  yes saw pc ask-the-network "still here"

# eventually_key: pc's replica has an epoch-2 room key not wrapped for the phone
eventually_key() {
  for _ in $(seq 1 15); do
    docker exec ratlines-pc sh -c "jq -e --arg k '${KEY[phone]}' '[.[] | .record | select(.kind==\"key\" and .epoch==2) | .wraps | has(\$k) | not] | any' /state/chat.json" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

echo
echo "=== panic without a server ==="
check "phone runs -panic"                       yes docker exec ratlines-phone ratlines-agent -state-dir /state -panic
sleep 8
check "pc dropped the phone (self-revocation spread by gossip)" yes bash -c "! docker exec ratlines-pc wg show rat0 peers | grep -q '${KEY[phone]}'"
check "phone's keys are gone"                   yes bash -c "[ ! -e '$WORK/phone/private.key' ] && [ ! -e '$WORK/phone/signing.key' ] && [ ! -e '$WORK/phone/chat.json' ]"
check "phone's agent has shut down"             yes bash -c "[ \"\$(docker inspect -f '{{.State.Running}}' ratlines-phone)\" = false ]"
check "pc posts after the panic"                yes chatcmd pc post ask-the-network "after the panic"
check "...under a new key the phone wasn't given" yes eventually_key

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
