#!/usr/bin/env bash
# Bluetooth gossip, end to end, with real agents in decentralized mode.
#
# The radios are simulated (-bluetooth sim:/radio/NAME: unix sockets in
# a directory every container shares, so all nodes are "in range"); the
# Bluetooth stack itself is covered by pkg/bluetooth's own test. Then:
#
#   - the nodes learn each other's Bluetooth addresses over the mesh;
#   - the phone loses IP entirely (taken off the Docker network);
#   - a quarantine issued meanwhile still reaches it, over Bluetooth;
#   - chat flows both ways, bridged onto the IP side by its neighbours;
#   - the rest of the network keeps it in view past the record TTL;
#   - it gets IP back: tunnels and libp2p return, nothing was lost.
#
# Requires: docker, the wireguard kernel module, /dev/net/tun, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-bt
IMAGE=ratlines-test:latest
NODES="srv pc phone old"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in $NODES; do docker rm -f "ratlines-bt-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  # Files written by root in the containers.
  docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
# eventually <desc> <seconds> <cmd...>: passes once cmd succeeds
eventually() {
  local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then ok "$desc"; return 0; fi
    sleep 1
  done
  bad "$desc"; return 1
}

status() { docker exec "ratlines-bt-$1" curl -s --unix-socket /state/agent.sock http://agent/status; }
devs()   { docker exec "ratlines-bt-$1" curl -s --unix-socket /state/agent.sock http://agent/devices; }
chat()   { docker exec "ratlines-bt-$1" ratlines-agent -state-dir /state -chat "${@:2}"; }

# Conditions, for eventually.
bt_knows()       { status "$1" | jq -e --arg p "$2" '.bluetooth.peers | map(select(.name == $p and .addr == $p)) | length == 1'; }
bt_synced()      { status "$1" | jq -e --arg p "$2" '.bluetooth.peers[] | select(.name == $p) | .last_sync != null and .last_sync != "0001-01-01T00:00:00Z"'; }
quarantined_in() { devs "$1" | jq -e --arg p "$2" '.[] | select(.name == $p) | .quarantined'; }
sees()           { devs "$1" | jq -e --arg p "$2" 'map(.name) | index($p) != null'; }
said()           { chat "$1" read "$2" | grep -qF "$3"; }
ping_ok()        { docker exec "ratlines-bt-$1" ping -c 1 -W 2 "$2"; }

echo "=== building ==="
mkdir -p "$CTX/bin" "$WORK/radio"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.81.0/24 "$NET" >/dev/null || exit 1

PSK=$(docker run --rm "$IMAGE" ratlines-agent -gen-network-key) || exit 1
declare -A KEY SIG IP=([srv]=1 [pc]=2 [phone]=3 [old]=4) ROLE=([srv]=owner [pc]=desktop [phone]=mobile [old]=desktop)
mkdir -p "$WORK/owner"
OWNER=$(docker run --rm -v "$WORK/owner:/state" "$IMAGE" ratlines-agent -gen-signing-key -state-dir /state) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(docker run --rm -v "$WORK/$n:/state" "$IMAGE" ratlines-agent -show-key -state-dir /state) || exit 1
  SIG[$n]=$(docker run --rm -v "$WORK/$n:/state" "$IMAGE" ratlines-agent -gen-signing-key -state-dir /state) || exit 1
  docker run --rm -v "$WORK/owner:/state" "$IMAGE" ratlines-agent -state-dir /state -sign-cert \
    -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

POLICY='{"roles": [
  {"name": "owner",   "rules": [{"to": ["*"]}], "capabilities": ["revoke","admin","chat_post","chat_manage"], "channels": ["*"]},
  {"name": "desktop", "rules": [{"to": ["owner","desktop","mobile"]}], "capabilities": ["chat_post"], "channels": ["*"]},
  {"name": "mobile",  "rules": [{"to": ["owner","desktop","mobile"]}], "capabilities": ["chat_post"], "channels": ["*"]}
]}'
writeconf() { # writeconf <node> <bootstrap-json> <dht>
  cat > "$WORK/$1/p2p.json" <<JSON
{"network_key": "$PSK", "bootstrap": $2, "listen": ["/ip4/0.0.0.0/tcp/4001"], "dht_server": $3,
 "mesh_ip": "10.44.0.${IP[$1]}", "roles": ["${ROLE[$1]}"], "policy": $POLICY, "trust_anchors": ["$OWNER"]}
JSON
}
start() {
  docker run -d --name "ratlines-bt-$1" --network "$NET" --ip "172.31.81.1${IP[$1]}" \
    --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$1:/state" -v "$WORK/radio:/radio" "$IMAGE" \
    ratlines-agent -name "$1" -state-dir /state -p2p-config /state/p2p.json -port 51820 \
      -advertise "172.31.81.1${IP[$1]}:51820" -sync-interval 5s -bluetooth "sim:/radio/$1" >/dev/null
}

echo "=== starting ==="
writeconf srv '[]' true
start srv || exit 1
BOOT=""
for _ in $(seq 1 60); do
  BOOT=$(docker logs ratlines-bt-srv 2>&1 | grep -o '/ip4/172[^" ]*/tcp/4001/p2p/[A-Za-z0-9]*' | head -1)
  [[ -n "$BOOT" ]] && break
  sleep 1
done
[[ -n "$BOOT" ]] || { echo "srv has no libp2p address"; docker logs ratlines-bt-srv | tail; exit 1; }
for n in pc phone old; do writeconf "$n" "[\"$BOOT\"]" false; start "$n" || exit 1; done

echo
echo "=== over IP, devices learn each other's Bluetooth addresses ==="
eventually "phone knows srv's Bluetooth address"  60 bt_knows phone srv
eventually "phone knows pc's Bluetooth address"   30 bt_knows phone pc
eventually "srv knows phone's Bluetooth address"  30 bt_knows srv phone
eventually "phone -> srv over the mesh"           30 ping_ok phone 10.44.0.1
chat pc post ask-the-network "before the outage" >/dev/null
eventually "chat works over IP"                   30 said phone ask-the-network "before the outage"

echo
echo "=== the phone loses IP; Bluetooth carries on ==="
docker stop ratlines-bt-old >/dev/null   # a device that'll go quiet, to be quarantined
docker network disconnect "$NET" ratlines-bt-phone
if ping_ok phone 172.31.81.11 >/dev/null 2>&1; then bad "phone still has IP"; else ok "phone has no IP"; fi
eventually "phone syncs with srv over Bluetooth"  120 bt_synced phone srv

check_q() { quarantined_in phone old; }
docker exec ratlines-bt-srv ratlines-agent -state-dir /state -quarantine old >/dev/null 2>&1 \
  && ok "srv quarantines old (while the phone is unreachable over IP)" || bad "srv quarantines old"
eventually "the quarantine reaches the phone over Bluetooth" 90 check_q

chat phone post ask-the-network "no signal out here" >/dev/null && ok "phone posts with no IP" || bad "phone posts with no IP"
eventually "srv gets the phone's message"         90 said srv ask-the-network "no signal out here"
eventually "pc gets it too (bridged onto IP)"      60 said pc ask-the-network "no signal out here"
chat pc post ask-the-network "we hear you" >/dev/null
eventually "the phone gets pc's reply"            90 said phone ask-the-network "we hear you"

echo "  (waiting past the 90s record TTL…)"
sleep 100
if sees pc phone >/dev/null; then ok "pc still has the phone in view after the TTL (records relayed over Bluetooth)"; else bad "pc lost the phone from view"; fi
if ping_ok phone 10.44.0.1 >/dev/null 2>&1; then bad "phone has tunnels without IP?"; else ok "no WireGuard over Bluetooth (state only)"; fi

echo
echo "=== the phone gets IP back ==="
docker network connect --ip 172.31.81.13 "$NET" ratlines-bt-phone
eventually "phone -> srv over the mesh again"      120 ping_ok phone 10.44.0.1
eventually "pc -> phone too"                       60 ping_ok pc 10.44.0.3
chat srv post ask-the-network "welcome back" >/dev/null
eventually "chat over IP again"                    60 said phone ask-the-network "welcome back"
if said phone ask-the-network "before the outage" && said phone ask-the-network "no signal out here"; then
  ok "nothing was lost across the outage"; else bad "messages lost across the outage"; fi
if quarantined_in phone old >/dev/null; then ok "the quarantine stuck"; else bad "the quarantine was lost"; fi
[ "$(docker logs ratlines-bt-phone 2>&1 | grep -c 'bluetooth sync')" -gt 0 ] && ok "phone logged Bluetooth syncs" || bad "no Bluetooth syncs in the phone's log"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
