#!/usr/bin/env bash
# Decentralized mode behind NATs: no coordinator, no -advertise.
#
#                 wan 198.18.0.0/24
#        srv .10 (bootstrap)   router-a .2        router-c .4
#                                 | NAT              | symmetric NAT
#                          lan-a 10.10.1.0/24  lan-c 10.10.3.0/24
#                          pc .10              tablet .10
#
# Endpoints come from the libp2p connections themselves. pc <-> srv and
# pc <-> tablet <-> srv must all work; the tablet can only be reached
# through the WireGuard-over-libp2p fallback.
#
# Requires: docker, the wireguard kernel module, a Go toolchain.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
P=rlp2pnat
NODES="srv pc tablet"

PASS=0
FAIL=0

cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo
    echo "--- diagnostics (failures above) ---"
    for c in $NODES; do
      echo "[$c]"
      docker logs "$P-$c" 2>&1 | grep -vE "msg=synced|p2p bootstrap address" | grep -iE "relay|warn|error|interface" | tail -6 | sed 's/^/  /'
      docker exec "$P-$c" wg show rat0 2>&1 | grep -E "peer|endpoint|handshake" | sed 's/^/  /'
    done
  fi
  echo
  echo "--- cleaning up ---"
  for c in router-a router-c $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  for n in wan lan-a lan-c; do docker network rm "$P-$n" >/dev/null 2>&1 || true; done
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
ping4() { docker exec "$P-$1" ping -c 2 -W 3 "$2"; }
eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
peer_ep() { docker exec "$P-$1" wg show rat0 endpoints | awk -v k="${KEY[$2]}" '$1==k{print $2}'; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1

echo "=== networks and NAT routers ==="
for n in wan lan-a lan-c; do docker network rm "$P-$n" >/dev/null 2>&1 || true; done
docker network create --internal --subnet 198.18.0.0/24 "$P-wan"  >/dev/null || exit 1
docker network create --internal --subnet 10.10.1.0/24  "$P-lan-a" >/dev/null || exit 1
docker network create --internal --subnet 10.10.3.0/24  "$P-lan-c" >/dev/null || exit 1
start_router() { # <name> <lan> <lan-ip> <wan-ip> [masquerade-flags]
  docker run -d --name "$P-$1" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    --network "$P-$2" --ip "$3" "$IMAGE" sleep infinity >/dev/null || exit 1
  docker network connect --ip "$4" "$P-wan" "$P-$1" || exit 1
  docker exec "$P-$1" sh -c '
    WAN=$(ip -o -4 addr show | awk "/198\.18\./{print \$2}")
    iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE '"${5:-}"'
    iptables -A FORWARD -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i "$WAN" -j DROP
    iptables -A INPUT -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -i "$WAN" -j DROP
  ' || exit 1
}
start_router router-a lan-a 10.10.1.254 198.18.0.2
start_router router-c lan-c 10.10.3.254 198.18.0.4 --random-fully

echo "=== identities and certificates ==="
PSK=$(docker run --rm "$IMAGE" ratlines-agent -gen-network-key) || exit 1
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
declare -A KEY SIG ROLE=([srv]=server [pc]=desktop [tablet]=mobile) MESHIP=([srv]=10.44.0.1 [pc]=10.44.0.2 [tablet]=10.44.0.3)
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done
POLICY='{"roles": [
  {"name": "server",  "rules": [{"to": ["server","desktop","mobile"]}]},
  {"name": "desktop", "rules": [{"to": ["server","desktop","mobile"]}]},
  {"name": "mobile",  "rules": [{"to": ["server","desktop","mobile"]}]}
]}'
writeconf() { # <node> <bootstrap-json> <dht_server>
  cat > "$WORK/$1/p2p.json" <<JSON
{"network_key": "$PSK", "bootstrap": $2, "listen": ["/ip4/0.0.0.0/tcp/4001"], "dht_server": $3,
 "mesh_ip": "${MESHIP[$1]}", "roles": ["${ROLE[$1]}"], "policy": $POLICY, "trust_anchors": ["$OWNER"]}
JSON
}
start_node() { # <node> <network> <ip> [router-lan-ip]
  local route=""
  [ -n "${4:-}" ] && route="ip route replace default via $4 && "
  docker run -d --name "$P-$1" --network "$P-$2" --ip "$3" \
    --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$1:/state" \
    "$IMAGE" sh -c "${route}exec ratlines-agent -name $1 -state-dir /state -iface rat0 \
      -p2p-config /state/p2p.json -sync-interval 3s" >/dev/null || exit 1
}

echo "=== bootstrap node on the wan, then nodes behind NAT (no -advertise) ==="
writeconf srv '[]' true
start_node srv wan 198.18.0.10
BOOT=""
for _ in $(seq 1 60); do
  BOOT=$(docker logs "$P-srv" 2>&1 | grep -o '/ip4/198\.18\.0\.10/tcp/4001/p2p/[A-Za-z0-9]*' | head -1)
  [[ -n "$BOOT" ]] && break
  sleep 1
done
[[ -n "$BOOT" ]] || { echo "no bootstrap address"; exit 1; }
writeconf pc "[\"$BOOT\"]" false
writeconf tablet "[\"$BOOT\"]" false
start_node pc lan-a 10.10.1.10 10.10.1.254
start_node tablet lan-c 10.10.3.10 10.10.3.254

echo
echo "=== endpoints discovered from libp2p connections ==="
check "srv -> pc (pc's endpoint observed as router-a)"    yes eventually 45 ping4 srv 10.44.0.2
check "pc -> srv"                                         yes eventually 20 ping4 pc 10.44.0.1
check "srv sees pc at router-a's public IP ($(peer_ep srv pc))" yes bash -c "[[ \$(docker exec $P-srv wg show rat0 endpoints | awk -v k='${KEY[pc]}' '\$1==k{print \$2}') == 198.18.0.2:* ]]"

echo
echo "=== symmetric NAT: WireGuard over libp2p ==="
check "pc -> tablet"     yes eventually 90 ping4 pc 10.44.0.3
check "tablet -> pc"     yes eventually 20 ping4 tablet 10.44.0.2
check "tablet -> srv"    yes eventually 60 ping4 tablet 10.44.0.1
check "pc reaches the tablet through a relay socket" yes bash -c "[[ \$(docker exec $P-pc wg show rat0 endpoints | awk -v k='${KEY[tablet]}' '\$1==k{print \$2}') == 127.0.0.1:* || \$(docker exec $P-tablet wg show rat0 endpoints | awk -v k='${KEY[pc]}' '\$1==k{print \$2}') == 127.0.0.1:* ]]"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
