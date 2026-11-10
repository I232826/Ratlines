#!/usr/bin/env bash
# NAT traversal test: nodes behind two separate NAT routers, with the
# coordinator on the "internet" side and no port forwards anywhere.
#
#               wan 198.18.0.0/24 (the "internet")
#        coord .10        router-a .2        router-b .3
#                           |  NAT              |  NAT
#              lan-a 10.10.1.0/24        lan-b 10.10.2.0/24
#              pc .10   laptop .11       phone .10
#
# Nodes run without -advertise. The coordinator records each node's
# public endpoint from the source of its announcement (router IP +
# WireGuard port). Expected:
#   pc <-> phone      across both NATs: UDP hole punching
#   pc <-> laptop     same NAT: LAN addresses, no hairpin needed
#   laptop <-> phone  across NATs too; works because each device has its
#                     own WireGuard port, so pc and laptop don't fight
#                     over one public port on router-a
#
# The routers are Linux MASQUERADE: port-preserving where possible and
# stateful (unsolicited inbound is dropped). Symmetric NATs, which remap
# per destination, are out of scope here — those need a relay.
#
# Requires: docker, the wireguard kernel module, a Go toolchain.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
TOKEN=nat-token
NODES="pc laptop phone"
P=rlnat

PASS=0
FAIL=0

cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo
    echo "--- diagnostics (failures above) ---"
    for c in $NODES; do
      echo "[$c]"
      docker logs "$P-$c" 2>&1 | grep -v "level=INFO msg=synced" | head -8 | sed 's/^/  /'
      docker exec "$P-$c" wg show rat0 2>&1 | grep -E "peer|endpoint|handshake" | sed 's/^/  /'
    done
    echo "[coordinator state]"
    docker exec "$P-coord" curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/v1/admin/devices 2>/dev/null \
      | jq -c '.[] | {name, endpoint, local_endpoints}' 2>/dev/null | sed 's/^/  /'
  fi
  echo
  echo "--- cleaning up ---"
  for c in coord router-a router-b $NODES; do
    docker rm -f "$P-$c" >/dev/null 2>&1 || true
  done
  for n in wan lan-a lan-b; do docker network rm "$P-$n" >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

# check <description> <expect:yes|no> <cmd...>
check() {
  local desc="$1" expect="$2" out; shift 2
  if out=$("$@" 2>&1); then
    if [[ "$expect" == yes ]]; then ok "$desc"; else bad "$desc (expected failure, but it succeeded)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  else
    if [[ "$expect" == no ]]; then ok "$desc"; else bad "$desc (expected success, but it failed)"; echo "$out" | tail -3 | sed 's/^/      /'; fi
  fi
}

ping4() { docker exec "$P-$1" ping -c 3 -W 3 "$2"; }

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1

echo "=== creating networks (all internal: nothing routes but the routers) ==="
for n in wan lan-a lan-b; do docker network rm "$P-$n" >/dev/null 2>&1 || true; done
docker network create --internal --subnet 198.18.0.0/24 "$P-wan"  >/dev/null || exit 1
docker network create --internal --subnet 10.10.1.0/24  "$P-lan-a" >/dev/null || exit 1
docker network create --internal --subnet 10.10.2.0/24  "$P-lan-b" >/dev/null || exit 1

echo "=== starting NAT routers ==="
# start_router <name> <lan> <lan-ip> <wan-ip>
start_router() {
  docker run -d --name "$P-$1" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    --network "$P-$2" --ip "$3" "$IMAGE" sleep infinity >/dev/null || exit 1
  docker network connect --ip "$4" "$P-wan" "$P-$1" || exit 1
  docker exec "$P-$1" sh -c '
    WAN=$(ip -o -4 addr show | awk "/198\.18\./{print \$2}")
    iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE
    iptables -A FORWARD -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i "$WAN" -j DROP
    # Like any home router, drop unsolicited traffic to the router itself.
    # This matters for hole punching: a packet dropped here never commits
    # a conntrack entry, so it cannot squat on the port mapping the
    # node behind this router is about to open.
    iptables -A INPUT -i "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT -i "$WAN" -j DROP
  ' || exit 1
}
start_router router-a lan-a 10.10.1.254 198.18.0.2
start_router router-b lan-b 10.10.2.254 198.18.0.3

echo "=== generating device identities ==="
declare -A KEY
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(docker run --rm --network none -v "$WORK/$n:/state" "$IMAGE" \
    ratlines-agent -show-key -state-dir /state) || exit 1
done

echo "=== writing network state (no endpoints: they must be discovered) ==="
cat > "$WORK/network.json" <<JSON
{
  "policy": {
    "roles": [
      {"name": "desktop", "rules": [{"to": ["desktop","mobile"]}]},
      {"name": "mobile",  "rules": [{"to": ["desktop","mobile"]}]}
    ]
  },
  "devices": [
    {"name": "pc",     "public_key": "${KEY[pc]}",     "mesh_ip": "10.44.0.1", "roles": ["desktop"]},
    {"name": "laptop", "public_key": "${KEY[laptop]}", "mesh_ip": "10.44.0.2", "roles": ["desktop"]},
    {"name": "phone",  "public_key": "${KEY[phone]}",  "mesh_ip": "10.44.0.3", "roles": ["mobile"]}
  ]
}
JSON

echo "=== starting coordinator on the wan ==="
docker run -d --name "$P-coord" --network "$P-wan" --ip 198.18.0.10 \
  -v "$WORK/network.json:/network.json:ro" \
  "$IMAGE" ratlines-coord -addr :8080 -state /network.json -token "$TOKEN" >/dev/null || exit 1

echo "=== starting nodes behind the NATs ==="
# start_node <name> <lan> <ip> <router-lan-ip>
start_node() {
  docker run -d --name "$P-$1" --network "$P-$2" --ip "$3" \
    --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$1:/state" \
    "$IMAGE" sh -c "ip route replace default via $4 && exec ratlines-agent \
      -name $1 -state-dir /state -iface rat0 \
      -coordinator http://198.18.0.10:8080 -token $TOKEN -sync-interval 3s" >/dev/null || exit 1
}
start_node pc     lan-a 10.10.1.10 10.10.1.254
start_node laptop lan-a 10.10.1.11 10.10.1.254
start_node phone  lan-b 10.10.2.10 10.10.2.254

echo
echo "=== sanity: the NATs are real ==="
check "phone cannot reach pc's LAN address directly" no docker exec "$P-phone" ping -c 1 -W 2 10.10.1.10
check "phone reaches the coordinator through its NAT" yes docker exec "$P-phone" curl -sf -m 5 http://198.18.0.10:8080/healthz

echo
echo "=== waiting for endpoint discovery and hole punching ==="
sleep 15

echo
echo "=== coordinator learned public endpoints from the NAT ==="
devs=$(docker exec "$P-coord" curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/v1/admin/devices)
ep() { echo "$devs" | jq -r --arg n "$1" '.[] | select(.name==$n) | .endpoint'; }
check "pc endpoint is router-a's public IP ($(ep pc))"    yes bash -c "[[ '$(ep pc)' == 198.18.0.2:* ]]"
check "phone endpoint is router-b's public IP ($(ep phone))" yes bash -c "[[ '$(ep phone)' == 198.18.0.3:* ]]"

echo
echo "=== connectivity through the NATs ==="
check "pc -> phone (hole punched across two NATs)"         yes ping4 pc     10.44.0.3
check "phone -> pc (hole punched across two NATs)"         yes ping4 phone  10.44.0.1
check "pc -> laptop (same NAT, via LAN addresses)"         yes ping4 pc     10.44.0.2
check "laptop -> pc (same NAT, via LAN addresses)"         yes ping4 laptop 10.44.0.1
check "laptop -> phone (second device behind router-a)"   yes ping4 laptop 10.44.0.3
check "phone -> laptop (second device behind router-a)"   yes ping4 phone  10.44.0.2

echo
echo "=== the right paths were used ==="
peer_ep() { docker exec "$P-$1" wg show rat0 endpoints | awk -v k="${KEY[$2]}" '$1==k{print $2}'; }
check "pc talks to laptop on the LAN ($(peer_ep pc laptop))"        yes bash -c "[[ '$(peer_ep pc laptop)' == 10.10.1.11:* ]]"
check "pc talks to phone at router-b ($(peer_ep pc phone))"         yes bash -c "[[ '$(peer_ep pc phone)' == 198.18.0.3:* ]]"
check "phone talks to laptop at router-a ($(peer_ep phone laptop))" yes bash -c "[[ '$(peer_ep phone laptop)' == 198.18.0.2:* ]]"

echo
echo "=== tunnels survive further syncs ==="
sleep 10
check "phone -> laptop still up after more syncs" yes ping4 phone 10.44.0.2

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
