#!/usr/bin/env bash
# Netshare, end to end: sharing things that aren't Ratlines devices.
#
#   mesh:  coordinator, gw (server), phone (mobile), desk (desktop),
#          visitor (guest), gw2 (server, started with -share=false)
#   LAN behind gw:  nas (web on :80, a fake ssh on :22), other (web on :80)
#
#   shares: "web"  port 80 on the nas, for mobile   (reached at 10.45.x.y)
#           "lan"  the whole LAN subnet, for desktop
#           "web2" the nas via gw2, which refuses to share
#
# Checks: split tunnel (only the share goes through the mesh), the port
# limit, the rest of the LAN stays unreachable, a forged client is dropped
# by the gateway, and a device that said no isn't made a gateway.
#
# Requires: docker, the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-ns
LAN=ratlines-ns-lan
IMAGE=ratlines-test:latest
P=ratlines-ns
NODES="gw phone desk visitor gw2"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord nas other $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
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
docker network rm "$NET" "$LAN" >/dev/null 2>&1 || true
docker network create --subnet 172.31.84.0/24 "$NET" >/dev/null || exit 1
docker network create --internal --subnet 192.168.77.0/24 "$LAN" >/dev/null || exit 1

# The LAN: a NAS (web + "ssh") and another host, neither a Ratlines device.
docker run -d --name "$P-nas" --network "$LAN" --ip 192.168.77.20 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nhello from the nas\n" | nc -l -p 80; done & while true; do echo ssh | nc -l -p 22; done' >/dev/null || exit 1
docker run -d --name "$P-other" --network "$LAN" --ip 192.168.77.30 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nother host\n" | nc -l -p 80; done' >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([gw]=1 [phone]=2 [desk]=3 [visitor]=4 [gw2]=5) ROLE=([gw]=server [phone]=mobile [desk]=desktop [visitor]=guest [gw2]=server)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" > "$WORK/$n/device.cert" || exit 1
done

# No role rules between phone/desk and gw: the shares alone give them a
# tunnel. The visitor (guest) may reach servers, so it has a tunnel to gw,
# but no share.
cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [
  {"name": "server"}, {"name": "mobile"}, {"name": "desktop"},
  {"name": "guest", "rules": [{"to": ["server"]}]}
 ],
 "netshares": [
  {"name": "web",  "via": "gw",  "kind": "port",   "target": "192.168.77.20", "ports": ["80/tcp"], "for": ["mobile"]},
  {"name": "lan",  "via": "gw",  "kind": "subnet", "target": "192.168.77.0/24", "for": ["desktop"]},
  {"name": "web2", "via": "gw2", "kind": "port",   "target": "192.168.77.20", "ports": ["80/tcp"], "address": "10.45.9.9", "for": ["mobile"]}
 ]},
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
start gw   --sysctl net.ipv4.ip_forward=1
start gw2  --sysctl net.ipv4.ip_forward=1 -- -share=false
docker network connect "$LAN" "$P-gw"
docker network connect "$LAN" "$P-gw2"
for n in phone desk visitor; do start "$n"; done

fetch() { docker exec "$P-$1" curl -s -m 4 "http://$2/"; }
nas_page() { fetch "$1" "$2" | grep -q "hello from the nas"; }
other_page() { fetch "$1" "$2" | grep -q "other host"; }
port22() { docker exec "$P-$1" sh -c "nc -w 3 $2 22 </dev/null | grep -q ssh"; }

echo
echo "=== the gateway set itself up ==="
for _ in $(seq 1 40); do
  WEB=$(docker exec "$P-gw" sh -c '(iptables -t nat -S RL-NS-PRE || iptables-legacy -t nat -S RL-NS-PRE) 2>/dev/null' | grep -o '10\.45\.[0-9]*\.[0-9]*' | head -1)
  [ -n "$WEB" ] && break; sleep 1
done
[ -n "$WEB" ] && ok "gw forwards share \"web\" at $WEB" || { bad "gw has no share rules"; WEB=10.45.0.1; }

echo
echo "=== the phone: just the NAS's web port, nothing else ==="
eventually "phone opens the NAS web page at the share address" 40 nas_page phone "$WEB"
check "phone can't reach the NAS's port 22 through the share"   no port22 phone "$WEB"
check "phone can't reach the NAS directly"                      no nas_page phone 192.168.77.20
check "phone can't reach the other LAN host"                    no other_page phone 192.168.77.30
check "split tunnel: phone's default route isn't the mesh"      yes bash -c "! docker exec $P-phone ip route show default | grep -q rat0"
check "phone only routes the share into the mesh"               yes bash -c "docker exec $P-phone ip route | grep -q '$WEB dev rat0' && ! docker exec $P-phone ip route | grep -q '192.168.77'"

echo
echo "=== the desk: the whole LAN (subnet share) ==="
eventually "desk reaches the NAS directly" 30 nas_page desk 192.168.77.20
check "desk reaches the other LAN host"   yes other_page desk 192.168.77.30
check "desk isn't given the phone's share" no nas_page desk "$WEB"

echo
echo "=== a visitor forging its own route to the share is dropped by the gateway ==="
docker exec "$P-visitor" sh -c "wg set rat0 peer '${KEY[gw]}' allowed-ips 10.44.0.1/32,$WEB/32 && ip route add $WEB/32 dev rat0" 2>/dev/null
check "forged access to the share is dropped" no nas_page visitor "$WEB"
check "...and so is a forged route to the LAN" no bash -c "docker exec $P-visitor sh -c \"wg set rat0 peer '${KEY[gw]}' allowed-ips 10.44.0.1/32,192.168.77.0/24 && ip route add 192.168.77.0/24 dev rat0\" && docker exec $P-visitor curl -s -m 4 http://192.168.77.20/ | grep -q nas"

echo
echo "=== a device that said no (-share=false) isn't made a gateway ==="
check "gw2 installed no share rules" no docker exec "$P-gw2" sh -c '(iptables -t nat -S RL-NS-PRE || iptables-legacy -t nat -S RL-NS-PRE) 2>/dev/null | grep -q DNAT'
check "phone can't use the share via gw2" no nas_page phone 10.45.9.9

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
