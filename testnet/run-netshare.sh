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
WAN=ratlines-ns-wan
IMAGE=ratlines-test:latest
P=ratlines-ns
NODES="gw phone desk visitor gw2 exitgw roam roam2 home minesrv strangesrv"
PASS=0
FAIL=0

cleanup() {
  echo
  echo "--- cleaning up ---"
  for c in coord nas other site outsider $NODES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" "$LAN" "$WAN" >/dev/null 2>&1 || true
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
# "The internet": a network only the exit gateway is on, with a website.
docker network rm "$WAN" >/dev/null 2>&1 || true
docker network create --internal --subnet 198.51.100.0/24 "$WAN" >/dev/null || exit 1
docker run -d --name "$P-site" --network "$WAN" --ip 198.51.100.10 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\\r\\n\\r\\na website\\n" | nc -l -p 80; done' >/dev/null || exit 1

# The LAN: a NAS (web + "ssh") and another host, neither a Ratlines device.
docker run -d --name "$P-nas" --network "$LAN" --ip 192.168.77.20 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nhello from the nas\n" | nc -l -p 80; done & while true; do echo ssh | nc -l -p 22; done' >/dev/null || exit 1
docker run -d --name "$P-other" --network "$LAN" --ip 192.168.77.30 alpine:3.20 sh -c \
  'while true; do printf "HTTP/1.0 200 OK\r\n\r\nother host\n" | nc -l -p 80; done' >/dev/null || exit 1

agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
declare -A KEY SIG IP=([gw]=1 [phone]=2 [desk]=3 [visitor]=4 [gw2]=5 [exitgw]=6 [roam]=7 [roam2]=8 [home]=9 [minesrv]=10 [strangesrv]=11) \
  ROLE=([gw]=server [phone]=mobile [desk]=desktop [visitor]=guest [gw2]=server [exitgw]=server [roam]=mobile [roam2]=mobile [home]=desktop [minesrv]=server [strangesrv]=server)
# Two people. home and minesrv are rafe's; strangesrv is someone else's.
mkdir -p "$WORK/rafe" "$WORK/stranger"
RAFE=$(agent rafe -gen-user-key | awk '/owner ID/{print $3}') || exit 1
STRANGER=$(agent stranger -gen-user-key | awk '/owner ID/{print $3}') || exit 1
declare -A OWNER_ID=([home]=$RAFE [minesrv]=$RAFE [strangesrv]=$STRANGER) OWNER_NAME=([home]=rafe [minesrv]=rafe [strangesrv]=stranger)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" \
    ${OWNER_ID[$n]:+-for-owner "${OWNER_ID[$n]}" -for-owner-name "${OWNER_NAME[$n]}"} > "$WORK/$n/device.cert" || exit 1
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
  {"name": "web2", "via": "gw2", "kind": "port",   "target": "192.168.77.20", "ports": ["80/tcp"], "address": "10.45.9.9", "for": ["mobile"]},
  {"name": "out",  "via": "exitgw", "kind": "exit", "for": ["mobile"]},
  {"name": "out2", "via": "gw",     "kind": "exit", "for": ["mobile"]},
  {"name": "myexit", "via": "home", "kind": "exit", "for": ["@same-owner"]}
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
# gw measures its upkeep: a "wall meter" that always reads 150 W.
cat > "$WORK/gw/energy.json" <<'JSON'
{"price_per_kwh": 0.40, "currency": "EUR", "meter": {"kind": "command", "command": ["sh", "-c", "echo 150"]}, "split": "even"}
JSON
start gw   --sysctl net.ipv4.ip_forward=1 -- -energy /state/energy.json
start gw2  --sysctl net.ipv4.ip_forward=1 -- -share=false
docker network connect "$LAN" "$P-gw"
docker network connect "$LAN" "$P-gw2"
start exitgw --sysctl net.ipv4.ip_forward=1 -- -allow-exit
docker network connect "$WAN" "$P-exitgw"
docker network connect "$LAN" "$P-exitgw"
for n in phone desk visitor; do start "$n"; done
start home --sysctl net.ipv4.ip_forward=1 -- -allow-exit
docker network connect "$WAN" "$P-home"
start minesrv    -- -exit myexit
start strangesrv -- -exit myexit
start roam  -- -exit out
start roam2 -- -exit out2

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
echo "=== exits: internet through a device that consented, and nothing else ==="
site() { docker exec "$P-$1" curl -s -m 4 http://198.51.100.10/ | grep -q "a website"; }
synced() { docker exec "$P-$1" curl -s --unix-socket /state/agent.sock http://a/status | jq -e '(.last_error // "") == "" and .last_sync != null'; }
eventually "roam reaches the website through the exit" 40 site roam
check "roam still syncs with the coordinator (its own connection bypasses the exit)" yes synced roam
check "roam's tunnel to the exit carries 0.0.0.0/0" yes bash -c "docker exec $P-roam wg show rat0 allowed-ips | grep -q '0.0.0.0/0'"
check "...but the exit's LAN stays unreachable through it" no nas_page roam 192.168.77.20
check "phone (no exit chosen) can't reach the website"     no site phone
check "gw never consented (-allow-exit): no exit rules"     no docker exec "$P-gw" sh -c '(iptables -S RL-NS-FWD || iptables-legacy -S RL-NS-FWD) 2>/dev/null | grep -q "! -o rat0"'
check "roam2, sent to that exit, gets no internet (fails closed)" no site roam2

echo
echo "=== owners: an exit for its owner's own devices only (@same-owner) ==="
eventually "rafe's server gets internet through rafe's PC" 40 site minesrv
check "a stranger's server asking for that exit gets nothing" no site strangesrv
check "...not even a tunnel to the PC" no bash -c "docker exec $P-strangesrv wg show rat0 peers | grep -q '${KEY[home]}'"
NUM=$(docker exec "$P-minesrv" curl -s --unix-socket /state/agent.sock http://a/devices | jq -r '.[] | select(.name=="home") | .owner')
echo "$NUM" | grep -q "^rafe #[0-9]\{4\}-[0-9]\{4\}$" && ok "devices show their owner: $NUM" || bad "owner not shown: '$NUM'"

echo
echo "=== upkeep: gw measures its power and splits the cost with its users ==="
upkeep() { docker exec "$P-$1" curl -s --unix-socket /state/agent.sock "http://a/upkeep${2:-}"; }
for _ in $(seq 1 5); do nas_page phone "$WEB" >/dev/null 2>&1; done   # the phone uses gw's share
big() { docker exec "$P-gw" sh -c '(iptables -L RL-NS-ACCT -nvx || iptables-legacy -L RL-NS-ACCT -nvx) 2>/dev/null' | awk '$NF=="10.44.0.2" || $(NF-1)=="10.44.0.2" {s+=$2} END {exit !(s > 200)}'; }
check "every packet is counted, both directions (not just each connection's first)" yes big
measured() { upkeep gw | jq -e '.watts == 150 and (.source | test("command")) and .this_month.kwh > 0'; }
eventually "gw measures 150 W and books kWh" 60 measured
phone_booked() { upkeep gw | jq -e '.this_month.parts | map(.owner) | index("device:phone") != null'; }
eventually "gw books the phone as a user of its share (within a minute)" 90 phone_booked
admin_sees() { docker exec "$P-coord" curl -s -H "Authorization: Bearer t" http://localhost:8080/v1/admin/upkeep | jq -e '.[] | select(.host=="gw") | .statement.currency == "EUR"'; }
eventually "the coordinator has gw's statement" 20 admin_sees
owes() { upkeep phone /mine | jq -e '.owes | map(select(.host=="gw" and .amount >= 0)) | length == 1'; }
check "the phone sees what it owes gw" yes owes
check "an even split: the phone's part equals the host's" yes bash -c "docker exec $P-gw curl -s --unix-socket /state/agent.sock http://a/upkeep | jq -e '[.this_month.parts[].amount] | unique | length == 1'"

echo
echo "=== a handed-out WireGuard config, on a device without Ratlines ==="
RESP=$(docker exec "$P-coord" curl -s -H "Authorization: Bearer t" -d '{"name":"tv","share":"web"}' http://localhost:8080/v1/admin/handouts)
CONF=$(echo "$RESP" | jq -r .config)
echo "$CONF" | grep -q "PrivateKey" && ok "the coordinator hands out a config for \"web\"" || bad "no config: $RESP"
check "the policy keeps only its public key" no bash -c "docker exec $P-coord curl -s -H 'Authorization: Bearer t' http://localhost:8080/v1/admin/policy | grep -q \"$(echo "$CONF" | awk '/PrivateKey/{print $3}')\""
# A plain container: just the wg tool, set up from the config by hand.
docker run -d --name "$P-outsider" --network "$NET" --cap-add NET_ADMIN "$IMAGE" sleep 3600 >/dev/null
PK=$(echo "$CONF" | awk '/PrivateKey/{print $3}'); ADDR=$(echo "$CONF" | awk '/^Address/{print $3}')
PUB=$(echo "$CONF" | awk '/^PublicKey/{print $3}'); EP=$(echo "$CONF" | awk '/^Endpoint/{print $3}'); AIP=$(echo "$CONF" | awk '/^AllowedIPs/{print $3}')
docker exec "$P-outsider" sh -c "echo $PK > /k && ip link add wg0 type wireguard && wg set wg0 private-key /k && ip addr add $ADDR dev wg0 && \
  wg set wg0 peer $PUB endpoint $EP allowed-ips $AIP persistent-keepalive 25 && ip link set wg0 up && ip route add $AIP dev wg0"
eventually "the outsider reaches the NAS page through its config" 40 nas_page outsider "$WEB"
check "...and nothing else: the other LAN host (forged route)" no bash -c "docker exec $P-outsider sh -c 'wg set wg0 peer $PUB allowed-ips $AIP,192.168.77.0/24 && ip route add 192.168.77.0/24 dev wg0' && docker exec $P-outsider curl -s -m 4 http://192.168.77.30/ | grep -q other"
docker exec "$P-coord" curl -s -X DELETE -H "Authorization: Bearer t" http://localhost:8080/v1/admin/handouts/tv >/dev/null
revoked() { ! nas_page outsider "$WEB"; }
eventually "revoked: the outsider is cut off" 30 revoked

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[[ $FAIL -eq 0 ]]
