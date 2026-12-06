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
  for c in coord $NODES alice-pc alice-phone; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
declare -A KEY SIG IP=([srv]=1 [alice]=2 [bob]=3) ROLE=([srv]=server [alice]=member [bob]=member) WHO=([srv]=mara [alice]=alice [bob]=bob)
mkdir -p "$WORK/owner"
OWNER=$(agent owner -gen-signing-key) || exit 1
for n in $NODES; do
  mkdir -p "$WORK/$n"
  KEY[$n]=$(agent "$n" -show-key) || exit 1
  SIG[$n]=$(agent "$n" -gen-signing-key) || exit 1
  agent owner -sign-cert -for-name "$n" -for-key "${KEY[$n]}" -for-signing-key "${SIG[$n]}" -for-roles "${ROLE[$n]}" \
    -for-owner "login:${WHO[$n]}" -for-owner-name "${WHO[$n]}" > "$WORK/$n/device.cert" || exit 1
done
# alice's laptop carries her identity (it opens her cloud); bob's doesn't.
AK=$(agent alice -gen-owner-key) || exit 1
agent owner -sign-owner-cert -for-key "$AK" -for-owner login:alice -for-owner-name alice -for-roles member > "$WORK/alice/owner.cert" || exit 1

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
put() { docker exec "$P-$1" sh -c "head -c $3 /dev/urandom > /tmp/$2 && sha256sum < /tmp/$2 | cut -c1-64 > /tmp/$2.sum && curl -sf --unix-socket /state/agent.sock -X POST --data-binary @/tmp/$2 'http://agent/zk/files?name=$2'"; }
same() { docker exec "$P-$1" sh -c "curl -sf --unix-socket /state/agent.sock 'http://agent/zk/files/$2' | sha256sum | cut -c1-64 | cmp -s - /tmp/$2.sum"; }
port() { docker exec "$P-$1" sh -c 'curl -s -m 3 -o /dev/null -w "%{http_code}" http://10.44.0.1:7174/health'; }
port_is() { [ "$(port "$1")" = "$2" ]; }
pieces() { docker exec "$P-srv" sh -c 'find /state/storage/blobs -type f | wc -l'; }
has_pieces() { [ "$(pieces)" -gt 0 ]; }
plain() { docker exec "$P-srv" sh -c 'grep -rl secret.txt /state/storage/blobs'; }
granted() { policy | grep -q '"share":"@storage"'; }
policy() { docker exec "$P-coord" curl -sf -H "Authorization: Bearer t" http://127.0.0.1:8080/v1/admin/policy; }
alices_piece() { docker exec "$P-srv" sh -c 'jq -r "to_entries[] | select(.value.o==\"login:alice\") | .key" /state/storage/owners.json | head -1'; }
del_as() { docker exec "$P-$1" sh -c "curl -s -m 3 -o /dev/null -w '%{http_code}' -X DELETE http://10.44.0.1:7174/blobs/$2"; }

echo
echo "=== before anything is offered ==="
sleep 5
check "alice's cloud has no storage yet" no cloud_ok alice

echo
echo "=== mara offers 1 GB from srv: alice and bob, 1 MB each ==="
check "nothing under 1 GB" no api srv PUT /offers/storage '{"gb":0}'
check "a person can't get more than all of it" no api srv PUT /offers/storage '{"gb":1,"per_person_gb":2}'
check "the offer page shows the disk" yes bash -c "docker exec $P-srv curl -sf --unix-socket /state/agent.sock http://agent/offers | jq -e '.disk_total > 0 and .disk_free > 0 and .disk_free <= .disk_total'"
check "more than the disk has room for is refused" no api srv PUT /offers/storage '{"gb":1000000}'
check "offer it" yes api srv PUT /offers/storage '{"gb":1,"per_person_gb":0.001,"for":["login:alice","login:bob"]}'
check "the offer shows on srv" yes sh -c "docker exec $P-srv curl -sf --unix-socket /state/agent.sock http://agent/offers | jq -e '.storage.gb==1 and (.storage.for|length)==2'"
eventually "the network knows who may" 20 granted
eventually "alice's tunnel to srv's storage opens" 60 port_is alice 200
check "alice's cloud finds srv" yes cloud_ok alice
check "alice stores a file" yes put alice secret.txt 300000
check "and gets the same bytes back" yes same alice secret.txt
check "srv holds pieces" yes has_pieces
check "but not the name (encrypted)" no plain
check "a 3 MB file is over her 1 MB" no put alice big.bin 3000000
check "srv counts what alice keeps" yes sh -c "docker exec $P-srv curl -sf --unix-socket /state/agent.sock http://agent/offers | jq -e '.storage_used_by[\"login:alice\"] > 0'"

echo
echo "=== bob ==="
check "bob's device doesn't carry an identity: no cloud" yes nocloud bob
eventually "bob reaches srv's storage" 60 port_is bob 200
P1=$(alices_piece)
[ -n "$P1" ] && ok "srv knows whose pieces are whose" || bad "no owner recorded for alice's pieces"
check "bob can't delete alice's piece" yes sh -c "[ \"\$(docker exec $P-bob curl -s -m 3 -o /dev/null -w '%{http_code}' -X DELETE http://10.44.0.1:7174/blobs/$P1)\" = 403 ]"
check "her file is still whole" yes same alice secret.txt

echo
echo "=== alice loses her phone: her cloud gets a new key ==="
docker exec -e RATLINES_PASSPHRASE= "$P-alice" ratlines-agent -state-dir /state -backup /state/id.backup >/dev/null 2>&1
check "she saves her identity" yes docker exec "$P-alice" test -s /state/id.backup
for d in alice-pc alice-phone; do
  mkdir -p "$WORK/$d"
  docker cp "$P-alice:/state/id.backup" "$WORK/$d.backup" >/dev/null
  docker run --rm -v "$WORK:/w" alpine:3.20 cp "/w/$d.backup" "/w/$d/id.backup"
  docker run --rm --network "$NET" -e RATLINES_PASSPHRASE= -v "$WORK/$d:/state" "$IMAGE" ratlines-agent -state-dir /state -restore-backup /state/id.backup -name "$d" >/dev/null 2>&1
  docker run -d --name "$P-$d" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$d:/state" "$IMAGE" \
    ratlines-agent -name "$d" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 -advertise "$P-$d:51820" -sync-interval 3s -relay=false >/dev/null
done
key() { docker run --rm -v "$WORK/$1:/state" "$IMAGE" sh -c 'od -An -tx1 /state/cloud.key | tr -d " \n"'; }
lists() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock http://agent/zk/files | grep -q secret.txt; }
eventually "her PC (restored) opens her cloud" 90 lists alice-pc
eventually "her phone (restored) too" 90 lists alice-phone
OLD=$(key alice)
check "she reports the phone lost" yes api alice POST /lost '{"device":"alice-phone"}'
newkey() { [ "$(key alice)" != "$OLD" ]; }
eventually "her laptop made a new cloud key" 30 newkey
pcnew() { [ "$(key alice-pc)" = "$(key alice)" ]; }
eventually "her PC fetched it from the laptop" 90 pcnew
eventually "and still opens her cloud" 60 lists alice-pc
# It may have wiped its keys by now (it heard it's lost): the old one or none, never the new.
PK=$(key alice-phone 2>/dev/null)
check "the lost phone never gets the new key" yes bash -c "[ '$PK' = '$OLD' ] || [ -z '$PK' ]"

echo
echo "=== withdrawing ==="
check "withdraw the offer" yes api srv PUT /offers/storage 'null'
eventually "srv's storage port closes" 20 sh -c "! docker exec $P-alice curl -s -m 2 -o /dev/null http://10.44.0.1:7174/health"
eventually "alice's cloud has no storage again" 30 nocloud alice
eventually "what others kept on srv is deleted" 20 docker exec "$P-srv" sh -c '! test -e /state/storage'
check "her app sees no usable storage" yes sh -c "docker exec $P-alice curl -sf --unix-socket /state/agent.sock http://agent/zk/storage | jq -e '.usable == 0'"

echo
echo "=== offered again: no ghosts ==="
check "srv offers storage again" yes api srv PUT /offers/storage '{"gb":1,"for":["login:alice","login:bob"]}'
eventually "alice's storage is usable again" 60 sh -c "docker exec $P-alice curl -sf --unix-socket /state/agent.sock http://agent/zk/storage | jq -e '.usable == 1'"
emptylist() { docker exec "$P-alice" curl -sf --unix-socket /state/agent.sock http://agent/zk/files | jq -e 'length == 0'; }
eventually "her list doesn't show files that are gone" 60 emptylist
check "and she stores a new one" yes put alice again.txt 1000

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
