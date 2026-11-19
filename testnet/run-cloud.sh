#!/usr/bin/env bash
# The Ratlines cloud end to end: MariaDB for accounts and the file index,
# three storage nodes (agents with -storage-dir) and the cloud server on
# the mesh, so chunk traffic runs over WireGuard.
#
#   upload a 10 MB file -> chunks land on 2 of 3 nodes each, encrypted
#   kill a storage node -> the file still downloads; repair restores 2 copies
#   kill a second node  -> the file still downloads
#
# Requires: docker (pulls mariadb:11.4), the wireguard kernel module, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rlcloud
P=rlcloud
STORES="store1 store2 store3"
NODETOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')

PASS=0
FAIL=0
cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo; echo "--- diagnostics ---"
    docker logs "$P-cloud" 2>&1 | grep -vE "msg=synced" | tail -12 | sed 's/^/  [cloud] /'
    for s in $STORES; do docker logs "$P-$s" 2>&1 | grep -iE "storage|error" | tail -3 | sed "s/^/  [$s] /"; done
  fi
  echo; echo "--- cleaning up ---"
  for c in db cloud $STORES; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  # Storage dirs belong to the containers' root: remove them from inside one.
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
sql() { docker exec "$P-db" mariadb -uratlines -pdbpass ratlines -N -e "$1"; }
# client <curl args...>: curl inside the cloud container, with a cookie jar
client() { docker exec "$P-cloud" curl -s -b /tmp/jar -c /tmp/jar -H 'X-Ratlines: 1' "$@"; }
export P
export -f sql client

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
for b in ratlines-agent ratlines-coord ratlines-cloud; do
  ( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/$b" ./cmd/$b ) || exit 1
done
sed 's#COPY bin/ratlines-agent bin/ratlines-coord /usr/local/bin/#COPY bin/ratlines-agent bin/ratlines-coord bin/ratlines-cloud /usr/local/bin/#' "$REPO_ROOT/testnet/Dockerfile" > "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.81.0/24 "$NET" >/dev/null || exit 1

echo "=== MariaDB ==="
docker run -d --name "$P-db" --network "$NET" -e MARIADB_ROOT_PASSWORD=rootpass -e MARIADB_DATABASE=ratlines \
  -e MARIADB_USER=ratlines -e MARIADB_PASSWORD=dbpass mariadb:11.4 >/dev/null || exit 1

echo "=== mesh: cloud + three storage nodes ==="
declare -A KEY IP=([cloud]=1 [store1]=11 [store2]=12 [store3]=13)
for n in cloud $STORES; do mkdir -p "$WORK/$n"; KEY[$n]=$(agent "$n" -show-key) || exit 1; done
# The network's anchor, and a certificate for the cloud host that names
# its owner (rat): rat signs in to the web cloud by approving on it.
mkdir -p "$WORK/anchor"
ANCHOR=$(agent anchor -gen-signing-key) || exit 1
CLOUDSIG=$(agent cloud -gen-signing-key) || exit 1
agent anchor -sign-cert -for-name cloud -for-key "${KEY[cloud]}" -for-signing-key "$CLOUDSIG" -for-roles server \
  -for-owner login:rat -for-owner-name rat > "$WORK/cloud/device.cert" || exit 1
cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [{"name": "server", "rules": [{"to": ["server"]}], "capabilities": ["storage_node"]}]},
 "devices": [
$(for n in cloud $STORES; do echo "  {\"name\": \"$n\", \"public_key\": \"${KEY[$n]}\", \"mesh_ip\": \"10.44.0.${IP[$n]}\", \"endpoint\": \"$P-$n:51820\", \"roles\": [\"server\"]},"; done | sed '$ s/,$//')
 ]}
JSON
for s in $STORES; do
  docker run -d --name "$P-$s" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$WORK/$s:/state" -v "$WORK/network.json:/network.json:ro" -e RATLINES_STORAGE_TOKEN="$NODETOKEN" \
    "$IMAGE" ratlines-agent -name "$s" -state-dir /state -state-file /network.json -port 51820 -sync-interval 2s \
      -storage-dir /state/blobs -storage-listen "10.44.0.${IP[$s]}:7070" >/dev/null || exit 1
done
cat > "$WORK/cloud/cloud.json" <<JSON
{"listen": ":8444", "mariadb_dsn": "ratlines:dbpass@tcp($P-db:3306)/ratlines",
 "nodes": ["http://10.44.0.11:7070", "http://10.44.0.12:7070", "http://10.44.0.13:7070"],
 "replicas": 2, "master_key_file": "/state/cloud.key", "repair_interval": "3s",
 "trust_anchors": ["$ANCHOR"]}
JSON
docker run -d --name "$P-cloud" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$WORK/cloud:/state" -v "$WORK/network.json:/network.json:ro" -e RATLINES_CLOUD_NODE_TOKEN="$NODETOKEN" \
  "$IMAGE" sh -c "ratlines-agent -name cloud -state-dir /state -state-file /network.json -port 51820 -sync-interval 2s & \
    exec ratlines-cloud -config /state/cloud.json" >/dev/null || exit 1

echo
echo "=== the cloud comes up ==="
check "cloud server ready (MariaDB schema created)" yes eventually 60 bash -c "docker logs $P-cloud 2>&1 | grep -q 'cloud ready'"
check "tables exist in MariaDB"                     yes eventually 10 bash -c "[ \$(sql 'SHOW TABLES' | wc -l) -eq 5 ]"
check "storage nodes reachable over the mesh"       yes eventually 30 docker exec "$P-cloud" curl -sf -H "Authorization: Bearer $NODETOKEN" http://10.44.0.13:7070/health
check "not signed in: nothing to see"               yes bash -c "[ \$(client -o /dev/null -w '%{http_code}' http://localhost:8444/api/files) = 401 ]"
LOGIN=$(client -X POST http://localhost:8444/api/login)
LID=$(echo "$LOGIN" | jq -r .id); LCODE=$(echo "$LOGIN" | jq -r .code)
check "the sign-in page gets a code"                yes bash -c "[ -n '$LCODE' ] && [ '$LCODE' != null ]"
check "waiting for a device"                        yes bash -c "[ \$(client -o /dev/null -w '%{http_code}' http://localhost:8444/api/login/$LID) = 202 ]"
check "saying no approves nothing"                  no bash -c "echo n | docker exec -i $P-cloud ratlines-agent -state-dir /state -cloud-login http://localhost:8444 $LCODE"
check "the device shows who asks, and approves"     yes bash -c "echo y | docker exec -i $P-cloud ratlines-agent -state-dir /state -cloud-login http://localhost:8444 $LCODE | grep -q 'Signed in as rat'"
check "the browser is signed in"                    yes bash -c "client http://localhost:8444/api/login/$LID | grep -q rat && client http://localhost:8444/api/me | grep -q rat"
check "an account for the owner, no password"       yes bash -c "[ \"\$(sql \"SELECT name, owner FROM users\")\" = \"\$(printf 'rat\\tlogin:rat')\" ]"

echo
echo "=== upload: every chunk on 2 of 3 nodes, encrypted ==="
docker exec "$P-cloud" sh -c 'head -c 10000000 /dev/urandom > /tmp/big.bin; printf "MARKER-PLAINTEXT-%.0s" $(seq 1 2000) >> /tmp/big.bin; sha256sum /tmp/big.bin | cut -d" " -f1 > /tmp/big.sha'
check "upload 10 MB"                       yes bash -c "client --data-binary @/tmp/big.bin 'http://localhost:8444/api/files?name=big.bin' | grep -q '\"name\":\"big.bin\"'"
check "3 chunks recorded"                  yes bash -c "[ \$(sql 'SELECT COUNT(*) FROM chunks') -eq 3 ]"
check "every chunk on exactly 2 nodes"     yes bash -c "[ -z \"\$(sql 'SELECT hash FROM placements GROUP BY hash HAVING COUNT(*) <> 2')\" ] && [ \$(sql 'SELECT COUNT(*) FROM placements') -eq 6 ]"
check "no plaintext on any storage node"   yes bash -c "for s in $STORES; do docker exec $P-\$s sh -c 'grep -rq MARKER-PLAINTEXT /state/blobs' && exit 1; done; exit 0"
FID=$(sql "SELECT id FROM files WHERE name='big.bin'")
download_ok() { client -o /tmp/got.bin "http://localhost:8444/api/files/$FID" && docker exec "$P-cloud" sh -c '[ "$(sha256sum /tmp/got.bin | cut -d" " -f1)" = "$(cat /tmp/big.sha)" ]'; }
export FID
export -f download_ok
check "download matches"                   yes download_ok

echo
echo "=== lose a storage node ==="
# Kill the node holding the most chunks, so repair has real work.
VICTIM=$(sql "SELECT node FROM placements GROUP BY node ORDER BY COUNT(*) DESC, node LIMIT 1" | sed -E 's#.*10\.44\.0\.([0-9]+).*#\1#')
VICTIM_NAME=$(for s in $STORES; do [ "${IP[$s]}" = "$VICTIM" ] && echo "$s"; done)
docker stop "$P-$VICTIM_NAME" >/dev/null
check "download still works without $VICTIM_NAME" yes eventually 15 download_ok
check "repair restores 2 live copies of every chunk" yes eventually 40 bash -c "[ -z \"\$(sql \"SELECT hash FROM placements WHERE node NOT LIKE '%10.44.0.$VICTIM:%' GROUP BY hash HAVING COUNT(*) < 2\")\" ]"

echo
echo "=== lose a second node ==="
SECOND=$(for s in $STORES; do [ "$s" != "$VICTIM_NAME" ] && echo "$s"; done | head -1)
docker stop "$P-$SECOND" >/dev/null
check "download still works with only one node left" yes eventually 20 download_ok

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
