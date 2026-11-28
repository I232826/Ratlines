#!/usr/bin/env bash
# Login-based enrollment, end to end, against a fake GitHub (fakeidp).
#
#   laptop runs -enroll -> a "browser" signs in and confirms the code ->
#   laptop gets a cert + mesh IP -> joins the mesh with no token at all.
#   The laptop holds the owner identity: a second device joins by QR code,
#   and the login can't enroll again. An identity that isn't allowed gets
#   nothing. Guardians (bob, carol) bring the identity back onto a new
#   device after everything's lost.
#
# Requires: docker, the wireguard kernel module, a Go toolchain.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
IMAGE=ratlines-test:latest
NET=rlenroll
P=rlenroll

PASS=0
FAIL=0
cleanup() {
  if [ "${FAIL:-0}" -gt 0 ]; then
    echo; echo "--- diagnostics ---"
    docker logs "$P-coord" 2>&1 | grep -iE "enroll|warn|error" | tail -6 | sed 's/^/  [coord] /'
    for f in "$WORK"/*.out; do [ -f "$f" ] && sed "s|^|  [$(basename "$f")] |" "$f" | tail -8; done
  fi
  echo; echo "--- cleaning up ---"
  for c in coord idp srv laptop mallory second again browser bob carol phoenix tablet; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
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
eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
agent() { docker run --rm --network none -v "$WORK/$1:/state" "$IMAGE" ratlines-agent -state-dir /state "${@:2}"; }
# browser <login-url>: sign in with GitHub, confirm, print the final page
browser() {
  docker run --rm --network "$NET" "$IMAGE" sh -c '
    page=$(curl -sL -c /tmp/j -b /tmp/j "$1/github")
    id=$(echo "$page" | grep -o "name=\"id\" value=\"[^\"]*\"" | cut -d\" -f4)
    tok=$(echo "$page" | grep -o "name=\"token\" value=\"[^\"]*\"" | cut -d\" -f4)
    echo "$page" | grep -o "class=\"code\">[^<]*" | head -1
    [ -n "$tok" ] || { echo "NO-CONFIRM-FORM"; echo "$page" | grep -o "<code>[^<]*"; exit 1; }
    curl -s -X POST -d "id=$id" -d "token=$tok" "'"http://$P-coord:8080"'/v1/enroll/confirm" | grep -o "<h1>[^<]*"
  ' sh "$1"
}

echo "=== building binaries and image ==="
mkdir -p "$CTX/bin"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/fakeidp" ./testnet/fakeidp ) || exit 1
sed 's#COPY bin/ratlines-agent bin/ratlines-coord /usr/local/bin/#COPY bin/ratlines-agent bin/ratlines-coord bin/fakeidp /usr/local/bin/#' "$REPO_ROOT/testnet/Dockerfile" > "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.80.0/24 "$NET" >/dev/null || exit 1

echo "=== keys: the enrollment server's own owner key, and a manual srv ==="
mkdir -p "$WORK/enrollkey" "$WORK/srv" "$WORK/laptop" "$WORK/mallory" "$WORK/owner"
ENROLL_KEY=$(agent enrollkey -gen-signing-key) || exit 1
OWNER=$(agent owner -gen-signing-key) || exit 1
SRVKEY=$(agent srv -show-key) || exit 1
SRVSIG=$(agent srv -gen-signing-key) || exit 1
agent owner -sign-cert -for-name srv -for-key "$SRVKEY" -for-signing-key "$SRVSIG" -for-roles server > "$WORK/srv/device.cert" || exit 1

cat > "$WORK/network.json" <<JSON
{"policy": {"roles": [
   {"name": "server",  "rules": [{"to": ["server","desktop"]}]},
   {"name": "desktop", "rules": [{"to": ["server","desktop"]}]}],
   "profile": {"preset": "community"}},
 "devices": [{"name": "srv", "public_key": "$SRVKEY", "mesh_ip": "10.44.0.1", "roles": ["server"]}]}
JSON
cat > "$WORK/enroll.json" <<JSON
{"public_url": "http://$P-coord:8080",
 "providers": {"github": {"client_id": "test-client", "client_secret": "test-secret",
                          "web_base": "http://$P-idp:9000", "api_base": "http://$P-idp:9000"}},
 "signing_key_dir": "/work/enrollkey",
 "mesh_cidr": "10.44.0.0/24",
 "allow": [{"identity": "github:anyrat", "roles": ["desktop"]},
           {"identity": "github:bob", "roles": ["desktop"]},
           {"identity": "github:carol", "roles": ["desktop"]}]}
JSON

echo "=== fake GitHub, coordinator with enrollment, srv ==="
docker run -d --name "$P-idp" --network "$NET" "$IMAGE" fakeidp -addr :9000 >/dev/null || exit 1
docker run -d --name "$P-coord" --network "$NET" -v "$WORK:/work" "$IMAGE" \
  ratlines-coord -addr :8080 -state /work/network.json -trust-anchors "$OWNER,$ENROLL_KEY" -token admintok \
  -enroll-config /work/enroll.json >/dev/null || exit 1
sleep 1
docker run -d --name "$P-srv" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/srv:/state" \
  "$IMAGE" ratlines-agent -name srv -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
  -advertise "$P-srv:51820" -sync-interval 2s >/dev/null || exit 1

echo
echo "=== laptop enrolls by signing in ==="
docker run -d --name "$P-laptop" --network "$NET" -v "$WORK/laptop:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -enroll "http://$P-coord:8080" -name laptop >/dev/null || exit 1
login_url() { docker logs "$P-laptop" 2>&1 | grep -o 'http://[^ ]*/v1/enroll/login/[0-9a-f]*' | head -1; }
code() { docker logs "$P-laptop" 2>&1 | grep -o '[A-Z2-9]\{3\}-[A-Z2-9]\{3\}' | head -1; }
check "the device prints a login link and code" yes eventually 10 bash -c "[ -n \"\$(docker logs $P-laptop 2>&1 | grep -o '/v1/enroll/login/')\" ]"
URL=$(login_url); CODE=$(code)
check "no certificate before anyone signs in" yes bash -c "[ ! -e '$WORK/laptop/device.cert' ]"
browser "$URL" > "$WORK/browser.out" 2>&1
check "the confirm page shows the device's code ($CODE)" yes grep -q "$CODE" "$WORK/browser.out"
check "confirmation page says enrolled"     yes grep -q "laptop is enrolled" "$WORK/browser.out"
check "laptop receives its certificate"     yes eventually 10 bash -c "[ -s '$WORK/laptop/device.cert' ]"
# The cert is 0600, owned by the container's root: read it from a container.
check "certificate grants desktop, issued by the enrollment key" yes bash -c "docker run --rm -v '$WORK/laptop:/state' $IMAGE cat /state/device.cert | jq -e '.roles == [\"desktop\"] and .issuer == \"$ENROLL_KEY\"'"
check "coordinator registered laptop with a mesh IP" yes bash -c "jq -e '.devices[] | select(.name==\"laptop\" and .mesh_ip==\"10.44.0.2\" and .enrolled_by==\"github:anyrat\")' '$WORK/network.json'"
docker logs "$P-laptop" > "$WORK/laptop-enroll.out" 2>&1

echo
echo "=== the enrolled laptop joins with no token ==="
docker rm -f "$P-laptop" >/dev/null
docker run -d --name "$P-laptop" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/laptop:/state" \
  "$IMAGE" ratlines-agent -name laptop -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
  -advertise "$P-laptop:51820" -sync-interval 2s -beacon-sink :9099 -beacon-dns :5353 -beacon-domain lost.test >/dev/null || exit 1
check "laptop -> srv over the mesh" yes eventually 20 docker exec "$P-laptop" ping -c 2 -W 2 10.44.0.1

echo
echo "=== the laptop is the main device: a second device joins by code ==="
check "the laptop holds the owner identity" yes bash -c "docker run --rm -v '$WORK/laptop:/state' $IMAGE sh -c 'test -s /state/owner.key && test -s /state/owner.cert'"
mkdir -p "$WORK/second"
( (sleep 25; echo y) | docker exec -i "$P-laptop" ratlines-agent -state-dir /state -pair > "$WORK/pair.out" 2>&1 ) &
PAIRPID=$!
check "the main device shows a code" yes eventually 15 grep -q "ratlines-pair:v1:" "$WORK/pair.out"
PCODE=$(grep -o 'ratlines-pair:v1:[A-Za-z0-9_:-]*' "$WORK/pair.out" | head -1)
docker run --rm --network "$NET" -v "$WORK/second:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -join "$PCODE" -name second > "$WORK/join.out" 2>&1 &
JOINPID=$!
wait $PAIRPID; wait $JOINPID
check "the owner confirmed it" yes grep -q "Added second" "$WORK/pair.out"
check "the second device got its certificate" yes grep -q "Joined as" "$WORK/join.out"
check "issued by the owner's key, certified by the enrollment key" yes bash -c "docker run --rm -v '$WORK/second:/state' $IMAGE cat /state/device.cert | jq -e '.delegation.issuer == \"$ENROLL_KEY\" and .issuer == .delegation.key and .roles == [\"desktop\"]'"
check "registered by the owner" yes bash -c "jq -e '.devices[] | select(.name==\"second\" and (.enrolled_by | startswith(\"owner:\")))' '$WORK/network.json'"
check "the identity came along: it carries the owner key" yes bash -c "docker run --rm -v '$WORK/second:/state' $IMAGE sh -c 'test -s /state/owner.key && test -s /state/owner.cert && test -s /state/cloud.key'"
cloudkey() { docker run --rm -v "$WORK/$1:/state" "$IMAGE" sh -c 'od -An -tx1 /state/cloud.key | tr -d " \n"'; }
laptopkey() { docker exec "$P-laptop" sh -c 'od -An -tx1 /state/cloud.key | tr -d " \n"'; }
samekey() { local a b; a=$(cloudkey second); b=$(laptopkey); [ -n "$a" ] && [ "$a" = "$b" ]; }
check "and the same cloud key as the laptop" yes samekey
docker run -d --name "$P-second" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/second:/state" \
  "$IMAGE" ratlines-agent -name second -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
  -advertise "$P-second:51820" -sync-interval 2s >/dev/null || exit 1
check "second -> srv over the mesh" yes eventually 20 docker exec "$P-second" ping -c 2 -W 2 10.44.0.1

echo
echo "=== a tablet of his: a mobile device, without the owner key ==="
mkdir -p "$WORK/tablet"
( (sleep 25; echo y) | docker exec -i "$P-laptop" ratlines-agent -state-dir /state -pair > "$WORK/pair2.out" 2>&1 ) &
PAIRPID=$!
check "a code for it" yes eventually 15 grep -q "ratlines-pair:v1:" "$WORK/pair2.out"
PCODE=$(grep -o 'ratlines-pair:v1:[A-Za-z0-9_:-]*' "$WORK/pair2.out" | head -1)
docker run --rm --network "$NET" -e RATLINES_CHASSIS=mobile -v "$WORK/tablet:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -join "$PCODE" -name tablet > "$WORK/join2.out" 2>&1 &
JOINPID=$!
wait $PAIRPID; wait $JOINPID
check "the tablet got its certificate, marked mobile" yes bash -c "docker run --rm -v '$WORK/tablet:/state' $IMAGE cat /state/device.cert | jq -e '.mobile'"
check "and no owner key" no test -e "$WORK/tablet/owner.key"
docker run -d --name "$P-tablet" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/tablet:/state" \
  "$IMAGE" ratlines-agent -name tablet -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
  -advertise "$P-tablet:51820" -sync-interval 2s >/dev/null || exit 1
check "the tablet is on the mesh" yes eventually 20 docker exec "$P-tablet" ping -c 1 -W 2 10.44.0.1

echo
echo "=== the login can't enroll a second time ==="
mkdir -p "$WORK/again"
docker run -d --name "$P-again" --network "$NET" -v "$WORK/again:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -enroll "http://$P-coord:8080" -name again >/dev/null || exit 1
check "it gets a link" yes eventually 10 bash -c "[ -n \"\$(docker logs $P-again 2>&1 | grep -o '/v1/enroll/login/')\" ]"
AURL=$(docker logs "$P-again" 2>&1 | grep -o 'http://[^ ]*/v1/enroll/login/[0-9a-f]*' | head -1)
browser "$AURL" > "$WORK/again.out" 2>&1
check "no confirm form for a login that's already in" yes grep -q NO-CONFIRM-FORM "$WORK/again.out"
check "the device is told why" yes eventually 15 bash -c "docker logs $P-again 2>&1 | grep -q 'already has its identity'"
check "no certificate" yes bash -c "sleep 3; [ ! -e '$WORK/again/device.cert' ]"

echo
echo "=== an identity that isn't allowed gets nothing ==="
docker exec "$P-idp" sh -c 'wget -q -O- --post-data= "http://localhost:9000/set-user?login=mallory"' >/dev/null 2>&1 \
  || docker run --rm --network "$NET" "$IMAGE" curl -s -X POST "http://$P-idp:9000/set-user?login=mallory" >/dev/null
docker run -d --name "$P-mallory" --network "$NET" -v "$WORK/mallory:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -enroll "http://$P-coord:8080" -name sneaky >/dev/null || exit 1
check "mallory's device gets a link" yes eventually 10 bash -c "[ -n \"\$(docker logs $P-mallory 2>&1 | grep -o '/v1/enroll/login/')\" ]"
MURL=$(docker logs "$P-mallory" 2>&1 | grep -o 'http://[^ ]*/v1/enroll/login/[0-9a-f]*' | head -1)
browser "$MURL" > "$WORK/mallory.out" 2>&1
check "no confirm form for an identity that isn't allowed" yes grep -q "NO-CONFIRM-FORM" "$WORK/mallory.out"
check "the refusal names the identity an admin could allow" yes grep -q "github:mallory" "$WORK/mallory.out"
check "no certificate for mallory" yes bash -c "sleep 3; [ ! -e '$WORK/mallory/device.cert' ]"
check "not registered" yes bash -c "! jq -e '.devices[] | select(.name==\"sneaky\")' '$WORK/network.json'"

echo
echo "=== lost mode: the laptop reports the second device stolen ==="
check "the second device can't report itself" no docker exec "$P-second" ratlines-agent -state-dir /state -lost second
check "the laptop reports it lost (also to its own sink, and over DNS)" yes docker exec "$P-laptop" ratlines-agent -state-dir /state -lost second \
  -report-to "http://$P-laptop:9099" -report-dns "lost.test@$P-laptop:5353"
check "it's cut off" yes eventually 10 bash -c "jq -e '.quarantined[] | select(.name==\"second\")' '$WORK/network.json'"
check "it wipes its keys" yes eventually 30 bash -c "docker run --rm -v '$WORK/second:/state' $IMAGE sh -c '! test -e /state/private.key && ! test -e /state/signing.key && ! test -e /state/device.cert && test -e /state/lost.json'"
check "and keeps reporting where it is" yes eventually 30 bash -c "docker logs $P-second 2>&1 | grep -q 'reports where it is to its owner'"
check "the report reaches the coordinator, sealed" yes eventually 20 bash -c "jq -e '.lost[] | select(.name==\"second\") | .reports | length > 0' '$WORK/network.json'"
check "the laptop's sink relays the copy it got" yes eventually 30 bash -c "jq -e '[.lost[] | select(.name==\"second\") | .reports[].from | select(test(\"via laptop\") and (startswith(\"dns\") | not))] | length > 0' '$WORK/network.json'"
check "the DNS fallback arrives too" yes eventually 30 bash -c "jq -e '[.lost[] | select(.name==\"second\") | .reports[].from | select(startswith(\"dns (via laptop)\"))] | length > 0' '$WORK/network.json'"
check "only the owner key opens it (on the laptop)" yes eventually 10 bash -c "docker exec $P-laptop ratlines-agent -state-dir /state -lost-reports second | jq -e '.[0].report.device == \"second\" and (.[0].report.hostname | length > 0)'"
check "the tablet (no key) reads it too: the laptop opens it for it" yes eventually 30 bash -c "docker exec $P-tablet ratlines-agent -state-dir /state -lost-reports second | jq -e '.[0].report.device == \"second\"'"
check "the tablet still holds no key" no test -e "$WORK/tablet/owner.key"
check "the coordinator's copy holds no plaintext" yes bash -c "! jq -r '.lost[] | select(.name==\"second\") | .reports[].sealed' '$WORK/network.json' | base64 -d 2>/dev/null | grep -qa second"
check "its keys don't come back on a restart" yes bash -c "docker restart $P-second >/dev/null; sleep 4; docker run --rm -v '$WORK/second:/state' $IMAGE sh -c '! test -e /state/private.key'"

echo
echo "=== backup: everything's lost but a USB stick ==="
set_user() {
  docker exec "$P-idp" sh -c "wget -q -O- --post-data= 'http://localhost:9000/set-user?login=$1'" >/dev/null 2>&1 \
    || docker run --rm --network "$NET" "$IMAGE" curl -s -X POST "http://$P-idp:9000/set-user?login=$1" >/dev/null
}
# enroll_person LOGIN DEVICE: sign in as LOGIN, enroll DEVICE, start its agent
enroll_person() {
  set_user "$1"; mkdir -p "$WORK/$2"
  docker run -d --name "$P-$2" --network "$NET" -v "$WORK/$2:/state" "$IMAGE" \
    ratlines-agent -state-dir /state -enroll "http://$P-coord:8080" -name "$2" >/dev/null || return 1
  eventually 10 bash -c "docker logs $P-$2 2>&1 | grep -q /v1/enroll/login/" || return 1
  browser "$(docker logs "$P-$2" 2>&1 | grep -o 'http://[^ ]*/v1/enroll/login/[0-9a-f]*' | head -1)" > "$WORK/$2-enroll.out" 2>&1
  eventually 10 bash -c "[ -s '$WORK/$2/device.cert' ]" || return 1
  docker rm -f "$P-$2" >/dev/null
  docker run -d --name "$P-$2" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/$2:/state" \
    "$IMAGE" ratlines-agent -name "$2" -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
    -advertise "$P-$2:51820" -sync-interval 2s >/dev/null
}
check "bob enrolls his PC" yes enroll_person bob bob
check "carol enrolls hers" yes enroll_person carol carol
check "bob's PC is on the mesh" yes eventually 20 docker exec "$P-bob" ping -c 1 -W 2 10.44.0.1
check "carol's PC is on the mesh" yes eventually 20 docker exec "$P-carol" ping -c 1 -W 2 10.44.0.1
LAPKEY=$(docker exec "$P-laptop" sh -c 'od -An -tx1 /state/cloud.key | tr -d " \n"')
check "the laptop saves the identity, locked" yes docker exec -e RATLINES_PASSPHRASE=hunter22hunter22 "$P-laptop" ratlines-agent -state-dir /state -backup /state/id.backup
check "the backup doesn't show its keys" yes bash -c "! docker exec $P-laptop grep -q $LAPKEY /state/id.backup"
mkdir -p "$WORK/phoenix"
docker cp "$P-laptop:/state/id.backup" "$WORK/id.backup" >/dev/null
# Everything of the owner's is gone: a new device, empty, and the stick.
docker rm -f "$P-laptop" "$P-second" >/dev/null 2>&1
cp "$WORK/id.backup" "$WORK/phoenix/id.backup"
check "a wrong passphrase opens nothing" no docker run --rm --network "$NET" -e RATLINES_PASSPHRASE=wrong -v "$WORK/phoenix:/state" "$IMAGE" \
  ratlines-agent -state-dir /state -restore-backup /state/id.backup -name phoenix
check "the right one brings the identity onto the new device" yes bash -c "docker run --rm --network $NET -e RATLINES_PASSPHRASE=hunter22hunter22 -v '$WORK/phoenix:/state' $IMAGE \
  ratlines-agent -state-dir /state -restore-backup /state/id.backup -name phoenix > '$WORK/phoenix.out' 2>&1"
check "the new device holds the owner key" yes bash -c "docker run --rm -v '$WORK/phoenix:/state' $IMAGE sh -c 'test -s /state/owner.key && test -s /state/owner.cert'"
phoenixkey() { [ "$(cloudkey phoenix)" = "$LAPKEY" ] && [ -n "$LAPKEY" ]; }
check "and the same cloud key" yes phoenixkey
check "its certificate is signed by the owner key" yes bash -c "docker run --rm -v '$WORK/phoenix:/state' $IMAGE cat /state/device.cert | jq -e '.delegation.issuer == \"$ENROLL_KEY\" and .issuer == .delegation.key'"
check "it registered itself, as the owner's" yes bash -c "jq -e '.devices[] | select(.name==\"phoenix\" and (.enrolled_by | startswith(\"owner:\")))' '$WORK/network.json'"
docker run -d --name "$P-phoenix" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/phoenix:/state" \
  "$IMAGE" ratlines-agent -name phoenix -state-dir /state -coordinator "http://$P-coord:8080" -port 51820 \
  -advertise "$P-phoenix:51820" -sync-interval 2s >/dev/null || exit 1
check "phoenix -> srv over the mesh" yes eventually 20 docker exec "$P-phoenix" ping -c 2 -W 2 10.44.0.1

echo "=== community alerts: rafe asks the network about the stolen device ==="
api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock "${@:2}"; }
export P; export -f api
check "the new main device publishes the owner certificate" yes eventually 30 bash -c "jq -e '.owner_certs | length > 0' '$WORK/network.json'"
AL=$(api phoenix -X POST -d '{"device":"second","message":"taken from my bag at the station","audience":"network"}' http://agent/alerts)
AID=$(echo "$AL" | jq -r .id)
check "phoenix raises an alert" yes bash -c "[ -n '$AID' ] && [ '$AID' != null ]"
check "bob sees it, and it's not his" yes eventually 15 bash -c "docker exec $P-bob curl -sf --unix-socket /state/agent.sock http://agent/alerts | jq -e '.[] | select(.id==\"$AID\" and .mine==false and .device==\"second\")'"
check "bob replies" yes bash -c "docker exec $P-bob curl -sf --unix-socket /state/agent.sock -X POST -d '{\"message\":\"saw it at the flea market\"}' http://agent/alerts/$AID/replies"
check "the reply is sealed at the coordinator" yes bash -c "! grep -q 'flea market' '$WORK/network.json'"
check "carol can't read replies" no bash -c "docker exec $P-carol curl -sf --unix-socket /state/agent.sock http://agent/alerts/$AID/replies"
check "rafe reads it (opened with the owner key)" yes bash -c "docker exec $P-phoenix curl -sf --unix-socket /state/agent.sock http://agent/alerts/$AID/replies | jq -e '.[0].message == \"saw it at the flea market\" and .[0].from == \"bob\"'"
check "rafe closes it" yes bash -c "docker exec $P-phoenix curl -sf --unix-socket /state/agent.sock -X DELETE http://agent/alerts/$AID"

echo
echo "=== verification and co-ownership: carol verifies; rafe and bob own a PC together ==="
oid() { jq -r ".devices[] | select(.name==\"$1\") | .owner" "$WORK/network.json"; }
RAFE=$(oid phoenix); BOB=$(oid bob); CAROL=$(oid carol)
check "the admin names carol a verifier" yes bash -c "docker run --rm --network $NET $IMAGE curl -sf -X PUT -H 'Authorization: Bearer admintok' -d '[{\"owner\":\"$CAROL\",\"name\":\"carol\"}]' http://$P-coord:8080/v1/admin/verifiers"
check "everyone's owner certificate is published" yes eventually 30 bash -c "jq -e '.owner_certs | length >= 3' '$WORK/network.json'"
check "bob can't verify anyone" no api bob -X POST -d "{\"subject\":\"$RAFE\",\"real_name\":\"x\",\"address\":\"y\"}" http://agent/verify/vouch
check "carol verifies rafe in person" yes eventually 15 api carol -X POST -d "{\"subject\":\"$RAFE\",\"real_name\":\"Rafe Beispiel\",\"address\":\"Hauptstr. 5, Leipzig\",\"how\":\"ID card\"}" http://agent/verify/vouch
check "and bob" yes api carol -X POST -d "{\"subject\":\"$BOB\",\"real_name\":\"Bob Muster\",\"address\":\"Ring 2, Halle\",\"how\":\"ID card\"}" http://agent/verify/vouch
check "the network sees who verified whom, not names" yes bash -c "api phoenix http://agent/verify | jq -e '.verified | length == 2' && ! grep -q 'Beispiel' '$WORK/network.json'"
AG=$(api phoenix -X POST -d "{\"title\":\"The gaming PC\",\"hardware\":\"Ryzen 5600 / RX 7600 in bob's flat\",\"value\":\"900 EUR\",\"members\":[{\"owner\":\"$RAFE\"},{\"owner\":\"$BOB\"}]}" http://agent/agreements | jq -r .id)
check "rafe proposes a co-ownership agreement (GbR terms)" yes bash -c "[ -n '$AG' ] && api bob http://agent/verify | jq -e '.agreements[0].terms | contains(\"705 ff. BGB\")'"
check "rafe signs" yes api phoenix -X POST -d '{"real_name":"Rafe Beispiel","address":"Hauptstr. 5, Leipzig"}' http://agent/agreements/$AG/sign
check "bob signs" yes api bob -X POST -d '{"real_name":"Bob Muster","address":"Ring 2, Halle"}' http://agent/agreements/$AG/sign
check "the agreement is in force" yes bash -c "api bob http://agent/verify | jq -e '.agreements[0].active'"
check "co-owners see each other openly" yes bash -c "api phoenix http://agent/agreements/$AG/members | jq -e '.[\"$BOB\"].real_name == \"Bob Muster\"'"
check "carol isn't a member: no agreement for her" yes bash -c "api carol http://agent/verify | jq -e '.agreements | length == 0'"
OP=$(api bob -X POST -d "{\"member\":\"$RAFE\",\"reason\":\"rafe took the PC and vanished\"}" http://agent/agreements/$AG/open | jq -r .id)
check "bob asks carol to open rafe's identity" yes bash -c "[ -n '$OP' ] && [ '$OP' != null ]"
check "the network sees that it was asked" yes bash -c "api phoenix http://agent/verify | jq -e '.openings[0].reason == \"rafe took the PC and vanished\"'"
check "not opened before the verifier agrees" no api bob http://agent/openings/$OP/result
check "carol agrees" yes api carol -X POST http://agent/openings/$OP/approve
check "bob sees rafe's verified name and address" yes bash -c "api bob http://agent/openings/$OP/result | jq -e '.real_name == \"Rafe Beispiel\" and .address == \"Hauptstr. 5, Leipzig\"'"
check "rafe can't read what bob got" no api phoenix http://agent/openings/$OP/result
check "no real name in the coordinator's state" yes bash -c "! grep -qE 'Beispiel|Muster' '$WORK/network.json'"

echo
echo "======================================="
echo " passed: $PASS   failed: $FAIL"
echo "======================================="
[ "$FAIL" -eq 0 ]
