#!/usr/bin/env bash
# The installers an invite makes (the desktop app's "Make installer…"):
# the small one fetches a release and installs it only if it matches the
# sums it carries; the complete one carries Ratlines itself (offline).
#
# A web server stands in for GitHub. Each installer runs on a fresh
# "PC" (a container; systemctl is a stand-in there) and lets it in.
#
# Requires: docker (it pulls debian:stable-slim for the Debian PC), Go,
# python3 with GTK 4 / libadwaita bindings (the app is imported to build
# the installers).
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
CTX="$WORK/ctx"
NET=ratlines-in0
IMAGE=ratlines-test:latest
P=ratlines-in0
PASS=0
FAIL=0
cleanup() {
  echo; echo "--- cleaning up ---"
  for c in founder web; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" alpine:3.20 sh -c 'rm -rf /w/*' >/dev/null 2>&1
  rm -rf "$WORK"
}
[ "${KEEP:-}" = 1 ] || trap cleanup EXIT
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
check() { local desc="$1" expect="$2"; shift 2
  if "$@" >/dev/null 2>&1; then [ "$expect" = yes ] && ok "$desc" || bad "$desc (it worked, but shouldn't)"
  else [ "$expect" = no ] && ok "$desc" || bad "$desc (it failed)"; fi; }
eventually() { local desc="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do "$@" >/dev/null 2>&1 && { ok "$desc"; return 0; }; sleep 1; done; bad "$desc"; return 1; }

echo "=== building ==="
mkdir -p "$CTX/bin" "$WORK/founder" "$WORK/web" "$WORK/inst"
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-agent" ./cmd/ratlines-agent ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$CTX/bin/ratlines-coord" ./cmd/ratlines-coord ) || exit 1
cp "$REPO_ROOT/testnet/Dockerfile" "$CTX/Dockerfile"
docker build --network=host -q -t "$IMAGE" "$CTX" >/dev/null || exit 1
# A Debian PC too (sh is dash there); SKIP_DEBIAN=1 leaves it out.
DEBIAN_IMAGE=
if [ "${SKIP_DEBIAN:-}" != 1 ]; then
  docker build --network=host -q -t ratlines-test-debian "$REPO_ROOT/testnet/debian-pc" >/dev/null && DEBIAN_IMAGE=ratlines-test-debian
fi
VERSION=test bash "$REPO_ROOT/packaging/release-linux.sh" >/dev/null || exit 1
cp "$REPO_ROOT"/packaging/dist/ratlines-test-linux-*.tar.gz "$REPO_ROOT/packaging/dist/SHA256SUMS" "$WORK/web/"
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --subnet 172.31.97.0/24 "$NET" >/dev/null || exit 1

echo
echo "=== a network, and a stand-in for GitHub ==="
docker run --rm -v "$WORK/founder:/state" "$IMAGE" ratlines-agent -state-dir /state -start-network -name founder -owner-name rafe >/dev/null 2>&1
docker run -d --name "$P-founder" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun -v "$WORK/founder:/state" "$IMAGE" \
  ratlines-agent -name founder -state-dir /state -p2p-config /state/p2p.json -port 51820 -advertise "$P-founder:51820" -sync-interval 3s >/dev/null
docker run -d --name "$P-web" --network "$NET" -p 127.0.0.1:18097:8000 -v "$WORK/web:/srv:ro" "$IMAGE" busybox-extras httpd -f -p 8000 -h /srv >/dev/null
api() { docker exec "$P-$1" curl -sf --unix-socket /state/agent.sock -X "$2" -H "Content-Type: application/json" ${4:+--data "$4"} "http://agent$3"; }
eventually "the founder's agent runs" 30 api founder GET /invites  # inviting is switched on last
sleep 5
for who in small complete tampered debian noipt; do
  api founder POST /invites "{\"name\":\"$who\",\"roles\":[\"member\"],\"days\":1}" > "$WORK/inst/$who.json"
done
check "three invites" yes test -s "$WORK/inst/tampered.json"

echo
echo "=== the app makes the installers ==="
# The app, imported: its fetch_release against the stand-in (as the PC
# running the app sees it), and build_installer for both kinds.
RATLINES_RELEASE_BASE=http://127.0.0.1:18097 python3 - "$REPO_ROOT/desktop/ratlines-app" "$WORK" "$P-web" "$CTX/bin/ratlines-agent" <<'PY' > "$WORK/inst/make.log" 2>&1
import importlib.machinery, importlib.util, json, sys
path, work, web, agent = sys.argv[1:]
loader = importlib.machinery.SourceFileLoader("ratlines_app", path)
spec = importlib.util.spec_from_loader("ratlines_app", loader)
app = importlib.util.module_from_spec(spec)
loader.exec_module(app)
rel = app.fetch_release()
assert rel["tag"] == "test" and set(rel["arch"]) == {"amd64", "arm64", "armv7"}, rel
# The PCs reach the stand-in by its name in the test network.
rel["arch"] = {a: (u.replace("127.0.0.1:18097", web + ":8000"), s) for a, (u, s) in rel["arch"].items()}
inv = lambda n: json.load(open(f"{work}/inst/{n}.json"))
app.build_installer(f"{work}/inst/small.sh", inv("small"), release=rel)
app.build_installer(f"{work}/inst/debian.sh", inv("debian"), release=rel)
app.build_installer(f"{work}/inst/noipt.sh", inv("noipt"), release=rel)
bad = {"tag": "test", "arch": {a: (u, "0" * 64) for a, (u, s) in rel["arch"].items()}}
app.build_installer(f"{work}/inst/tampered.sh", inv("tampered"), release=bad)
app.build_installer(f"{work}/inst/complete.sh", inv("complete"), agent_bin=open(agent, "rb").read())
print("made")
PY
grep -q '^made' "$WORK/inst/make.log" && ok "both kinds made (the release found through fetch_release)" || { bad "making them: $(tail -5 "$WORK/inst/make.log")"; }
SMALL=$(stat -c %s "$WORK/inst/small.sh" 2>/dev/null || echo 0)
FULL=$(stat -c %s "$WORK/inst/complete.sh" 2>/dev/null || echo 0)
[ "$SMALL" -gt 0 ] && [ "$SMALL" -lt 20000 ] && ok "the small one is small ($SMALL bytes)" || bad "small installer: $SMALL bytes"
[ "$FULL" -gt 10000000 ] && ok "the complete one carries Ratlines ($((FULL / 1000000)) MB)" || bad "complete installer: $FULL bytes"
check "the small one carries no payload" no grep -q '^__PAYLOAD__$' "$WORK/inst/small.sh"

# A fresh "PC": the installer runs as root there; systemctl is a stand-in,
# the agent is started by hand afterwards.
pc() { local name="$1" script="$2"
  mkdir -p "$WORK/$name"
  docker run --rm --name "$P-$name" --network "$NET" -v "$WORK/inst:/inst:ro" -v "$WORK/$name:/var/lib/ratlines" "$IMAGE" sh -c '
    rm -f /usr/local/bin/ratlines-agent /usr/local/bin/rali
    printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl && chmod +x /usr/local/bin/systemctl
    sh /inst/'"$script"' '"$name"'; echo "exit=$?"; ls /usr/local/bin/ratlines-agent 2>/dev/null' > "$WORK/inst/$name.out" 2>&1
}

echo
echo "=== the small installer, on a fresh PC ==="
pc pc-small small.sh
grep -q "Downloading Ratlines test" "$WORK/inst/pc-small.out" && ok "it downloads the release" || bad "download: $(tail -3 "$WORK/inst/pc-small.out")"
grep -q "you're in" "$WORK/inst/pc-small.out" && ok "and lets the PC in" || bad "small: $(tail -5 "$WORK/inst/pc-small.out")"
check "the PC carries its own certificate" yes test -s "$WORK/pc-small/device.cert"
check "certified through rafe" yes bash -c "docker run --rm -v '$WORK/pc-small:/s' $IMAGE jq -e '.via.owner_name == \"rafe\"' /s/owner.cert"

echo
echo "=== the small installer on Debian, run by a user with sudo ==="
if [ -z "${DEBIAN_IMAGE:-}" ]; then
  echo "  (skipped: no Debian image)"
else
  mkdir -p "$WORK/pc-debian"
  docker run --rm --name "$P-pc-debian" --network "$NET" --cap-add NET_ADMIN -v "$WORK/inst:/inst:ro" -v "$WORK/pc-debian:/var/lib/ratlines" "$DEBIAN_IMAGE" \
    su - rafe -c 'cp /inst/debian.sh ~ && sh ~/debian.sh pc-debian; echo "exit=$?"' > "$WORK/inst/pc-debian.out" 2>&1
  grep -q "you're in" "$WORK/inst/pc-debian.out" && ok "Debian: it lets the PC in" || bad "Debian: $(tail -6 "$WORK/inst/pc-debian.out")"
  check "Debian: no shell error on the way (sh is dash)" no grep -E -q "Bad substitution|Illegal option|Syntax error|unexpected|cannot open|Permission denied|No such file|not found" "$WORK/inst/pc-debian.out"
  check "Debian: the app's part ran, and named what it needs" yes grep -q "Python with GTK 4 and libadwaita" "$WORK/inst/pc-debian.out"
  check "Debian: with the right install command" yes grep -q "apt-get install -y python3-gi gir1.2-gtk-4.0 gir1.2-adw-1" "$WORK/inst/pc-debian.out"
  check "Debian: the PC carries its own certificate" yes test -s "$WORK/pc-debian/device.cert"
  mkdir -p "$WORK/pc-noipt"
  docker run --rm --network "$NET" -v "$WORK/inst:/inst:ro" -v "$WORK/pc-noipt:/var/lib/ratlines" "$DEBIAN_IMAGE" \
    sh -c 'rm -f /usr/sbin/iptables* /sbin/iptables*; sh /inst/noipt.sh pc-noipt; echo "exit=$?"; ls /usr/local/bin/ratlines-agent 2>/dev/null' > "$WORK/inst/pc-noipt.out" 2>&1
  check "Debian without iptables: it says so" yes grep -q "Ratlines needs iptables" "$WORK/inst/pc-noipt.out"
  check "and stops before installing anything" no grep -q '^/usr/local/bin/ratlines-agent$' "$WORK/inst/pc-noipt.out"
  check "nobody let in" no test -s "$WORK/pc-noipt/device.cert"
fi

echo
echo "=== a download that isn't what the installer was made for ==="
pc pc-tampered tampered.sh
grep -q "isn't what this installer was made for" "$WORK/inst/pc-tampered.out" && ok "it refuses" || bad "tampered: $(tail -3 "$WORK/inst/pc-tampered.out")"
check "nothing installed" no grep -q '^/usr/local/bin/ratlines-agent$' "$WORK/inst/pc-tampered.out"
check "nobody let in" no test -s "$WORK/pc-tampered/device.cert"

echo
echo "=== the complete installer, on a PC without internet ==="
docker stop "$P-web" >/dev/null
pc pc-complete complete.sh
grep -q "you're in" "$WORK/inst/pc-complete.out" && ok "it lets the PC in, nothing downloaded" || bad "complete: $(tail -5 "$WORK/inst/pc-complete.out")"
check "the PC carries its own certificate" yes test -s "$WORK/pc-complete/device.cert"

echo
echo "=== results: $PASS passed, $FAIL failed ==="
[ "$FAIL" = 0 ]
