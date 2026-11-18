# Helpers for driving the Android app in tests (source this file).
#
#   DEV=emulator-5554 . testnet/android-dev.sh
#   rl_enroll emu-x 10.44.0.70     # enroll the app's identity in testnet/dev-desktop.sh's network
#   rl_tap Connect; rl_texts
#
# Every interaction first checks that only the Ratlines app is on screen:
# otherwise nothing is sent and any screen dump is deleted. The phone may
# be someone's private one: notifications and other apps are never read.
ADB="$HOME/Android/Sdk/platform-tools/adb${DEV:+ -s $DEV}"
RL_TMP="${RL_TMP:-$(mktemp -d)}"

rl_ours() {
  $ADB shell dumpsys activity activities | grep -q "topResumedActivity=.*org.ratlines.app" || { echo "Ratlines not in front: stopping"; return 1; }
  $ADB shell uiautomator dump /data/local/tmp/rl.xml >/dev/null 2>&1 && $ADB pull /data/local/tmp/rl.xml "$RL_TMP/rl.xml" >/dev/null 2>&1
  $ADB shell rm -f /data/local/tmp/rl.xml
  python3 -c "
import re,sys;x=open('$RL_TMP/rl.xml').read();p=set(re.findall(r'package=\"([^\"]+)\"',x))
sys.exit(0 if p=={'org.ratlines.app'} else 1)" || { rm -f "$RL_TMP/rl.xml"; echo "something else is on screen: stopping"; return 1; }
}

rl_xy() { # center of the element with this text (exact match first, then prefix)
  python3 - "$RL_TMP/rl.xml" "$1" <<'PY'
import re,sys,html
x=open(sys.argv[1]).read()
nodes=[]
for m in re.finditer(r'<node [^>]*>',x):
    n=m.group(0); t=re.search(r' text="([^"]*)"',n)
    if t: nodes.append((html.unescape(t.group(1)),n))
pick=[n for t,n in nodes if t==sys.argv[2]] or [n for t,n in nodes if t.startswith(sys.argv[2])]
if pick:
    b=list(map(int,re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"',pick[0]).groups())); print((b[0]+b[2])//2,(b[1]+b[3])//2)
PY
}
rl_tap()   { rl_ours || return 1; local p; p=$(rl_xy "$1"); [ -n "$p" ] || { echo "no '$1' on screen"; return 1; }; $ADB shell input tap $p; }
rl_swipe() { rl_ours || return 1; $ADB shell input swipe 540 1500 540 400 300; }
rl_texts() { rl_ours || return 1; python3 -c "
import re;x=open('$RL_TMP/rl.xml').read();print([t for t in re.findall(r'text=\"([^\"]*)\"',x) if t])"; }

# rl_enroll NAME MESH_IP [ROLE]: sign the app's current keys into the dev
# network (testnet/dev-desktop.sh), register the device, and configure the app.
rl_enroll() {
  local name=$1 ip=$2 role=${3:-mobile} WG SK D=$HOME/.cache/ratlines-dev
  $ADB shell am start -n org.ratlines.app/.MainActivity >/dev/null; sleep 6
  rl_ours || return 1
  read WG SK < <(python3 -c "
import re;x=open('$RL_TMP/rl.xml').read();t=[t for t in re.findall(r'text=\"([^\"]*)\"',x) if t];print(t[t.index('WIREGUARD KEY')+1], t[t.index('SIGNING KEY')+1])")
  docker run --rm --network none -v "$D/owner:/state" ratlines-test:latest ratlines-agent -state-dir /state -sign-cert \
    -for-name "$name" -for-key "$WG" -for-signing-key "$SK" -for-roles "$role" > "$RL_TMP/c.cert" || return 1
  curl -s -X DELETE -H "Authorization: Bearer dev-admin-token" "http://127.0.0.1:8094/v1/admin/devices/$name" >/dev/null
  curl -s -X POST -H "Authorization: Bearer dev-admin-token" -H "Content-Type: application/json" \
    -d "{\"name\":\"$name\",\"public_key\":\"$WG\",\"mesh_ip\":\"$ip\",\"roles\":[\"$role\"]}" http://127.0.0.1:8094/v1/admin/devices >/dev/null
  printf '{"name":"%s","coordinator":"http://127.0.0.1:8094"}' "$name" > "$RL_TMP/m.json"
  $ADB push "$RL_TMP/c.cert" /data/local/tmp/device.cert >/dev/null; $ADB push "$RL_TMP/m.json" /data/local/tmp/mobile.json >/dev/null
  $ADB shell run-as org.ratlines.app cp /data/local/tmp/device.cert files/device.cert
  $ADB shell run-as org.ratlines.app cp /data/local/tmp/mobile.json files/mobile.json
  $ADB shell rm -f /data/local/tmp/device.cert /data/local/tmp/mobile.json; rm -f "$RL_TMP/c.cert" "$RL_TMP/m.json"
  $ADB shell am force-stop org.ratlines.app; $ADB shell am start -n org.ratlines.app/.MainActivity >/dev/null; sleep 5
}
