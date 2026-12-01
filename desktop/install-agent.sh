#!/bin/sh
# Install the Ratlines agent on this machine as a system service, and the
# short command rali. Then, one of:
#
#   sudo desktop/install-agent.sh --start-network YOURNAME   a new network, this machine its first
#   sudo desktop/install-agent.sh --invite CODE              join with an invite someone made
#   sudo desktop/install-agent.sh --join CODE                one of your own devices (code from "Add a device")
#
# --meeting-point HOST:PORT: with --invite or --join, when the invite's
# addresses are out of date (a meeting point's public address changed).
#   sudo desktop/install-agent.sh                            keep what this machine has (p2p.json, or
#                                                            --coordinator URL with a certificate)
#
# --public ADDRESS: this machine is reachable from the internet at ADDRESS
# (your router forwards port 4001, TCP and UDP, to it): it then
# helps others find each other, and they reach it directly.
#
# The agent comes from --agent FILE, or is built here (needs Go).
# The desktop app: desktop/install.sh, as yourself.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
STATE=/var/lib/ratlines
AGENT=""; START=""; INVITE=""; JOIN=""; COORD=""; PUBLIC=""; MEET=""
DEVICE="$(hostname -s 2>/dev/null || hostname)"
while [ $# -gt 0 ]; do
  case "$1" in
    --agent) AGENT=$2; shift ;;
    --start-network) START=$2; shift ;;
    --invite) INVITE=$2; shift ;;
    --join) JOIN=$2; shift ;;
    --coordinator) COORD=$2; shift ;;
    --name) DEVICE=$2; shift ;;
    --public) PUBLIC=$2; shift ;;
    --meeting-point) MEET=$2; shift ;;
    *) echo "unknown: $1" >&2; exit 2 ;;
  esac
  shift
done
[ "$(id -u)" = 0 ] || { echo "Run it with sudo: it installs a system service." >&2; exit 1; }
USER_NAME="${SUDO_USER:-root}"

if [ -z "$AGENT" ]; then
  command -v go >/dev/null || { echo "No --agent FILE and no Go to build one." >&2; exit 1; }
  AGENT="$(mktemp)"
  ( cd "$HERE/.." && sudo -u "$USER_NAME" env CGO_ENABLED=0 go build -trimpath -o "$AGENT" ./cmd/ratlines-agent )
fi
install -m755 "$AGENT" /usr/local/bin/ratlines-agent
ln -sf ratlines-agent /usr/local/bin/rali
mkdir -p "$STATE" && chmod 700 "$STATE"

A="/usr/local/bin/ratlines-agent -state-dir $STATE"
if [ -n "$START" ]; then
  $A -start-network -name "$DEVICE" -owner-name "$START"
elif [ -n "$INVITE" ]; then
  $A -accept-invite "$INVITE" -name "$DEVICE" ${MEET:+-meeting-point "$MEET"}
elif [ -n "$JOIN" ]; then
  $A -join "$JOIN" -name "$DEVICE" ${MEET:+-meeting-point "$MEET"}
fi
if [ -s "$STATE/p2p.json" ]; then
  ARGS="-p2p-config $STATE/p2p.json"
  if [ -n "$PUBLIC" ]; then
    case "$PUBLIC" in *:*) P="/ip6/$PUBLIC" ;; *[!0-9.]*) P="/dns/$PUBLIC" ;; *) P="/ip4/$PUBLIC" ;; esac
    T="$(mktemp)"
    python3 - "$STATE/p2p.json" "$P/tcp/4001" > "$T" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
c["announce"], c["meeting_point"], c["public_port"] = [sys.argv[2]], True, 4001
print(json.dumps(c, indent=2))
PY
    install -m600 "$T" "$STATE/p2p.json"; rm -f "$T"
    case "$PUBLIC" in *:*) EP="[$PUBLIC]:4001" ;; *) EP="$PUBLIC:4001" ;; esac
    ARGS="$ARGS -port 4001 -advertise $EP"
  fi
elif [ -n "$COORD" ]; then
  ARGS="-coordinator $COORD"
elif [ -s "$STATE/coordinator" ]; then
  ARGS="-coordinator $(cat "$STATE/coordinator")"
else
  echo "This machine isn't in a network: --start-network NAME, --invite CODE, or --coordinator URL." >&2
  exit 1
fi

# Unlocking the owner key on a laptop that holds it: the user's own
# password or fingerprint (polkit).
install -Dm644 "$HERE/../packaging/org.ratlines.owner-key.policy" /usr/share/polkit-1/actions/org.ratlines.owner-key.policy 2>/dev/null || true
cat > /etc/systemd/system/ratlines-agent.service <<UNIT
[Unit]
Description=Ratlines agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/ratlines-agent -name $DEVICE -state-dir $STATE $ARGS -control-socket /run/ratlines/agent.sock -control-owner $USER_NAME
RuntimeDirectory=ratlines
RuntimeDirectoryPreserve=yes
Restart=always
RestartSec=5
# A wiped agent (exit 78) has nothing to run until it's added again.
RestartPreventExitStatus=78

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now ratlines-agent
echo
echo "Ratlines runs as $DEVICE. The app: desktop/install.sh (as yourself), then \"Ratlines\" from your apps."
