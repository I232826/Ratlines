#!/usr/bin/env bash
# The real Linux Bluetooth stack, without radios: BlueZ's btvirt makes two
# virtual controllers (through /dev/vhci) that "hear" each other, and the
# pkg/bluetooth LE test, and the whole Bluetooth gossip protocol, run
# between them.
#
# Bluetooth sockets exist only in the host's network namespace, so the
# container is privileged and on the host network, and the virtual
# adapters belong to the HOST's Bluetooth stack while it runs:
#
#   - systemd starts the host's bluetoothd when they appear (and leaves it
#     running), and bluetoothd stores their details in /var/lib/bluetooth;
#   - on a desktop, the host's bluetoothd drops the unpaired test link the
#     moment one of its plugins wants an encrypted read (PipeWire's
#     Bluetooth MIDI service is enough) — the LE tests then fail with
#     "permission denied". That is the "pair desktops once" case from the
#     README, not a bug; run this on a headless machine (no PipeWire).
#
# So it only runs when asked: RATLINES_BT_HW=1 testnet/run-bluetooth-hw.sh
#
# Requires: docker, Go.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
trap 'rm -rf "$WORK"' EXIT

if [ "${RATLINES_BT_HW:-}" != 1 ]; then
  awk 'NR>1 && /^#/ {print; next} NR>1 {exit}' "$0"; exit 2
fi
if ls /sys/class/bluetooth/hci* >/dev/null 2>&1; then
  echo "this host already has Bluetooth adapters; run the test on them directly:"
  echo "  RATLINES_BT_TEST=1 go test ./pkg/bluetooth ./pkg/p2p -run 'TestLE|OverLE' -v   (as root, needs hci0 and hci1)"; exit 2
fi
LOADED_BEFORE=$(lsmod | awk '{print $1}' | grep -xE 'bluetooth|hci_vhci' | sort | tr '\n' ' ')

( cd "$REPO_ROOT" && CGO_ENABLED=0 go test -c -o "$WORK/bluetooth.test" ./pkg/bluetooth ) || exit 1
( cd "$REPO_ROOT" && CGO_ENABLED=0 go test -c -o "$WORK/p2p.test" ./pkg/p2p ) || exit 1

docker run --rm --privileged --network host -v "$WORK:/w" debian:trixie-slim sh -c '
  set -e
  apt-get update -qq >/dev/null 2>&1
  apt-get install -y -qq --no-install-recommends bluez-test-tools bluez >/dev/null 2>&1
  btvirt -l2 >/dev/null 2>&1 &
  for i in $(seq 1 20); do [ -e /sys/class/bluetooth/hci1 ] && break; sleep 0.5; done
  # Powered (bluetoothd may have done it already); the agent advertises itself.
  hciconfig hci0 up && hciconfig hci1 up
  hciconfig | grep -E "^hci|BD Address|PSCAN" | sed "s/^/  /"
  set +e
  RATLINES_BT_TEST=1 /w/bluetooth.test -test.run "LE|Open" -test.v >/w/hw.out 2>&1; s1=$?
  RATLINES_BT_TEST=1 /w/p2p.test -test.run "BluetoothOverLE" -test.v >>/w/hw.out 2>&1; s2=$?
  grep -E "^(=== RUN|--- |    [a-z_]+_test.go)" /w/hw.out | sed "s/^/  /"
  kill %1 2>/dev/null
  [ $s1 -eq 0 ] && [ $s2 -eq 0 ]
'
RESULT=$?

# Unload what this test loaded (if nothing else uses it).
LOADED_NOW=$(lsmod | awk '{print $1}' | grep -xE 'bluetooth|hci_vhci' | sort | tr '\n' ' ')
if [ "$LOADED_NOW" != "$LOADED_BEFORE" ]; then
  docker run --rm --privileged -v /lib/modules:/lib/modules:ro alpine:3.20 sh -c \
    'apk add -q kmod >/dev/null 2>&1; modprobe -r hci_vhci 2>/dev/null; modprobe -r bluetooth 2>/dev/null; true'
fi
echo "kernel Bluetooth modules now loaded: $(lsmod | awk '{print $1}' | grep -xE 'bluetooth|hci_vhci' | tr '\n' ' ')"
[ $RESULT -eq 0 ] && echo "LE L2CAP over the kernel Bluetooth stack: OK" || echo "Bluetooth test FAILED"
exit $RESULT
