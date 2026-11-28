#!/usr/bin/env bash
# Players' spaces on a gaming machine (pkg/agent/playspace.go): ext4
# images, loop-mounted. The Go test needs root, e2fsprogs and loop
# devices: it runs in a privileged Debian container (testnet/debian-pc).
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d ${RATLINES_WORK:+-p "$RATLINES_WORK"})"
trap 'rm -rf "$WORK"' EXIT
( cd "$REPO_ROOT" && CGO_ENABLED=0 go test -c -o "$WORK/agent.test" ./pkg/agent ) || exit 1
docker build --network=host -q -t ratlines-test-debian "$REPO_ROOT/testnet/debian-pc" >/dev/null || exit 1
docker run --rm --privileged -v "$WORK/agent.test:/agent.test:ro" ratlines-test-debian sh -c '
  for i in $(seq 0 31); do [ -e /dev/loop$i ] || mknod /dev/loop$i b 7 $i; done
  /agent.test -test.run TestPlaySpace -test.v'
