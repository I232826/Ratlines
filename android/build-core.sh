#!/usr/bin/env bash
# Builds the Go engine as app/src/main/jniLibs/<abi>/libratlines.so with
# the Android NDK. ANDROID_NDK_HOME, or the newest NDK in ~/Android/Sdk/ndk.
# -checklinkname=0: libp2p's Android network helper (wlynxg/anet) links
# into the net package's internals, which Go otherwise refuses.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1)}"
[ -d "$NDK" ] || { echo "no Android NDK (set ANDROID_NDK_HOME)"; exit 1; }
TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=29
ABIS="${ABIS:-arm64-v8a x86_64}"
for abi in $ABIS; do
  case $abi in
    arm64-v8a) goarch=arm64; cc=aarch64-linux-android$API-clang ;;
    x86_64)    goarch=amd64; cc=x86_64-linux-android$API-clang ;;
    armeabi-v7a) goarch=arm; cc=armv7a-linux-androideabi$API-clang ;;
    *) echo "unknown ABI $abi"; exit 1 ;;
  esac
  out="$HERE/app/src/main/jniLibs/$abi"
  mkdir -p "$out"
  ( cd "$HERE/.." && CGO_ENABLED=1 GOOS=android GOARCH=$goarch CC="$TC/$cc" \
      go build -trimpath -buildmode=c-shared -ldflags="-s -w -checklinkname=0" -o "$out/libratlines.so" ./cmd/ratlines-android )
  rm -f "$out/libratlines.h"
  echo "$abi: $(du -h "$out/libratlines.so" | cut -f1)"
done
