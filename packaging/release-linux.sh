#!/usr/bin/env bash
# Builds what a GitHub release carries for Linux, into packaging/dist:
#   ratlines-<version>-linux-{amd64,arm64,armv7}.{deb,rpm,pkg.tar.zst}:
#     the packages install.sh picks from (one command, any distro)
#   install.sh
#   ratlines-<version>-linux-{amd64,arm64,armv7}.tar.gz (armv7: 32-bit
#   Raspberry Pi OS and other ARMv7 boards)
#     ratlines-agent (also rali), desktop/ (the app, its installer, icon, fonts)
#   SHA256SUMS
# The small installers an invite makes (the app, "Make installer…") fetch
# these and check them against the sums they carry. Needs Go.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/.."
VERSION="${VERSION:-$(cd "$ROOT" && git describe --tags --always 2>/dev/null | sed 's/^v//')}"
DIST="$HERE/dist"
mkdir -p "$DIST"
rm -f "$DIST"/ratlines-*-linux-* "$DIST/install.sh" "$DIST/SHA256SUMS" "$DIST/SHA256SUMS.sig"
for ARCH in amd64 arm64 armv7; do
  NAME="ratlines-$VERSION-linux-$ARCH"
  GOARCH=$ARCH; GOARM=
  [ "$ARCH" = armv7 ] && GOARCH=arm GOARM=7
  PKG="$HERE/build/$NAME"
  rm -rf "$PKG"
  mkdir -p "$PKG/desktop/fonts"
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH GOARM=$GOARM go build -trimpath \
      -ldflags "-s -w -X main.Version=$VERSION" -o "$PKG/ratlines-agent" ./cmd/ratlines-agent )
  install -m755 "$ROOT/desktop/ratlines-app" "$ROOT/desktop/install.sh" "$PKG/desktop/"
  install -m644 "$ROOT/desktop/org.ratlines.Ratlines.desktop" "$ROOT/desktop/org.ratlines.Ratlines.svg" "$PKG/desktop/"
  install -m644 "$ROOT"/desktop/fonts/* "$PKG/desktop/fonts/"
  install -m644 "$ROOT/LICENSE" "$HERE/org.ratlines.owner-key.policy" "$PKG/"
  # Reproducible archive: fixed owner, order and times.
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00Z' \
      -C "$PKG" -cf - . | gzip -n -9 > "$DIST/$NAME.tar.gz"
done
# The packages: .deb, .rpm and Arch's, for each architecture (nfpm,
# pinned; packaging/nfpm.yaml says what goes where).
NFPM="${NFPM:-$(command -v nfpm || echo "$(go env GOPATH)/bin/nfpm")}"
[ -x "$NFPM" ] || GOBIN="$(go env GOPATH)/bin" go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0
PKGVER="${VERSION%%-*}"   # 0.1.4 (a git describe suffix isn't a package version)
for ARCH in amd64 arm64 armv7; do
  NARCH=$ARCH; [ "$ARCH" = armv7 ] && NARCH=arm7
  for FMT in deb rpm archlinux; do
    EXT=$FMT; [ "$FMT" = archlinux ] && EXT=pkg.tar.zst
    install -Dm755 "$HERE/build/ratlines-$VERSION-linux-$ARCH/ratlines-agent" "$HERE/build/nfpm/ratlines-agent"
    ( cd "$HERE" && VERSION="$PKGVER" ARCH="$NARCH" "$NFPM" pkg -f nfpm.yaml -p "$FMT" -t "$DIST/ratlines-$VERSION-linux-$ARCH.$EXT" >/dev/null )
  done
done
install -m755 "$ROOT/install.sh" "$DIST/install.sh"
( cd "$DIST" && sha256sum ratlines-"$VERSION"-linux-* install.sh > SHA256SUMS )
cat "$DIST/SHA256SUMS"
# Machines update only from releases signed with the author's key
# (pkg/update/release.pub). The key is the author's, so they sign:
echo
echo "Sign it: ssh-keygen -Y sign -f ~/.config/ratlines-release/release_ed25519 -n ratlines-release $DIST/SHA256SUMS"
echo "(SHA256SUMS.sig goes into the release too.)"
