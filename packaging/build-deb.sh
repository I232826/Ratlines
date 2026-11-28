#!/usr/bin/env bash
# Builds packaging/dist/ratlines_<version>_<arch>.deb for amd64 and arm64
# with dpkg-deb (no other tools). Needs Go.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/.."
VERSION="${VERSION:-$(cd "$ROOT" && git describe --tags --always 2>/dev/null | sed 's/^v//; s/-/+/g')}"
mkdir -p "$HERE/dist"
for ARCH in amd64 arm64; do
  PKG="$HERE/build/ratlines_${VERSION}_$ARCH"
  rm -rf "$PKG"
  mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/scalable/apps" \
           "$PKG/usr/share/fonts/ratlines" "$PKG/usr/lib/systemd/system" "$PKG/usr/share/doc/ratlines"
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath \
      -ldflags "-s -w -X main.Version=$VERSION" -o "$PKG/usr/bin/ratlines-agent" ./cmd/ratlines-agent )
  ln -s ratlines-agent "$PKG/usr/bin/rali"
  install -m755 "$ROOT/desktop/ratlines-app" "$PKG/usr/bin/ratlines-app"
  install -m644 "$ROOT/desktop/org.ratlines.Ratlines.desktop" "$PKG/usr/share/applications/"
  install -m644 "$ROOT/desktop/org.ratlines.Ratlines.svg" "$PKG/usr/share/icons/hicolor/scalable/apps/"
  install -m644 "$ROOT"/desktop/fonts/* "$PKG/usr/share/fonts/ratlines/"
  install -m644 "$HERE/ratlines-agent.service" "$PKG/usr/lib/systemd/system/"
  install -Dm644 "$HERE/org.ratlines.owner-key.policy" "$PKG/usr/share/polkit-1/actions/org.ratlines.owner-key.policy"
  install -m644 "$ROOT/LICENSE" "$PKG/usr/share/doc/ratlines/copyright"
  install -m755 "$HERE/postinst" "$HERE/prerm" "$PKG/DEBIAN/"
  SIZE=$(du -sk "$PKG/usr" | cut -f1)
  cat > "$PKG/DEBIAN/control" <<CONTROL
Package: ratlines
Version: $VERSION
Architecture: $ARCH
Maintainer: Ratlines <ratlines@users.noreply.invalid>
Installed-Size: $SIZE
Depends: python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, iptables, pkexec | policykit-1
Section: net
Priority: optional
Homepage: https://github.com/I232826/Ratlines
Description: people's devices in one private mesh
 Ratlines puts your devices and your people's in one private network
 and lets them share what they have (storage, containers, gaming PCs,
 a way out) safely among each other. The agent, rali, and the desktop app.
CONTROL
  dpkg-deb --root-owner-group --build "$PKG" "$HERE/dist/ratlines_${VERSION}_$ARCH.deb" >/dev/null
done
ls -la "$HERE/dist/"
