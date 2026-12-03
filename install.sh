#!/bin/sh
# Ratlines in one command, on any Linux:
#
#   curl -fsSL https://raw.githubusercontent.com/I232826/Ratlines/master/install.sh | sh
#
# It picks the package for this system (.deb for Debian, Ubuntu, Mint,
# Raspberry Pi OS…; .rpm for Fedora, openSUSE, RHEL…; Arch's for Arch,
# Manjaro, EndeavourOS…) and architecture from the newest release,
# checks it against the release's signature, installs it with the
# system's package manager, and opens the app, which sets Ratlines up.
#
# RATLINES_VERSION=v0.1.4   a release other than the newest
# RATLINES_NO_APP=1         don't open the app afterwards
# Plain POSIX sh: Debian's sh is dash.
set -eu

REPO="I232826/Ratlines"
BASE="${RATLINES_BASE:-https://github.com/$REPO/releases/download}"
API="${RATLINES_API:-https://api.github.com/repos/$REPO/releases?per_page=1}"
# The key releases are signed with (pkg/update/release.pub).
RELEASE_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID0OAYpNkviZ4WhGDuXJyVJmVTByBr2l4btxILNBCa81 ratlines-release"

say() { printf '%s\n' "$*"; }
fail() { printf 'Ratlines: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

fetch() { # url file
  if have curl; then curl -fsSL --retry 3 -o "$2" "$1"
  elif have wget; then wget -q -O "$2" "$1"
  else fail "needs curl or wget"; fi
}

SUDO=""
if [ "$(id -u)" != 0 ]; then
  if have sudo; then SUDO="sudo"; elif have doas; then SUDO="doas"; else fail "needs root, sudo or doas to install"; fi
fi

# The architecture.
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv7*|armhf) ARCH=armv7 ;;
  *) fail "no Ratlines for $(uname -m) yet" ;;
esac

# The system: its package format.
[ -r /etc/os-release ] && . /etc/os-release
FAMILY=""
for id in ${ID:-} ${ID_LIKE:-}; do
  case "$id" in
    debian|ubuntu|raspbian|linuxmint|pop|elementary|zorin|kali|neon) FAMILY=deb ;;
    fedora|rhel|centos|rocky|almalinux|opensuse*|suse|sles|nobara|ultramarine|mageia) FAMILY=rpm ;;
    arch|manjaro|endeavouros|garuda|cachyos|artix) FAMILY=arch ;;
  esac
  [ -n "$FAMILY" ] && break
done
if [ -z "$FAMILY" ]; then
  if have apt-get; then FAMILY=deb; elif have dnf || have zypper; then FAMILY=rpm; elif have pacman; then FAMILY=arch
  else fail "doesn't know how to install on ${PRETTY_NAME:-this system}: the release has a tarball for it (ratlines-…-linux-$ARCH.tar.gz)"; fi
fi
case "$FAMILY" in deb) EXT=deb ;; rpm) EXT=rpm ;; arch) EXT=pkg.tar.zst ;; esac

# The release.
TAG="${RATLINES_VERSION:-}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM
if [ -z "$TAG" ]; then
  fetch "$API" "$TMP/release.json" || fail "can't reach GitHub"
  TAG=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1)
  [ -n "$TAG" ] || fail "found no release"
fi
VER="${TAG#v}"
FILE="ratlines-$VER-linux-$ARCH.$EXT"
say "Ratlines $VER for ${PRETTY_NAME:-Linux} ($ARCH): $FILE"
fetch "$BASE/$TAG/SHA256SUMS" "$TMP/SHA256SUMS" || fail "release $TAG has no checksums"
fetch "$BASE/$TAG/$FILE" "$TMP/$FILE" || fail "release $TAG has no $FILE"

# Signed by the author, and the file is the one signed for.
if fetch "$BASE/$TAG/SHA256SUMS.sig" "$TMP/SHA256SUMS.sig" 2>/dev/null; then
  have ssh-keygen || fail "needs ssh-keygen (openssh) to check the release's signature"
  printf 'ratlines-release %s\n' "$RELEASE_KEY" > "$TMP/signers"
  ssh-keygen -Y verify -f "$TMP/signers" -I ratlines-release -n ratlines-release -s "$TMP/SHA256SUMS.sig" < "$TMP/SHA256SUMS" >/dev/null 2>&1 ||
    fail "the release's signature doesn't match: not installed"
elif [ "${RATLINES_UNSIGNED:-}" != 1 ]; then
  fail "release $TAG isn't signed: not installed (RATLINES_UNSIGNED=1 installs it anyway)"
fi
SUM=$(sed -n "s/^\([0-9a-f]\{64\}\)  $FILE\$/\1/p" "$TMP/SHA256SUMS")
[ -n "$SUM" ] || fail "$FILE isn't in the release's checksums"
if have sha256sum; then GOT=$(sha256sum "$TMP/$FILE" | cut -d' ' -f1); else GOT=$(shasum -a 256 "$TMP/$FILE" | cut -d' ' -f1); fi
[ "$GOT" = "$SUM" ] || fail "$FILE doesn't match its checksum: not installed"

# Installed by the system, with what it needs (GTK, libadwaita, polkit).
say "Installing (your password, if asked, is for the package manager)…"
# The system may be updating itself right now (Ubuntu's unattended
# upgrades, say): it waits for that, up to 10 minutes, rather than fail.
case "$FAMILY" in
  deb) $SUDO apt-get -o DPkg::Lock::Timeout=600 install -y "$TMP/$FILE" ;;
  rpm) if have dnf; then $SUDO dnf install -y "$TMP/$FILE"
       elif have zypper; then $SUDO env ZYPP_LOCK_TIMEOUT=600 zypper --non-interactive install --allow-unsigned-rpm "$TMP/$FILE"
       else $SUDO rpm -U "$TMP/$FILE"; fi ;;
  arch) n=0
        while [ -e /var/lib/pacman/db.lck ] && [ $n -lt 600 ]; do
          [ $n = 0 ] && say "Waiting for the system's own update to finish…"
          sleep 5; n=$((n + 5))
        done
        $SUDO pacman -U --noconfirm "$TMP/$FILE" ;;
esac
say ""
say "Ratlines $VER is installed."

# The app sets it up: a network of your own, or joining one.
if [ -e /var/lib/ratlines/service.json ] 2>/dev/null || $SUDO test -e /var/lib/ratlines/service.json 2>/dev/null; then
  say "This machine is set up already: it runs the new version now."
elif [ "${RATLINES_NO_APP:-}" != 1 ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && have ratlines-app; then
  say "Opening Ratlines…"
  (ratlines-app >/dev/null 2>&1 &)
else
  say "Open \"Ratlines\" from your apps to start, or here in the terminal:"
  say "  sudo ratlines-agent -setup start -owner-name YOUR_NAME    your own network"
  say "  ratlines-agent -join CODE                               one of your devices"
fi
