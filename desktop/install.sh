#!/bin/sh
# Install the Ratlines desktop app for this user (no root needed):
# the app, its launcher and icon, and the Burrowfolk fonts.
#
#   desktop/install.sh            install / update
#   desktop/install.sh uninstall  remove it again
#
# Needs Python 3 with GTK 4 and libadwaita bindings
# (Fedora: python3-gobject gtk4 libadwaita; Debian/Ubuntu:
#  python3-gi gir1.2-gtk-4.0 gir1.2-adw-1; openSUSE: python3-gobject
#  typelib-1_0-Gtk-4_0 typelib-1_0-Adw-1; Arch: python-gobject gtk4
#  libadwaita). Plain POSIX sh: Debian's sh is dash.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICONS="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
FONTS="${XDG_DATA_HOME:-$HOME/.local/share}/fonts/ratlines"
ID=org.ratlines.Ratlines

if [ "${1:-}" = "uninstall" ]; then
  rm -f "$BIN/ratlines-app" "$APPS/$ID.desktop" "$ICONS/$ID.svg"
  rm -rf "$FONTS"
  echo "Ratlines app removed (settings in ~/.config/ratlines are kept)."
  exit 0
fi

python3 -c 'import gi; gi.require_version("Gtk","4.0"); gi.require_version("Adw","1"); from gi.repository import Gtk, Adw' 2>/dev/null || {
  echo "Python GTK 4 / libadwaita bindings are missing; see the top of this script." >&2; exit 1; }
# libadwaita 1.5 or newer (Debian 13, Ubuntu 24.04, Fedora 40 and newer).
ADW=$(python3 -c 'import gi; gi.require_version("Adw","1"); from gi.repository import Adw; print(f"{Adw.get_major_version()}.{Adw.get_minor_version()}")' 2>/dev/null)
case "$ADW" in
  1.[0-4]) echo "The app needs libadwaita 1.5 or newer; this system has $ADW. Ratlines itself runs here: set this machine up from another of yours." >&2; exit 1 ;;
esac

install -Dm755 "$HERE/ratlines-app" "$BIN/ratlines-app"
# The full path: the desktop's own PATH often lacks ~/.local/bin, and
# GNOME hides launchers whose program it can't find.
mkdir -p "$APPS"
sed "s|^Exec=ratlines-app|Exec=$BIN/ratlines-app|" "$HERE/$ID.desktop" > "$APPS/$ID.desktop"
chmod 644 "$APPS/$ID.desktop"
install -Dm644 "$HERE/$ID.svg" "$ICONS/$ID.svg"
mkdir -p "$FONTS"
install -m644 "$HERE"/fonts/* "$FONTS/"
command -v fc-cache >/dev/null && fc-cache -f "$FONTS" >/dev/null || true
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "${ICONS%/scalable/apps}" 2>/dev/null || true

echo "Installed. Start \"Ratlines\" from your app menu, or run: ratlines-app"
case ":$PATH:" in *":$BIN:"*) ;; *) echo "(add $BIN to your PATH to run it from a terminal)";; esac
cat <<MSG

The app talks to the agent on this machine. Run the agent with:
  -control-socket /run/ratlines/agent.sock -control-owner $USER
MSG
