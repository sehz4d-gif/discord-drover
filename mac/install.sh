#!/bin/bash
# Builds discord-drover-mac from this folder and installs it root-owned.
#   ./install.sh               start it yourself with Start.command
#   ./install.sh --autostart   also start it at every boot (LaunchDaemon)
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
LABEL=io.github.discord-drover-mac
DIR=/Library/PrivilegedHelperTools
BIN=$DIR/discord-drover-mac
PLIST=/Library/LaunchDaemons/$LABEL.plist

case "$#:${1:-}" in
  0:) auto=0 ;;
  1:--autostart) auto=1 ;;
  *) echo "usage: ./install.sh [--autostart]"; exit 2 ;;
esac
[ "$(id -u)" != 0 ] || { echo "Run this without sudo. It asks for your password when needed."; exit 1; }
xcode-select -p >/dev/null 2>&1 || {
  echo "Apple's command line tools are missing. Run: xcode-select --install"; exit 1; }

cd "$(dirname "$0")"
make -B discord-drover-mac

echo "Installing to $BIN (administrator password needed)."
sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
[ -d "$DIR" ] || sudo install -d -o root -g wheel -m 1755 "$DIR"
# Root must never run something a normal user can replace.
[ "$(stat -f %u "$DIR")" = 0 ] && [ -z "$(find "$DIR" -maxdepth 0 -perm +022)" ] || {
  echo "$DIR is writable by other users, not installing."; exit 1; }
sudo install -o root -g wheel -m 755 discord-drover-mac "$BIN"

if [ "$auto" = 1 ]; then
  sudo install -o root -g wheel -m 644 "$LABEL.plist" "$PLIST"
  sudo launchctl bootstrap system "$PLIST"
  echo "Installed. It is running now and will start at every boot."
else
  sudo rm -f "$PLIST"
  echo "Installed. Open Start.command before you join a voice channel."
fi
