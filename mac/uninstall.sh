#!/bin/bash
# Stops discord-drover-mac and removes everything install.sh added.
set -uo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
LABEL=io.github.discord-drover-mac
BIN=/Library/PrivilegedHelperTools/discord-drover-mac

sudo -v || exit 1
sudo launchctl bootout "system/$LABEL" 2>/dev/null
sudo pkill -TERM -u root -f "^$BIN\$"      # a copy started from Start.command
sleep 1
sudo pfctl -q -a com.apple/discord-drover-mac -F all 2>/dev/null
sudo rm -f "/Library/LaunchDaemons/$LABEL.plist" "$BIN" \
  /var/run/discord-drover-mac.lock /Library/Logs/discord-drover-mac.log
echo "Removed."
