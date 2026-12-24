#!/bin/bash
# Runs the installed, root-owned copy. Close with Ctrl+C.
BIN=/Library/PrivilegedHelperTools/discord-drover-mac
[ -x "$BIN" ] || { echo "Not installed yet. Run install.sh first."; exit 1; }
echo "Your Mac password is needed (nothing is shown while you type)."
exec /usr/bin/sudo "$BIN"
