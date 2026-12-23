#!/bin/bash
# uninstall.sh - removes ProIdentity Access from macOS
# Usage: sudo ./installer/darwin/uninstall.sh

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "Please run as root:  sudo $0"
    exit 1
fi

DAEMON_PLIST=/Library/LaunchDaemons/com.proitservices.proidentity.access.daemon.plist
OLD_DAEMON_PLIST=/Library/LaunchDaemons/com.proidentity.app.plist
AGENT_PLIST=/Library/LaunchAgents/com.proitservices.proidentity.access-ui.plist
OLD_AGENT_PLIST=/Library/LaunchAgents/com.proidentity.app-ui.plist
DAEMON_DIR=/Library/ProIdentity
APP="/Applications/ProIdentity Access.app"
OLD_APP=/Applications/ProIdentity.app
DATA_DIR="/Library/Application Support/ProIdentity"
LOG_DIR=/Library/Logs/ProIdentity

# Asked first: the app removes the user's part, and it goes below.
KEEP_DATA=true
if [ -d "$DATA_DIR" ]; then
    read -r -p "Remove tunnel config data ($DATA_DIR)? [y/N] " answer || answer="" # nobody there to ask
    if [[ "$answer" =~ ^[Yy]$ ]]; then KEEP_DATA=false; fi
fi

echo "==> Stopping daemon"
for plist in "$DAEMON_PLIST" "$OLD_DAEMON_PLIST"; do
    launchctl bootout system "$plist" 2>/dev/null || \
    launchctl unload "$plist" 2>/dev/null || true
done

echo "==> Stopping UI launch agent and removing the user's sign-in"
CURRENT_USER=$(stat -f "%Su" /dev/console 2>/dev/null || true)
if [ -n "$CURRENT_USER" ] && [ "$CURRENT_USER" != "root" ]; then
    USER_UID=$(id -u "$CURRENT_USER")
    for plist in "$AGENT_PLIST" "$OLD_AGENT_PLIST"; do
        launchctl bootout gui/"$USER_UID" "$plist" 2>/dev/null || true
    done
    # The app may also have been started by hand. It must not save anything again.
    pkill -f "^$APP/Contents/MacOS/" || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do pgrep -f "^$APP/Contents/MacOS/" >/dev/null || break; sleep 1; done
    USER_DATA=(--remove-user-data)
    if $KEEP_DATA; then USER_DATA+=(--keep-tunnels); fi
    # An older app doesn't know this and would just open.
    if grep -q -e --remove-user-data "$APP/Contents/MacOS/ProIdentity Access" 2>/dev/null; then
        launchctl asuser "$USER_UID" sudo -H -u "$CURRENT_USER" "$APP/Contents/MacOS/ProIdentity Access" "${USER_DATA[@]}" || true
    fi
fi

echo "==> Removing launchd files"
rm -f "$DAEMON_PLIST" "$OLD_DAEMON_PLIST" "$AGENT_PLIST" "$OLD_AGENT_PLIST"

echo "==> Removing daemon"
rm -rf "$DAEMON_DIR"

echo "==> Removing app"
rm -rf "$APP" "$OLD_APP" "/Applications/ProIdentity Access Uninstaller.app" "/Applications/ProIdentity Uninstaller.app"
rm -rf "/Applications/ProIdentity Access"*.localized

echo "==> Removing logs"
rm -rf "$LOG_DIR"

if $KEEP_DATA; then
    echo "    Kept $DATA_DIR"
else
    rm -rf "$DATA_DIR"
    echo "    Removed $DATA_DIR"
fi

echo ""
echo "ProIdentity Access uninstalled."
