#!/bin/bash
set -e

# Ensure persistent keyrings and gemini session directories exist
mkdir -p /root/.local/share/keyrings \
         /app/workspace/.local/share/keyrings \
         /root/.gemini \
         /app/workspace/.gemini

# Start D-Bus session bus if not already running
if [ -z "$DBUS_SESSION_BUS_ADDRESS" ]; then
    if command -v dbus-launch >/dev/null 2>&1; then
        eval $(dbus-launch --sh-syntax)
        export DBUS_SESSION_BUS_ADDRESS
        export DBUS_SESSION_BUS_PID
    fi
fi

# Unlock gnome-keyring daemon in headless container mode (blank password for persistent volume)
if command -v gnome-keyring-daemon >/dev/null 2>&1; then
    eval $(printf '\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null || true)
    export GNOME_KEYRING_CONTROL
    export SSH_AUTH_SOCK
fi

# Configure git safe directory
git config --global --add safe.directory "*"

# Execute provided container command
exec "$@"

