#!/usr/bin/env bash
# Fallback launcher: run the GUI against the PLAINTEXT API on loopback.
# Safe because the API binds to 127.0.0.1 only (never leaves this machine).
# Use this ONLY if the HTTPS handshake is misbehaving on your Qt build.
#
# Step 1: restart the firewall in plaintext mode:
#   sudo systemctl stop sentinel
#   sudo systemctl set-environment SENTINEL_API_PLAINTEXT=1   # or add to the unit
#   sudo SENTINEL_API_PLAINTEXT=1 nohup /opt/sentinel/sentinel --interface=eth0 \
#        --config=/etc/sentinel/sentinel.json \
#        --log-file=/var/log/sentinel/sentinel.log >/dev/null 2>&1 &
#   sleep 40
# Step 2: launch the GUI pointed at http://
BIN=/opt/sentinel/sentinel-gui
[ -x "$BIN" ] || BIN=./build/sentinel-gui
KEY=$(sudo grep -v '^#' /etc/sentinel/initial-api-key.txt 2>/dev/null | grep -v '^$' | head -1)
export SENTINEL_API_KEY="$KEY"
export SENTINEL_API_BASE="http://127.0.0.1:8443"
exec "$BIN" "$@"
