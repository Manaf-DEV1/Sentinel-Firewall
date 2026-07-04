#!/usr/bin/env bash
# Launch the SentinelFirewall native desktop control panel.
#
# The firewall service must be running first:
#     sudo systemctl start sentinel     (or: sudo ./run.sh)
#
# The API key lives in /etc/sentinel/initial-api-key.txt, which is root-only
# (0600). The GUI runs as your normal user and can't read it directly, so this
# launcher reads the key (with sudo) and passes it to the GUI via the
# SENTINEL_API_KEY environment variable. The GUI prefers that env var over the
# file. You will be prompted for your sudo password once.

BIN=/opt/sentinel/sentinel-gui
[ -x "$BIN" ] || BIN=./build/sentinel-gui
[ -x "$BIN" ] || { echo "sentinel-gui not built. Run: sudo bash install.sh --build-only"; exit 1; }

# Pull the API key (root-readable only) so the GUI can authenticate.
KEY=""
if [ -r /etc/sentinel/initial-api-key.txt ]; then
    KEY=$(grep -v '^#' /etc/sentinel/initial-api-key.txt | grep -v '^$' | head -1)
else
    echo "[*] Reading the API key (needs sudo once)..."
    KEY=$(sudo grep -v '^#' /etc/sentinel/initial-api-key.txt 2>/dev/null | grep -v '^$' | head -1)
fi

if [ -z "$KEY" ]; then
    echo "[!] Could not read the API key from /etc/sentinel/initial-api-key.txt."
    echo "    Is the firewall installed/running? You can also paste the key into"
    echo "    the GUI's 'API key' field manually."
fi

# Quick reachability hint so a 'connecting' state is explained up front.
if ! curl -k -s --max-time 3 https://127.0.0.1:8443/api/v1/health >/dev/null 2>&1; then
    echo "[!] The firewall API at https://127.0.0.1:8443 is not responding yet."
    echo "    Start it first:  sudo systemctl start sentinel   (engines take ~35s)"
fi

export SENTINEL_API_KEY="$KEY"
exec "$BIN" "$@"
