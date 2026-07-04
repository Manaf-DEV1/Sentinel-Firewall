#!/usr/bin/env bash
###############################################################################
# SentinelFirewall — run.sh
#
# Start, stop, restart, or check status of the firewall. Handles the
# kill-first-then-start procedure that avoids "Text file busy" and stale
# process problems.
#
# Usage:
#   sudo ./run.sh              # start (foreground-managed, logs to file)
#   sudo ./run.sh start
#   sudo ./run.sh stop
#   sudo ./run.sh restart
#   sudo ./run.sh status
#   sudo ./run.sh logs         # tail the log
###############################################################################
set -euo pipefail

RED='\033[31m'; GREEN='\033[32m'; YELLOW='\033[33m'; BLUE='\033[34m'; NC='\033[0m'
info()  { echo -e "${BLUE}[*]${NC} $*"; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
err()   { echo -e "${RED}[✗]${NC} $*" >&2; }
die()   { err "$*"; exit 1; }

BIN="/opt/sentinel/sentinel"
CONFIG="/etc/sentinel/sentinel.json"
LOG="/var/log/sentinel/sentinel.log"
PIDFILE="/run/sentinel.pid"

[ "$EUID" -eq 0 ] || die "run as root: sudo ./run.sh $*"
[ -x "$BIN" ] || die "$BIN not found — run ./install.sh first"

# Detect default interface
IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
IFACE=${IFACE:-eth0}
NETWORK="10.0.2.0/24"   # adjust for your LAN if needed

is_running() {
  pgrep -f "$BIN" >/dev/null 2>&1
}

do_stop() {
  info "Stopping sentinel..."
  systemctl stop sentinel 2>/dev/null || true
  pkill -9 -f "$BIN" 2>/dev/null || true
  sleep 2
  # Verify port is released
  if ss -tlnp 2>/dev/null | grep -q ":8443 "; then
    warn "port 8443 still bound after kill — waiting 3s"
    sleep 3
  fi
  rm -f "$PIDFILE"
  ok "Stopped"
}

do_start() {
  if is_running; then
    warn "sentinel is already running (pid $(pgrep -f "$BIN" | head -1))"
    warn "use './run.sh restart' to restart it"
    exit 0
  fi

  # md5 sanity — make sure the deployed binary matches the latest build
  if [ -f "$(dirname "$0")/build/sentinel" ]; then
    B=$(md5sum "$(dirname "$0")/build/sentinel" 2>/dev/null | awk '{print $1}')
    D=$(md5sum "$BIN" | awk '{print $1}')
    [ "$B" = "$D" ] || warn "deployed binary differs from build/ — run ./install.sh --build-only to redeploy"
  fi

  info "Starting sentinel (interface=$IFACE, network=$NETWORK)..."
  mkdir -p "$(dirname "$LOG")"

  # Plaintext mode: if SENTINEL_API_PLAINTEXT=1 is set (or --plaintext passed),
  # the API serves plain HTTP on localhost instead of HTTPS. Useful when the
  # platform's Qt/OpenSSL TLS handshake misbehaves. Loopback-only, so safe.
  PLAINTEXT_ENV=""
  if [ "${SENTINEL_API_PLAINTEXT:-}" = "1" ] || [ "${PLAINTEXT:-0}" = "1" ]; then
    PLAINTEXT_ENV="SENTINEL_API_PLAINTEXT=1"
    warn "Starting in PLAINTEXT mode (HTTP on 127.0.0.1, no TLS)"
  fi

  env $PLAINTEXT_ENV "$BIN" \
    --interface="$IFACE" \
    --network="$NETWORK" \
    --config="$CONFIG" \
    --log-file="$LOG" \
    > /tmp/sentinel-stderr.log 2>&1 &

  echo $! > "$PIDFILE"
  sleep 3

  if ! is_running; then
    err "sentinel died during startup. Last stderr:"
    tail -20 /tmp/sentinel-stderr.log
    exit 1
  fi

  ok "Started (pid $(cat "$PIDFILE"))"
  info "Engines take ~35s to fully come online. Watch with: ./run.sh logs"
  info "Once up, the admin API key is at /etc/sentinel/initial-api-key.txt"
}

do_status() {
  if is_running; then
    PID=$(pgrep -f "$BIN" | head -1)
    ok "sentinel RUNNING (pid $PID)"
    echo ""
    echo "  Port 8443:"
    ss -tlnp 2>/dev/null | grep ":8443 " | sed 's/^/    /' || echo "    (not listening yet — still starting?)"
    echo ""
    echo "  Recent log lines:"
    tail -5 "$LOG" 2>/dev/null | sed 's/^/    /' || echo "    (no log yet)"
  else
    warn "sentinel is NOT running"
  fi
}

case "${1:-start}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; do_start ;;
  status)  do_status ;;
  logs)    info "Tailing $LOG (Ctrl-C to stop)..."; tail -f "$LOG" ;;
  *) die "usage: $0 {start|stop|restart|status|logs}" ;;
esac
