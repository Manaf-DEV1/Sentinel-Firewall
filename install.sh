#!/usr/bin/env bash

set -euo pipefail

# ─── styling ────────────────────────────────────────────────────────────────
RED='\033[31m'; GREEN='\033[32m'; YELLOW='\033[33m'; BLUE='\033[34m'; NC='\033[0m'
info()  { echo -e "${BLUE}[*]${NC} $*"; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
err()   { echo -e "${RED}[✗]${NC} $*" >&2; }
die()   { err "$*"; exit 1; }

# ─── paths ──────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_PREFIX="/opt/sentinel"
CONFIG_DIR="/etc/sentinel"
LOG_DIR="/var/log/sentinel"
LIB_DIR="/var/lib/sentinel"
BUILD_DIR="${SCRIPT_DIR}/build"

# ─── flags ──────────────────────────────────────────────────────────────────
DO_DEPS=1; DO_BUILD=1; DO_SYSTEMD=1
for arg in "$@"; do
  case "$arg" in
    --no-systemd) DO_SYSTEMD=0 ;;
    --deps-only)  DO_BUILD=0; DO_SYSTEMD=0 ;;
    --build-only) DO_DEPS=0 ;;
    -h|--help) grep '^#' "$0" | head -20 | sed 's/^# \?//'; exit 0 ;;
    *) die "unknown arg: $arg" ;;
  esac
done

# ─── must be root ─────────────────────────────────────────────────────────────
[ "$EUID" -eq 0 ] || die "run as root: sudo ./install.sh"

echo ""
echo "════════════════════════════════════════════════════════════════"
echo "   SentinelFirewall — Installer"
echo "   $(date)"
echo "════════════════════════════════════════════════════════════════"
echo ""

if [ "$DO_DEPS" -eq 1 ]; then
  info "Installing build + runtime dependencies via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y

  apt-get install -y \
    build-essential cmake ninja-build pkg-config git \
    || die "failed to install build toolchain"

  apt-get install -y \
    qt6-base-dev qt6-base-dev-tools \
    qt6-networkauth-dev \
    libqt6sql6-sqlite \
    libssl-dev \
    || die "failed to install Qt6/OpenSSL"

  apt-get install -y \
    rizin \
    clamav clamav-daemon clamav-freshclam \
    suricata \
    yara libyara-dev \
    upx-ucl \
    || warn "some detection tools failed to install — firewall degrades gracefully"

  apt-get install -y rz-ghidra 2>/dev/null || apt-get install -y rizin-plugins 2>/dev/null \
    || warn "rz-ghidra not packaged here — decompiler runs in disasm+imports mode (capability detection still works)"

  apt-get install -y wine 2>/dev/null \
    || warn "wine not installed — Windows PE behavioural detonation disabled (static/signature detection still works)"

  for p in bubblewrap strace unzip file; do
    apt-get install -y "$p" 2>/dev/null || warn "$p not installed — related feature degrades"
  done
  apt-get install -y 7zip 2>/dev/null || apt-get install -y p7zip-full 2>/dev/null \
    || warn "no 7z (7zip/p7zip-full) — archive / MSI / CAB / ISO auto-extraction disabled"

  apt-get install -y nftables nmap 2>/dev/null \
    || warn "nftables/nmap missing — rule enforcement or device service-scan degraded"


  apt-get install -y inetsim 2>/dev/null \
    || warn "inetsim not installed — sandbox simulated-internet limited to connect-intent capture (no L7 C2 detail)"

  apt-get install -y python3-psutil python3-requests jq 2>/dev/null \
    || warn "python3-psutil/python3-requests/jq not installed — endpoint agent / jq API tests unavailable until installed"

  apt-get install -y libcapstone-dev libunicorn-dev 2>/dev/null \
    || warn "capstone/unicorn not installed — IDAEngine runs in reduced mode"

  apt-get install -y clang llvm libbpf-dev 2>/dev/null \
    || warn "clang/libbpf not installed — eBPF/XDP acceleration disabled (not fatal)"

  apt-get install -y gcc-multilib 2>/dev/null \
    || warn "gcc-multilib not available — will build with eBPF disabled"

  apt-get install -y sqlite3 2>/dev/null || true

  ok "Dependencies installed"
else
  info "Skipping dependency install (--build-only)"
fi

info "Creating directory structure..."
mkdir -p "$INSTALL_PREFIX"
mkdir -p "$CONFIG_DIR"
mkdir -p "$LOG_DIR"
mkdir -p "$LIB_DIR"/{quarantine/inline,sync_analysis,decompile_cache,knowledge}
ok "Directories created"

# ─── 3. TLS certificate (self-signed, for the HTTPS API) ──────────────────────
if [ ! -f "$CONFIG_DIR/server.crt" ] || [ ! -f "$CONFIG_DIR/server.key" ]; then
  info "Generating self-signed TLS certificate for the HTTPS API..."
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CONFIG_DIR/server.key.pkcs8" \
    -out "$CONFIG_DIR/server.crt" \
    -days 825 \
    -subj "/C=QA/O=SentinelFirewall/CN=localhost" \
    2>/dev/null
 
  openssl rsa -in "$CONFIG_DIR/server.key.pkcs8" -traditional \
    -out "$CONFIG_DIR/server.key" 2>/dev/null
  rm -f "$CONFIG_DIR/server.key.pkcs8"
  chmod 0600 "$CONFIG_DIR/server.key"
  chmod 0644 "$CONFIG_DIR/server.crt"
  ok "TLS certificate generated (traditional RSA key; replace with a real cert for production)"
else
  ok "TLS certificate already present"
fi

if [ ! -f "$CONFIG_DIR/sentinel.json" ]; then
  info "Writing default config to $CONFIG_DIR/sentinel.json..."
  cat > "$CONFIG_DIR/sentinel.json" << 'JSON'
{
  "api": {
    "bind": "127.0.0.1",
    "port": 8443,
    "tls_cert": "/etc/sentinel/server.crt",
    "tls_key":  "/etc/sentinel/server.key",
    "rate_limit_per_min": 60
  },
  "engines": {
    "antivirus":    { "enabled": true },
    "ids":          { "enabled": true },
    "polymorphic":  { "enabled": true, "block_threshold": 0.70 },
    "decompiler":   { "enabled": true, "timeout_s": 60 },
    "inline_broker":{ "enabled": true, "timeout_ms": 30000, "max_concurrent": 8 },
    "download_inspector": {
      "enabled": true,
      "block_threshold": 0.65,
      "quarantine_threshold": 0.4,
      "watch_dirs": ["/tmp", "/var/tmp"]
    }
  },
  "paths": {
    "quarantine": "/var/lib/sentinel/quarantine/inline",
    "sync_analysis": "/var/lib/sentinel/sync_analysis",
    "knowledge": "/var/lib/sentinel/knowledge.json"
  }
}
JSON
  ok "Default config written"
else
  ok "Config already present (left unchanged)"
fi

if [ ! -f "$SCRIPT_DIR/data/ja4_db.sqlite" ]; then
  info "Creating empty JA4 fingerprint database..."
  mkdir -p "$SCRIPT_DIR/data"
  if command -v sqlite3 >/dev/null; then
    sqlite3 "$SCRIPT_DIR/data/ja4_db.sqlite" \
      "CREATE TABLE IF NOT EXISTS ja4 (hash TEXT PRIMARY KEY, label TEXT);" 2>/dev/null \
      && ok "Empty JA4 db created" \
      || warn "could not create JA4 db — JA4Fingerprinter degrades gracefully"
  else
    warn "sqlite3 not available — skipping JA4 db (engine degrades gracefully)"
  fi
fi

# ─── 6. build ──────────────────────────────────────────────────────────────────
if [ "$DO_BUILD" -eq 1 ]; then
  info "Configuring build (CMake + Ninja)..."
  mkdir -p "$BUILD_DIR"
  cd "$BUILD_DIR"

  EBPF_FLAG="-DWITH_EBPF=OFF"
  if command -v clang >/dev/null 2>&1 && [ -f /usr/include/gnu/stubs-32.h ]; then
    EBPF_FLAG="-DWITH_EBPF=ON"
    info "eBPF prerequisites present — enabling XDP acceleration"
  else
    info "eBPF prerequisites missing — building without XDP (detection pipeline unaffected)"
  fi

  cmake -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DWITH_ONNX=OFF \
    -DWITH_LIBOQS=OFF \
    -DWITH_DPDK=OFF \
    $EBPF_FLAG \
    .. || die "cmake configuration failed"

  info "Compiling (this takes several minutes)..."
  ninja || die "build failed — see errors above"

  [ -x "$BUILD_DIR/sentinel" ] || die "build reported success but no sentinel binary found"
  ok "Build succeeded"

  info "Deploying binary to $INSTALL_PREFIX/sentinel..."
  systemctl stop sentinel 2>/dev/null || true
  pkill -9 -f "$INSTALL_PREFIX/sentinel" 2>/dev/null || true
  sleep 2

  if ss -tlnp 2>/dev/null | grep -q ":8443 "; then
    warn "port 8443 still bound — waiting 3s more"
    sleep 3
  fi

  cp "$BUILD_DIR/sentinel" "$INSTALL_PREFIX/sentinel"
  chmod 0755 "$INSTALL_PREFIX/sentinel"

  if [ -x "$BUILD_DIR/sentinel-gui" ]; then
    cp "$BUILD_DIR/sentinel-gui" "$INSTALL_PREFIX/sentinel-gui"
    chmod 0755 "$INSTALL_PREFIX/sentinel-gui"
    info "Desktop GUI deployed to $INSTALL_PREFIX/sentinel-gui (launch with ./run-gui.sh)"
  fi

  SRC_MD5=$(md5sum "$BUILD_DIR/sentinel" | awk '{print $1}')
  DST_MD5=$(md5sum "$INSTALL_PREFIX/sentinel" | awk '{print $1}')
  if [ "$SRC_MD5" = "$DST_MD5" ]; then
    ok "Binary deployed and verified (md5: ${SRC_MD5:0:12}...)"
  else
    die "md5 mismatch after copy! build=$SRC_MD5 deployed=$DST_MD5 (old process may still be running)"
  fi
else
  info "Skipping build (--deps-only)"
fi

if getent group clamav >/dev/null 2>&1; then
  info "Configuring ClamAV quarantine permissions..."
  chgrp -R clamav "$LIB_DIR/sync_analysis"
  chmod -R g+rwX "$LIB_DIR/sync_analysis"
  chmod g+s "$LIB_DIR/sync_analysis"        # setgid: new files inherit group
  chmod o+x "$LIB_DIR"                        # let clamd traverse the parent
  ok "ClamAV can now read quarantined files (group=clamav, setgid set)"
else
  warn "no 'clamav' group found — ClamAV on-disk scan will fall back to YARA"
  warn "  (detection still works; install clamav-daemon to enable ClamAV path)"
fi

if command -v freshclam >/dev/null 2>&1; then
  info "Updating ClamAV signatures (freshclam, best-effort)..."
  systemctl stop clamav-freshclam 2>/dev/null || true
  freshclam --quiet 2>/dev/null || warn "freshclam update skipped/failed (not fatal)"
  systemctl start clamav-freshclam 2>/dev/null || true
fi

CLAM_UNIT=""
for u in clamav-daemon clamd@scan clamd; do
  if systemctl cat "$u" >/dev/null 2>&1; then CLAM_UNIT="$u"; break; fi
done
if [ -z "$CLAM_UNIT" ] && command -v clamd >/dev/null 2>&1; then CLAM_UNIT="clamav-daemon"; fi

if [ -n "$CLAM_UNIT" ]; then
  info "Starting ClamAV daemon ($CLAM_UNIT)..."
  systemctl enable "$CLAM_UNIT" 2>/dev/null || true
  systemctl restart "$CLAM_UNIT" 2>/dev/null || systemctl start "$CLAM_UNIT" 2>/dev/null || true
 
  CLAMD_SOCK=""
  for i in $(seq 1 60); do
    for s in /run/clamav/clamd.ctl /var/run/clamav/clamd.ctl /run/clamav/clamd.sock /var/run/clamd.scan/clamd.sock; do
      [ -S "$s" ] && CLAMD_SOCK="$s" && break
    done
    [ -n "$CLAMD_SOCK" ] && break
    sleep 1
  done
  if [ -n "$CLAMD_SOCK" ]; then
    ok "ClamAV daemon is live on $CLAMD_SOCK (signature scanning ENABLED)"
  else
    warn "clamd did not expose its socket within 60s — it may still be loading"
    warn "  signatures. Check: systemctl status $CLAM_UNIT ; journalctl -u $CLAM_UNIT"
    warn "  Until it is up, AntiVirus runs in YARA/heuristic mode (PE/ELF/script only)."
  fi
else
  warn "ClamAV daemon not installed (no clamav-daemon/clamd unit) — install clamav-daemon"
  warn "  to enable full signature scanning; AntiVirus will run in YARA/heuristic mode."
fi

if [ "$DO_SYSTEMD" -eq 1 ]; then
  info "Installing systemd service..."
  
  DEF_IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
  DEF_IFACE=${DEF_IFACE:-eth0}

  cat > /etc/systemd/system/sentinel.service << UNIT
[Unit]
Description=SentinelFirewall — AI-orchestrated enterprise firewall
After=network-online.target
Wants=network-online.target
# Allow unlimited restarts (no start-rate limit) so the firewall always recovers.
# StartLimitIntervalSec belongs in [Unit], not [Service].
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=${INSTALL_PREFIX}/sentinel --interface=${DEF_IFACE} --config=${CONFIG_DIR}/sentinel.json --log-file=${LOG_DIR}/sentinel.log
# Robust auto-recovery: respawn on ANY exit (crash OR clean), quickly, without
# tripping systemd's start limiter. This makes the firewall self-healing against
# accidental termination and transient failures. NOTE: the authenticated root
# admin can always stop it with `systemctl stop sentinel` — this is recovery
# resilience, not anti-administrator persistence (which would be rootkit-like).
Restart=always
RestartSec=3
# Re-create runtime dirs on (re)start if something removed them.
ExecStartPre=/bin/mkdir -p ${LOG_DIR} ${CONFIG_DIR} /var/lib/sentinel/quarantine/inline
# Survive OOM where possible.
OOMScoreAdjust=-500
# Sentinel needs root for raw sockets / nft / process control
User=root

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload

  systemctl enable sentinel 2>/dev/null && ok "enabled on boot (starts automatically after reboot)" \
    || warn "could not enable on boot (enable manually: systemctl enable sentinel)"
  ok "systemd service installed (interface=${DEF_IFACE})"
  info "  Start now:       sudo systemctl start sentinel"
else
  info "Skipping systemd service (--no-systemd)"
fi

echo ""
echo "════════════════════════════════════════════════════════════════"
ok "INSTALL COMPLETE"
echo "════════════════════════════════════════════════════════════════"
echo ""
echo "  Binary:   $INSTALL_PREFIX/sentinel"
echo "  Config:   $CONFIG_DIR/sentinel.json"
echo "  Logs:     $LOG_DIR/sentinel.log"
echo "  TLS cert: $CONFIG_DIR/server.crt"
echo ""
echo "  Next steps:"
echo "    1. Start it:        sudo ./run.sh        (or: sudo systemctl start sentinel)"
echo "    2. Run the demo:    sudo ./demo.sh"
echo "    3. Run all tests:   sudo bash tests/all_engines_smoke_test.sh"
echo ""
echo "  The admin API key is auto-generated on first run at:"
echo "    $CONFIG_DIR/initial-api-key.txt"
echo ""
