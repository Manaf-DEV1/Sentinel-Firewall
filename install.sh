#!/usr/bin/env bash
###############################################################################
# SentinelFirewall — install.sh
#
# One-shot setup for a FRESH Kali Linux machine. Installs all dependencies,
# builds the firewall, deploys it to /opt/sentinel, generates TLS certs +
# default config, fixes the ClamAV quarantine permissions, and (optionally)
# installs a systemd service.
#
# Usage:
#   sudo ./install.sh                 # full install
#   sudo ./install.sh --no-systemd    # skip the systemd unit
#   sudo ./install.sh --deps-only     # only install apt dependencies
#   sudo ./install.sh --build-only    # only build + deploy (deps already present)
#
# Tested against: Kali Rolling 2026.1, Qt 6.10.2
###############################################################################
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

# ─── 1. dependencies ─────────────────────────────────────────────────────────
if [ "$DO_DEPS" -eq 1 ]; then
  info "Installing build + runtime dependencies via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y

  # Build toolchain
  apt-get install -y \
    build-essential cmake ninja-build pkg-config git \
    || die "failed to install build toolchain"

  # Qt6 (Core, Network, NetworkAuth, Sql, Concurrent) + OpenSSL
  # Note: QHttpServer is intentionally NOT required — the HTTPS API is
  # hand-rolled on QSslServer (see src/APIServer.cpp).
  apt-get install -y \
    qt6-base-dev qt6-base-dev-tools \
    qt6-networkauth-dev \
    libqt6sql6-sqlite \
    libssl-dev \
    || die "failed to install Qt6/OpenSSL"

  # Detection tooling: rizin + rz-ghidra (decompiler), ClamAV, Suricata, YARA,
  # UPX (used by the DownloadInspector to auto-unpack UPX-packed binaries).
  apt-get install -y \
    rizin \
    clamav clamav-daemon clamav-freshclam \
    suricata \
    yara libyara-dev \
    upx-ucl \
    || warn "some detection tools failed to install — firewall degrades gracefully"

  # rz-ghidra — the Ghidra-based DECOMPILER plugin for rizin (powers `pdg`/`pdgj`,
  # i.e. DecompilerEngine's C-pseudocode view). Without it the engine still
  # recovers disasm + imports/exports (enough for the capability rules); with it
  # you also get decompiled pseudocode. Package name varies — try both.
  apt-get install -y rz-ghidra 2>/dev/null || apt-get install -y rizin-plugins 2>/dev/null \
    || warn "rz-ghidra not packaged here — decompiler runs in disasm+imports mode (capability detection still works)"

  # Optional: Wine lets the sandbox DETONATE Windows .exe samples on Linux
  # (behavioural analysis of PE malware). Without it, Windows samples fall back
  # to signature + static-heuristic detection. Large download — best-effort.
  apt-get install -y wine 2>/dev/null \
    || warn "wine not installed — Windows PE behavioural detonation disabled (static/signature detection still works)"

  # Sandbox + archive tooling. Installed INDIVIDUALLY so one unavailable package
  # can't abort the others (apt installs nothing if any name in a batch is missing).
  #   bubblewrap = sandbox isolation
  #   strace     = captures the sample's syscall BEHAVIOUR during detonation (key!)
  #   file       = libmagic type sniffing
  for p in bubblewrap strace unzip file; do
    apt-get install -y "$p" 2>/dev/null || warn "$p not installed — related feature degrades"
  done
  # 7z handles zip/7z/rar/CAB/MSI/ISO extraction. The package is `7zip` on current
  # Debian/Kali; the old `p7zip-full` is transitional — try both.
  apt-get install -y 7zip 2>/dev/null || apt-get install -y p7zip-full 2>/dev/null \
    || warn "no 7z (7zip/p7zip-full) — archive / MSI / CAB / ISO auto-extraction disabled"

  # Core runtime tools the firewall drives directly: nftables (rule enforcement /
  # anti-scan / device isolation) and nmap (DeviceScanner service detection).
  # Usually present on Kali, but make them explicit so a minimal base still works.
  apt-get install -y nftables nmap 2>/dev/null \
    || warn "nftables/nmap missing — rule enforcement or device service-scan degraded"

  # Optional: INetSim provides the CONTAINED 'simulated internet' for the sandbox
  # (fake DNS/HTTP/etc. so malware reveals C2 domains/URLs without real egress).
  # Without it, the sandbox still captures connect() INTENT (target IP:port) via
  # strace — nothing ever reaches the real internet either way.
  apt-get install -y inetsim 2>/dev/null \
    || warn "inetsim not installed — sandbox simulated-internet limited to connect-intent capture (no L7 C2 detail)"

  # Endpoint agent runtime (agents/sentinel-endpoint-agent.py) + jq for API tests.
  # Kali is an externally-managed Python env (PEP 668), so `pip install` is
  # blocked — install psutil/requests from apt instead. These are only needed on
  # devices that RUN the agent (incl. this host for the local self-test); the
  # firewall binary itself doesn't import them.
  apt-get install -y python3-psutil python3-requests jq 2>/dev/null \
    || warn "python3-psutil/python3-requests/jq not installed — endpoint agent / jq API tests unavailable until installed"

  # Optional disassembly/emulation accelerators (IDAEngine uses if present)
  apt-get install -y libcapstone-dev libunicorn-dev 2>/dev/null \
    || warn "capstone/unicorn not installed — IDAEngine runs in reduced mode"

  # eBPF/XDP toolchain (optional accelerator; build degrades gracefully without)
  apt-get install -y clang llvm libbpf-dev 2>/dev/null \
    || warn "clang/libbpf not installed — eBPF/XDP acceleration disabled (not fatal)"
  # gcc-multilib provides gnu/stubs-32.h which the eBPF headers transitively
  # need. If it installs, eBPF can compile; if not, we build with WITH_EBPF=OFF.
  apt-get install -y gcc-multilib 2>/dev/null \
    || warn "gcc-multilib not available — will build with eBPF disabled"

  # SQLite CLI (for the JA4 db)
  apt-get install -y sqlite3 2>/dev/null || true

  ok "Dependencies installed"
else
  info "Skipping dependency install (--build-only)"
fi

# ─── 2. directories ──────────────────────────────────────────────────────────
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
  # OpenSSL 3.x writes PKCS#8 ("BEGIN PRIVATE KEY"). Convert to traditional
  # RSA ("BEGIN RSA PRIVATE KEY") so it loads cleanly. The server also handles
  # PKCS#8 now, but traditional is the most broadly compatible.
  openssl rsa -in "$CONFIG_DIR/server.key.pkcs8" -traditional \
    -out "$CONFIG_DIR/server.key" 2>/dev/null
  rm -f "$CONFIG_DIR/server.key.pkcs8"
  chmod 0600 "$CONFIG_DIR/server.key"
  chmod 0644 "$CONFIG_DIR/server.crt"
  ok "TLS certificate generated (traditional RSA key; replace with a real cert for production)"
else
  ok "TLS certificate already present"
fi

# ─── 4. default config ────────────────────────────────────────────────────────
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

# ─── 5. JA4 fingerprint DB (empty if missing) ─────────────────────────────────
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

  # Decide whether eBPF can be compiled: it needs clang AND the 32-bit stub
  # header (gnu/stubs-32.h, from gcc-multilib). If either is missing, build
  # with eBPF disabled — the detection pipeline does not depend on it.
  EBPF_FLAG="-DWITH_EBPF=OFF"
  if command -v clang >/dev/null 2>&1 && [ -f /usr/include/gnu/stubs-32.h ]; then
    EBPF_FLAG="-DWITH_EBPF=ON"
    info "eBPF prerequisites present — enabling XDP acceleration"
  else
    info "eBPF prerequisites missing — building without XDP (detection pipeline unaffected)"
  fi

  # ONNX/liboqs default OFF for a clean fresh-Kali build; enable later if wanted.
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

  # ── deploy with the safe procedure (kill-first to avoid 'Text file busy') ──
  info "Deploying binary to $INSTALL_PREFIX/sentinel..."
  systemctl stop sentinel 2>/dev/null || true
  pkill -9 -f "$INSTALL_PREFIX/sentinel" 2>/dev/null || true
  sleep 2

  # Verify the port is actually free before copying
  if ss -tlnp 2>/dev/null | grep -q ":8443 "; then
    warn "port 8443 still bound — waiting 3s more"
    sleep 3
  fi

  cp "$BUILD_DIR/sentinel" "$INSTALL_PREFIX/sentinel"
  chmod 0755 "$INSTALL_PREFIX/sentinel"

  # Deploy the native desktop GUI alongside it, if it was built.
  if [ -x "$BUILD_DIR/sentinel-gui" ]; then
    cp "$BUILD_DIR/sentinel-gui" "$INSTALL_PREFIX/sentinel-gui"
    chmod 0755 "$INSTALL_PREFIX/sentinel-gui"
    info "Desktop GUI deployed to $INSTALL_PREFIX/sentinel-gui (launch with ./run-gui.sh)"
  fi

  # md5 verification — the source of many silent deploy failures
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

# ─── 7. ClamAV quarantine permissions (the fix from this project) ─────────────
# ClamAV's daemon runs as the 'clamav' user. It must be able to read files
# that sentinel quarantines in sync_analysis. We hand that dir to the clamav
# group with setgid so EVERY new file inherits the group automatically.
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

# Update ClamAV signatures (best-effort; freshclam can be slow)
if command -v freshclam >/dev/null 2>&1; then
  info "Updating ClamAV signatures (freshclam, best-effort)..."
  systemctl stop clamav-freshclam 2>/dev/null || true
  freshclam --quiet 2>/dev/null || warn "freshclam update skipped/failed (not fatal)"
  systemctl start clamav-freshclam 2>/dev/null || true
fi

# CRITICAL: start the clamd DAEMON itself. Installing clamav-daemon does NOT
# auto-start it on Debian/Kali — clamd refuses to start until freshclam has
# fetched the signature DB (above), so it must be (re)started AFTER that. Without
# a running clamd there is NO socket, AntiVirus silently falls back to YARA +
# heuristics, and signature-only (non-PE) malware — scripts, docs, archived data
# samples — scores 0.00. This is the fix for exactly that gap.
# Detect the daemon's unit name robustly (Debian/Kali: clamav-daemon; RHEL/Fedora:
# clamd@scan or clamd). `systemctl cat` returns 0 iff the unit exists — far more
# reliable than grepping list-unit-files (whose columns/format vary by version).
CLAM_UNIT=""
for u in clamav-daemon clamd@scan clamd; do
  if systemctl cat "$u" >/dev/null 2>&1; then CLAM_UNIT="$u"; break; fi
done
# Fall back to the binary: if clamd is installed but no unit (rare), we still warn
# usefully rather than claim it's absent.
if [ -z "$CLAM_UNIT" ] && command -v clamd >/dev/null 2>&1; then CLAM_UNIT="clamav-daemon"; fi

if [ -n "$CLAM_UNIT" ]; then
  info "Starting ClamAV daemon ($CLAM_UNIT)..."
  systemctl enable "$CLAM_UNIT" 2>/dev/null || true
  systemctl restart "$CLAM_UNIT" 2>/dev/null || systemctl start "$CLAM_UNIT" 2>/dev/null || true
  # Wait (up to ~60s) for the scanning socket to appear — clamd loads ~8M
  # signatures into memory on first start, which is slow.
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

# ─── 8. systemd service (optional) ────────────────────────────────────────────
if [ "$DO_SYSTEMD" -eq 1 ]; then
  info "Installing systemd service..."
  # Detect default interface for the unit file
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
  # Enable on boot by default so the firewall comes back after a reboot — this
  # is the legitimate "starts itself on boot" behavior. (The admin can always
  # `systemctl disable sentinel` to opt out.)
  systemctl enable sentinel 2>/dev/null && ok "enabled on boot (starts automatically after reboot)" \
    || warn "could not enable on boot (enable manually: systemctl enable sentinel)"
  ok "systemd service installed (interface=${DEF_IFACE})"
  info "  Start now:       sudo systemctl start sentinel"
else
  info "Skipping systemd service (--no-systemd)"
fi

# ─── done ──────────────────────────────────────────────────────────────────────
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
