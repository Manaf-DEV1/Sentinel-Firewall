#!/usr/bin/env bash
# ============================================================================
#  SentinelFirewall — appliance image builder
#
#  Produces a HEADLESS, hardened, bootable disk image: a minimal Kali (Debian-
#  based) root carrying ONLY the firewall + its runtime deps + a curated set of
#  offensive/security tools (see packages.list). Boots straight into the
#  SentinelFirewall systemd service; you drive it over the loopback API / SSH.
#
#  Run on a Kali/Debian build host, as root:
#      sudo ./build-appliance.sh
#
#  Output: build/sentinel-appliance.img (raw) and .qcow2 (for VirtualBox/qemu).
#
#  NOTE: image building must be done on Linux (debootstrap/loop devices/grub).
#  This is the v1 pipeline — expect to iterate the first run on the Kali host.
# ============================================================================
set -euo pipefail

# ── Tunables (override via env) ─────────────────────────────────────────────
SUITE="${SUITE:-kali-rolling}"                       # base suite (Kali = Debian + tools)
MIRROR="${MIRROR:-http://http.kali.org/kali}"        # set to a Debian mirror for pure-Debian
IMG_SIZE="${IMG_SIZE:-12G}"                           # raw image size
HOSTNAME_="${HOSTNAME_:-sentinel}"
ADMIN_USER="${ADMIN_USER:-sentinel}"
ADMIN_PASS="${ADMIN_PASS:-sentinel}"          # default login password (forced change on first login)
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT="$(cd "$HERE/.." && pwd)"                      # SentinelV3 root
BUILD="$HERE/build"
ROOTFS="$BUILD/rootfs"
IMG="$BUILD/sentinel-appliance.img"
PKGLIST="$HERE/packages.list"

log()  { printf '\033[1;36m[appliance]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[appliance] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (debootstrap + loop devices)"
for t in debootstrap parted losetup mkfs.ext4 qemu-img grub-install; do
  command -v "$t" >/dev/null 2>&1 || die "missing tool: $t  (apt install debootstrap parted qemu-utils grub-pc-bin grub2-common)"
done
[ -f "$PKGLIST" ] || die "packages.list not found at $PKGLIST"

# ── Cleanup trap: always unwind mounts + loop device ────────────────────────
LOOP=""
cleanup() {
  set +e
  for m in dev/pts dev proc sys run; do mountpoint -q "$ROOTFS/$m" && umount -lf "$ROOTFS/$m"; done
  mountpoint -q "$ROOTFS" && umount -lf "$ROOTFS"
  [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
}
trap cleanup EXIT

mkdir -p "$BUILD"

# ── Stage 0 — ensure the firewall binary exists (build on host if needed) ───
if [ ! -x /opt/sentinel/sentinel ]; then
  log "firewall binary not found at /opt/sentinel/sentinel — building it via install.sh…"
  ( cd "$PROJECT" && ./install.sh --build-only ) || die "firewall build failed; build it first"
fi

# ── Stage 1 — create + partition + mount a raw disk image ───────────────────
# Pre-clean any stale mounts / loop devices from a previous interrupted run.
for m in dev/pts dev proc sys run ""; do umount -lf "$ROOTFS/$m" 2>/dev/null || true; done
losetup -j "$IMG" 2>/dev/null | cut -d: -f1 | while read -r l; do losetup -d "$l" 2>/dev/null || true; done

log "creating ${IMG_SIZE} raw image…"
rm -f "$IMG"; qemu-img create -f raw "$IMG" "$IMG_SIZE" >/dev/null
parted -s "$IMG" mklabel msdos
parted -s "$IMG" mkpart primary ext4 1MiB 100%
parted -s "$IMG" set 1 boot on
LOOP="$(losetup --find --show -P "$IMG")"            # -P → exposes ${LOOP}p1
sleep 1
mkfs.ext4 -q -L SENTINEL "${LOOP}p1"
mkdir -p "$ROOTFS"
mount "${LOOP}p1" "$ROOTFS"

# ── Stage 2 — debootstrap a MINIMAL base ────────────────────────────────────
log "debootstrap ${SUITE} (minbase) from ${MIRROR} — this takes a while…"
# Include the archive keyring IN the root so the chroot's apt can verify the repo
# (without it, `apt-get update` fails the sqv signature check → incomplete index →
# nmap/nikto/etc. show as "no installation candidate").
KEYRING_PKG="ca-certificates,gnupg"
case "$MIRROR" in *kali*) KEYRING_PKG="$KEYRING_PKG,kali-archive-keyring";; esac
debootstrap --variant=minbase --arch=amd64 \
  --include="$KEYRING_PKG" "$SUITE" "$ROOTFS" "$MIRROR" \
  || die "debootstrap failed"

# Pin the keyring explicitly via Signed-By so the chroot's apt+sqv knows exactly
# which key verifies the repo (Kali uses sequoia/sqv, which needs this).
case "$MIRROR" in
  *kali*) cat > "$ROOTFS/etc/apt/sources.list" <<EOF
deb [signed-by=/usr/share/keyrings/kali-archive-keyring.gpg] $MIRROR $SUITE main contrib non-free non-free-firmware
EOF
    ;;
  *) cat > "$ROOTFS/etc/apt/sources.list" <<EOF
deb $MIRROR $SUITE main contrib non-free non-free-firmware
EOF
    ;;
esac

# ── Stage 3 — bind mounts + chroot prep ─────────────────────────────────────
mount --bind /dev      "$ROOTFS/dev"
mount --bind /dev/pts  "$ROOTFS/dev/pts"
mount -t proc proc     "$ROOTFS/proc"
mount -t sysfs sys     "$ROOTFS/sys"
mount -t tmpfs tmpfs   "$ROOTFS/run"
cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf"
# Backstop: copy the host's archive keyrings into the root too (covers both the
# /usr/share/keyrings and trusted.gpg.d layouts apt+sqv may look in).
mkdir -p "$ROOTFS/usr/share/keyrings" "$ROOTFS/etc/apt/trusted.gpg.d"
cp -f /usr/share/keyrings/kali-archive-keyring.gpg "$ROOTFS/usr/share/keyrings/" 2>/dev/null || true
cp -f /etc/apt/trusted.gpg.d/*.gpg "$ROOTFS/etc/apt/trusted.gpg.d/" 2>/dev/null || true

# Curated package set (strip comments/blanks from packages.list).
PKGS="$(grep -vE '^\s*#|^\s*$' "$PKGLIST" | tr '\n' ' ')"

# Derive the firewall binary's EXACT runtime library packages from THIS host
# (same Kali → identical package names), so we never guess libqt6core6 vs
# libqt6core6t64 / libcapstone4 vs libcapstone-5, etc. ldd → resolved .so paths →
# dpkg -S → owning packages.
log "deriving firewall runtime library packages via ldd…"
libpkgs() { ldd "$1" 2>/dev/null | awk '{print $3}' | grep -E '^/' | sort -u \
              | xargs -r dpkg -S 2>/dev/null | cut -d: -f1 | sort -u | tr '\n' ' '; }
RUNDEPS="$(libpkgs /opt/sentinel/sentinel)"
[ -x /opt/sentinel/sentinel-gui ] && RUNDEPS="$RUNDEPS $(libpkgs /opt/sentinel/sentinel-gui)"
log "  firewall links: $(echo "$RUNDEPS" | wc -w) library packages"

# ── Stage 4 — install packages + the firewall inside the chroot ─────────────
log "installing curated packages + firewall into the root…"
# Stage the firewall payload into the rootfs for the chroot script to place.
mkdir -p "$ROOTFS/tmp/sentinel-payload"
cp -a /opt/sentinel                       "$ROOTFS/tmp/sentinel-payload/opt-sentinel"
[ -d /etc/sentinel ] && cp -a /etc/sentinel "$ROOTFS/tmp/sentinel-payload/etc-sentinel" || true
cp -a "$PROJECT/run.sh" "$PROJECT/run-gui.sh" "$ROOTFS/tmp/sentinel-payload/" 2>/dev/null || true
# Endpoint agent(s) — shipped on the appliance so admins can deploy them to the
# fleet (the agent is what unlocks per-PID telemetry + kill/isolate response).
[ -d "$PROJECT/agents" ] && cp -a "$PROJECT/agents" "$ROOTFS/tmp/sentinel-payload/agents" || true
# Operator CLI + branding files.
cp -a "$HERE/files" "$ROOTFS/tmp/sentinel-payload/files"
# Operator guide (shown on the box by the `guide` command).
[ -f "$HERE/USAGE.md" ] && cp "$HERE/USAGE.md" "$ROOTFS/tmp/sentinel-payload/USAGE.md" || true
# Boot-splash logo (optional — only if you've saved it).
[ -f "$HERE/branding/sentinel-logo.png" ] && cp "$HERE/branding/sentinel-logo.png" "$ROOTFS/tmp/sentinel-payload/logo.png" || true

cat > "$ROOTFS/tmp/chroot-setup.sh" <<CHROOT
#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "$HOSTNAME_" > /etc/hostname
echo "127.0.1.1 $HOSTNAME_" >> /etc/hosts
apt-get update
# Install the firewall's derived library packages + the curated tool set. Try the
# whole batch first; if any name is unavailable on the current suite, fall back to
# per-package installs so one bad name can't abort the build — and log the misses.
ALL="$RUNDEPS $PKGS"
if ! apt-get install -y --no-install-recommends \$ALL; then
  echo "[chroot] batch install hit an unavailable package — retrying per-package…"
  SKIP=""
  for p in \$ALL; do
    apt-get install -y --no-install-recommends "\$p" >/dev/null 2>&1 || SKIP="\$SKIP \$p"
  done
  if [ -n "\$SKIP" ]; then echo "[chroot] SKIPPED (unavailable on this suite):\$SKIP"; fi
fi
# Place the firewall.
cp -a /tmp/sentinel-payload/opt-sentinel /opt/sentinel
[ -d /tmp/sentinel-payload/etc-sentinel ] && cp -a /tmp/sentinel-payload/etc-sentinel /etc/sentinel || mkdir -p /etc/sentinel
mkdir -p /var/lib/sentinel/quarantine/inline /var/log/sentinel
cp /tmp/sentinel-payload/run*.sh /opt/sentinel/ 2>/dev/null || true
# Endpoint agent(s) for fleet deployment (grab from /opt/sentinel/agents/).
[ -d /tmp/sentinel-payload/agents ] && cp -a /tmp/sentinel-payload/agents /opt/sentinel/agents || true
# Operator guide on the box (NOT under /usr/share/doc — that's wiped to shrink the image).
[ -f /tmp/sentinel-payload/USAGE.md ] && install -m 644 /tmp/sentinel-payload/USAGE.md /opt/sentinel/USAGE.md || true

# ── Operator CLI (logs/status/gui/help/…) + passwordless sudo + branded MOTD ──
install -m 755 /tmp/sentinel-payload/files/sentinel            /usr/local/sbin/sentinel
install -m 755 /tmp/sentinel-payload/files/sentinel-activate   /usr/local/sbin/sentinel-activate
install -m 644 /tmp/sentinel-payload/files/profile-sentinel.sh /etc/profile.d/sentinel.sh
install -m 440 /tmp/sentinel-payload/files/sudoers-sentinel    /etc/sudoers.d/sentinel
install -m 644 /tmp/sentinel-payload/files/motd                /etc/motd
# Log rotation — caps sentinel.log so it can't balloon (a 73MB/month backlog was
# seen before the [API/DIAG] spam was gated off).
[ -f /tmp/sentinel-payload/files/logrotate-sentinel ] && install -m 644 /tmp/sentinel-payload/files/logrotate-sentinel /etc/logrotate.d/sentinel || true

# ── Transparent inline gateway (router + NAT + HTTP malware scanning) ────────
# Ships ready but OFF; the operator turns it on with `sentinel gateway on`.
install -m 755 /tmp/sentinel-payload/files/sentinel-gateway /usr/local/sbin/sentinel-gateway 2>/dev/null || true
[ -f /tmp/sentinel-payload/files/squid.conf ] && { mkdir -p /etc/squid; install -m 644 /tmp/sentinel-payload/files/squid.conf /etc/squid/squid.conf; } || true
[ -f /tmp/sentinel-payload/files/sentinel-gateway.service ] && install -m 644 /tmp/sentinel-payload/files/sentinel-gateway.service /etc/systemd/system/sentinel-gateway.service || true
cat > /etc/sentinel/gateway.conf <<GWC
# SentinelFirewall gateway config — used by 'sentinel gateway on'.
WAN_IF=auto          # uplink to the internet (auto = the default-route interface)
LAN_IF=eth1          # the protected LAN segment
LAN_CIDR=10.10.10.1/24
SQUID_PORT=3129      # HTTP intercept port
SQUID_SPORT=3130     # HTTPS (ssl-bump) intercept port
GWC
# squid + gateway start OFF; enabled on demand. (Don't auto-run a proxy on a box
# the operator may not be using as a gateway.)
systemctl disable squid           >/dev/null 2>&1 || true
systemctl disable sentinel-gateway >/dev/null 2>&1 || true

# ── Online activation renewal (re-leases before the short license expires) ──
cat > /etc/systemd/system/sentinel-activate.service <<ACT
[Unit]
Description=SentinelFirewall online activation / license renewal
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/sentinel-activate
ACT
cat > /etc/systemd/system/sentinel-activate.timer <<ACTT
[Unit]
Description=Renew SentinelFirewall license lease
[Timer]
OnBootSec=2min
OnUnitActiveSec=12h
Persistent=true
[Install]
WantedBy=timers.target
ACTT
systemctl enable sentinel-activate.timer >/dev/null 2>&1 || true

# ── Rebrand: replace every "Kali" the operator sees with SentinelFirewall ──
cat > /etc/os-release <<OSREL
PRETTY_NAME="SentinelFirewall"
NAME="SentinelFirewall"
ID=sentinelfirewall
ID_LIKE=debian
VERSION="5.0"
HOME_URL="https://sentinelfirewall.local"
OSREL
# Pre-login banner (agetty shows /etc/issue before the login: prompt).
printf 'SentinelFirewall 5.0  \\\\n \\\\l\n\n' > /etc/issue
printf 'SentinelFirewall 5.0\n' > /etc/issue.net
# GRUB menu title + remove the Kali wording.
if [ -f /etc/default/grub ]; then
  sed -i 's/^GRUB_DISTRIBUTOR=.*/GRUB_DISTRIBUTOR="SentinelFirewall"/' /etc/default/grub || true
  grep -q GRUB_DISTRIBUTOR /etc/default/grub || echo 'GRUB_DISTRIBUTOR="SentinelFirewall"' >> /etc/default/grub
fi
# Remove Kali's dynamic motd/news so only our banner shows.
rm -f /etc/update-motd.d/* /etc/motd.d/* 2>/dev/null || true

# ── Boot splash with the Sentinel logo (only if a logo was provided) ──
if [ -f /tmp/sentinel-payload/logo.png ] && command -v plymouth-set-default-theme >/dev/null 2>&1; then
  mkdir -p /usr/share/plymouth/themes/sentinel
  cp /tmp/sentinel-payload/logo.png /usr/share/plymouth/themes/sentinel/logo.png
  cat > /usr/share/plymouth/themes/sentinel/sentinel.plymouth <<'PLY'
[Plymouth Theme]
Name=SentinelFirewall
Description=SentinelFirewall boot splash
ModuleName=script
[script]
ImageDir=/usr/share/plymouth/themes/sentinel
ScriptFile=/usr/share/plymouth/themes/sentinel/sentinel.script
PLY
  cat > /usr/share/plymouth/themes/sentinel/sentinel.script <<'SCR'
logo = Image("logo.png");
sprite = Sprite(logo);
sprite.SetX(Window.GetWidth()  / 2 - logo.GetWidth()  / 2);
sprite.SetY(Window.GetHeight() / 2 - logo.GetHeight() / 2);
Window.SetBackgroundTopColor(0.02, 0.03, 0.06);
Window.SetBackgroundBottomColor(0.0, 0.0, 0.0);
SCR
  plymouth-set-default-theme sentinel 2>/dev/null || true
  # GRUB menu background = the logo too.
  cp /tmp/sentinel-payload/logo.png /boot/grub/sentinel-logo.png 2>/dev/null || true
  grep -q GRUB_BACKGROUND /etc/default/grub || echo 'GRUB_BACKGROUND="/boot/grub/sentinel-logo.png"' >> /etc/default/grub
  # show the splash (quiet splash) instead of kernel text.
  sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"/' /etc/default/grub 2>/dev/null || true
  grep -q GRUB_CMDLINE_LINUX_DEFAULT /etc/default/grub || echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"' >> /etc/default/grub
  update-initramfs -u 2>/dev/null || true
fi

# systemd unit (Restart=always, after clamav).
cat > /etc/systemd/system/sentinel.service <<UNIT
[Unit]
Description=SentinelFirewall (appliance)
After=network-online.target clamav-daemon.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStartPre=/bin/mkdir -p /var/log/sentinel /etc/sentinel /var/lib/sentinel/quarantine/inline
ExecStart=/opt/sentinel/sentinel --config=/etc/sentinel/sentinel.json --log-file=/var/log/sentinel/sentinel.log
Restart=always
RestartSec=3
OOMScoreAdjust=-500
User=root
EnvironmentFile=-/etc/sentinel/sentinel.env
[Install]
WantedBy=multi-user.target
UNIT

# ── Bootloader — branded Sentinel GRUB + ROBUST module install ─────────────
# The BIOS modules (grub-pc-bin -> /usr/lib/grub/i386-pc/*.mod) MUST be present.
# Without them grub-install writes the boot sector but leaves /boot/grub/i386-pc
# empty, and the box drops to a 'grub rescue> normal.mod not found' prompt.
apt-get install -y --no-install-recommends grub-pc grub-pc-bin grub-common grub2-common >/dev/null 2>&1 || true
[ -f /tmp/sentinel-payload/logo.png ] && cp -f /tmp/sentinel-payload/logo.png /boot/grub/sentinel-logo.png 2>/dev/null || true

# Custom Sentinel boot menu: cyan/green on black, logo background, branded title.
{
  echo 'GRUB_DEFAULT=0'
  echo 'GRUB_TIMEOUT=3'
  echo 'GRUB_TIMEOUT_STYLE=menu'
  echo 'GRUB_DISTRIBUTOR="SentinelFirewall"'
  echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"'
  echo 'GRUB_CMDLINE_LINUX=""'
  echo 'GRUB_TERMINAL_OUTPUT=gfxterm'
  echo 'GRUB_GFXMODE=auto'
  echo 'GRUB_DISABLE_OS_PROBER=true'
  echo 'GRUB_DISABLE_RECOVERY=true'
  echo 'GRUB_COLOR_NORMAL="cyan/black"'
  echo 'GRUB_COLOR_HIGHLIGHT="black/light-green"'
  echo 'GRUB_BACKGROUND="/boot/grub/sentinel-logo.png"'
} > /etc/default/grub

# Write boot.img + core.img to the image MBR (single line — avoids heredoc quirks).
grub-install --target=i386-pc --recheck --no-floppy --modules="part_msdos ext2 biosdisk normal search configfile gfxterm png" --boot-directory=/boot ${LOOP} || echo "[chroot] WARN: grub-install returned non-zero — verifying modules + cfg below"
# AUTHORITATIVE module copy (do not rely on grub-install's copy step — that is the
# step that silently failed before). Never ship an image that boots to rescue.
mkdir -p /boot/grub/i386-pc
cp -an /usr/lib/grub/i386-pc/*.mod /usr/lib/grub/i386-pc/*.lst /usr/lib/grub/i386-pc/*.img /boot/grub/i386-pc/ 2>/dev/null || true
[ -f /boot/grub/i386-pc/normal.mod ] || { echo "[chroot] FATAL: GRUB modules missing (grub-pc-bin?)"; exit 1; }

# Generate the branded grub.cfg and verify it actually got written.
update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg
[ -s /boot/grub/grub.cfg ] || { echo "[chroot] FATAL: grub.cfg was not generated"; exit 1; }
echo "[chroot] GRUB installed: $(ls /boot/grub/i386-pc/*.mod | wc -l) modules, cfg $(wc -l < /boot/grub/grub.cfg) lines"

# fstab.
echo "LABEL=SENTINEL / ext4 errors=remount-ro 0 1" > /etc/fstab

# Networking via NetworkManager — DHCP out of the box AND the guided 'net'
# (nmtui) wizard for static IP / install-as-main-OS setups. Disable networkd so
# they don't fight over the interfaces.
systemctl enable  NetworkManager     >/dev/null 2>&1 || true
systemctl disable systemd-networkd    >/dev/null 2>&1 || true
systemctl disable systemd-networkd.socket >/dev/null 2>&1 || true

# Let a console operator launch X (the 'gui' command) without being root.
mkdir -p /etc/X11
printf 'allowed_users=anybody\nneeds_root_rights=yes\n' > /etc/X11/Xwrapper.config

# Admin user (kept for SSH / sudo) with a default password — but NO forced change.
# The console AUTO-LOGS-IN with no password; a vendor login layer is added ahead of
# this later. (The forced first-login password change writes /etc/shadow, which was
# failing on first boot and locking the operator out.)
id "$ADMIN_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo "$ADMIN_USER"
echo "${ADMIN_USER}:${ADMIN_PASS}" | chpasswd
# Console AUTO-LOGIN as root on tty1 (no password prompt). echo-lines (not a nested
# heredoc) keep this safe inside the outer chroot heredoc.
mkdir -p /etc/systemd/system/getty@tty1.service.d
{
  echo '[Service]'
  echo 'ExecStart='
  echo 'ExecStart=-/sbin/agetty --autologin root --noclear %I'
} > /etc/systemd/system/getty@tty1.service.d/autologin.conf
systemctl set-default multi-user.target >/dev/null 2>&1 || true

# CIS-aligned hardening drop-in (mirrors CommanderAutoFix::applyBaselineHardening).
cat > /etc/sysctl.d/99-sentinel-hardening.conf <<SYS
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv6.conf.all.accept_redirects=0
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.log_martians=1
net.ipv4.tcp_rfc1337=1
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
kernel.randomize_va_space=2
kernel.yama.ptrace_scope=1
fs.protected_hardlinks=1
fs.protected_symlinks=1
fs.suid_dumpable=0
SYS

# Enable services, refresh ClamAV signatures, harden surface.
freshclam --quiet 2>/dev/null || true
systemctl enable ssh clamav-freshclam clamav-daemon sentinel >/dev/null 2>&1 || true
# Trim: drop docs/man to shrink the image.
rm -rf /usr/share/doc/* /usr/share/man/* /var/cache/apt/archives/*.deb
rm -rf /tmp/sentinel-payload /tmp/chroot-setup.sh
echo "[chroot] appliance configured."
CHROOT
chmod +x "$ROOTFS/tmp/chroot-setup.sh"
chroot "$ROOTFS" /tmp/chroot-setup.sh

# ── Stage 4b — install GRUB from the HOST (authoritative) ───────────────────
# Installing GRUB *inside* the chroot gives core.img a wrong prefix on loopback
# images → "grub rescue: normal.mod not found". Run it from the host while the
# rootfs is still mounted: grub-install then correctly maps $ROOTFS/boot to
# ${LOOP}p1 and embeds the right prefix + the modules needed to find the
# partition at boot. This OVERWRITES the in-chroot attempt and is what boots.
log "installing GRUB (i386-pc) to ${LOOP} from host (authoritative)…"
grub-install --target=i386-pc --recheck --no-floppy \
  --modules="part_msdos ext2 biosdisk normal search search_fs_uuid configfile gfxterm png" \
  --boot-directory="$ROOTFS/boot" "$LOOP" || die "host grub-install failed — image will not boot"
[ -f "$ROOTFS/boot/grub/i386-pc/normal.mod" ] || die "GRUB modules missing after install"
log "GRUB ok: $(ls "$ROOTFS"/boot/grub/i386-pc/*.mod 2>/dev/null | wc -l) modules in image"

# ── Stage 5 — finalize: unmount, detach, convert ────────────────────────────
log "finalizing image…"
sync
cleanup
trap - EXIT
qemu-img convert -f raw -O qcow2 "$IMG" "${IMG%.img}.qcow2"
# ALSO emit a VirtualBox VDI directly via qemu-img. This keeps the correct disk
# geometry (so GRUB boots) AND is fully writable (unlike a raw->VDI convertfromraw
# of a padded image, which breaks GRUB, or running on the qcow2, whose VBox driver
# can't write). Attach THIS .vdi in VirtualBox — no convertfromraw/clonemedium dance.
qemu-img convert -f raw -O vdi "$IMG" "${IMG%.img}.vdi"

log "DONE."
log "  raw image : $IMG"
log "  qcow2     : ${IMG%.img}.qcow2"
log "  VDI       : ${IMG%.img}.vdi   ← attach THIS in VirtualBox (boots + writable)"
log "  first boot: console AUTO-LOGS-IN as root (no password). SSH: $ADMIN_USER / $ADMIN_PASS."
log "              put your Claude key via the 'key sk-ant-…' command — the firewall self-runs."
