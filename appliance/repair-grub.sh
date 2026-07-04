#!/usr/bin/env bash
# ============================================================================
#  repair-grub.sh — fix + re-brand GRUB on an already-built Sentinel image
#  WITHOUT a full rebuild. Fixes the "grub rescue> normal.mod not found" boot
#  failure (missing /boot/grub/i386-pc modules) and installs the branded menu.
#
#  Run on the Kali/Debian build host, as root:
#      sudo ./appliance/repair-grub.sh [path/to/sentinel-appliance.img]
#
#  Then re-convert the image for VirtualBox (see the hint printed at the end).
# ============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${1:-$HERE/build/sentinel-appliance.img}"

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 1; }
[ -f "$IMG" ] || { echo "image not found: $IMG  (pass the path as arg 1)"; exit 1; }
for t in losetup mount chroot grub-install; do command -v "$t" >/dev/null || { echo "missing tool: $t"; exit 1; }; done

MNT="$(mktemp -d)"
LOOP="$(losetup --find --show -P "$IMG")"
cleanup() {
  set +e
  for m in dev/pts dev proc sys run ""; do mountpoint -q "$MNT/$m" && umount -lf "$MNT/$m"; done
  losetup -d "$LOOP" 2>/dev/null
  rmdir "$MNT" 2>/dev/null
}
trap cleanup EXIT

echo "[repair] loop=$LOOP  image=$IMG"
mount "${LOOP}p1" "$MNT"
mount --bind /dev     "$MNT/dev"
mount --bind /dev/pts "$MNT/dev/pts"
mount -t proc  proc   "$MNT/proc"
mount -t sysfs sys    "$MNT/sys"
mount -t tmpfs tmpfs  "$MNT/run"
cp -f /etc/resolv.conf "$MNT/etc/resolv.conf" 2>/dev/null || true
mkdir -p "$MNT/boot/grub"
[ -f "$HERE/branding/sentinel-logo.png" ] && cp -f "$HERE/branding/sentinel-logo.png" "$MNT/boot/grub/sentinel-logo.png" 2>/dev/null || true

chroot "$MNT" /bin/bash -euo pipefail <<CH
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends grub-pc grub-pc-bin grub-common grub2-common >/dev/null 2>&1 || true

# Branded Sentinel boot menu.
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

# Ensure the BIOS module set is present (needed for grub.cfg). The boot sector +
# core.img are written from the HOST *after* this chroot — an in-chroot
# grub-install gives core.img the wrong prefix on loop images → grub rescue.
mkdir -p /boot/grub/i386-pc
cp -an /usr/lib/grub/i386-pc/*.mod /usr/lib/grub/i386-pc/*.lst /usr/lib/grub/i386-pc/*.img /boot/grub/i386-pc/ 2>/dev/null || true
[ -f /boot/grub/i386-pc/normal.mod ] || { echo "FATAL: GRUB modules still missing (grub-pc-bin unavailable?)"; exit 1; }

update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg
[ -s /boot/grub/grub.cfg ] || { echo "FATAL: grub.cfg not generated"; exit 1; }
echo "[chroot] OK — \$(ls /boot/grub/i386-pc/*.mod 2>/dev/null | wc -l) modules, grub.cfg \$(wc -l < /boot/grub/grub.cfg) lines"
CH

# ── Authoritative GRUB install FROM THE HOST (this is the actual fix) ────────
# Run grub-install on the host (not the chroot) so it correctly maps
# "$MNT/boot" -> "${LOOP}p1" and embeds the right prefix + a partition-search
# into core.img. Without this the box drops to "grub rescue> normal.mod not found".
echo "(hd0) ${LOOP}" > "$MNT/boot/grub/device.map"
grub-install --target=i386-pc --recheck --no-floppy \
  --modules="part_msdos ext2 biosdisk normal search search_fs_uuid configfile gfxterm png" \
  --boot-directory="$MNT/boot" "$LOOP" || { echo "FATAL: host grub-install failed"; exit 1; }
[ -f "$MNT/boot/grub/i386-pc/normal.mod" ] || { echo "FATAL: GRUB modules missing after host install"; exit 1; }
echo "[repair] host grub-install OK — $(ls "$MNT"/boot/grub/i386-pc/*.mod 2>/dev/null | wc -l) modules in image"

sync
echo
echo "[repair] DONE — GRUB fixed + Sentinel-branded on: $IMG"
echo "[repair] Re-convert for VirtualBox, e.g.:"
echo "         qemu-img convert -f raw -O qcow2 \"$IMG\" \"${IMG%.img}.qcow2\""
echo "         # then on Windows: VBoxManage convertfromraw \"<copied>.img\" sentinel-fixed.vdi --format VDI"
