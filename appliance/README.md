# SentinelFirewall — Appliance Build

Build a **headless, hardened, bootable Linux image** that is *only* SentinelFirewall + what it needs: a minimal Kali (Debian-based) root, the firewall service, its runtime dependencies, and a curated set of offensive/security tools the PenTester/RedTeam/Recon agents reason about — nothing else.

## Why this base
The firewall's dependencies (Qt6, ClamAV, rizin, capstone/unicorn, nftables, bubblewrap, Wine) all ship as Debian packages, and the offensive tooling the agents reference (nmap, masscan, nikto, sqlmap, gobuster, hydra, …) ships in the Kali repos. Kali is Debian-based, so a **minimal Kali root** gives us "Debian-minimal in spirit" *and* the pentest tools, without cross-compiling anything (the Buildroot/Yocto route would mean weeks of porting Qt6 + ClamAV).

## What you get
- **Headless**: firewall service + loopback API (`127.0.0.1:8443`) + SSH. No desktop/X — you drive the GUI remotely by pointing it at the appliance's API. Smallest attack surface.
- **Boots straight into the firewall** (`sentinel.service`, `Restart=always`).
- **Hardened by default**: the same CIS-aligned sysctl set the in-product "Fix all & Harden" applies, baked into `/etc/sysctl.d/99-sentinel-hardening.conf`; root password locked; docs/man stripped.
- **Pentest tooling on board** for the agents + operator (curated in `packages.list`, *not* full Kali).

## Build it
Run on a **Kali/Debian host, as root** (image building needs `debootstrap`, loop devices, and `grub` — it can't be done on Windows):

```bash
sudo apt install -y debootstrap parted qemu-utils grub-pc-bin grub2-common
cd SentinelV3/appliance
sudo ./build-appliance.sh
```

Outputs in `appliance/build/`:
- `sentinel-appliance.img` — raw disk image
- `sentinel-appliance.qcow2` — import into VirtualBox/qemu

Knobs (env vars): `IMG_SIZE` (default `12G`), `SUITE`/`MIRROR` (swap to a Debian mirror for a pure-Debian base — you'll lose the Kali pentest packages then), `ADMIN_USER`, `HOSTNAME_`.

## First boot
1. Log in on the console with the default credentials **`sentinel` / `sentinel`** — you'll be **forced to set a new password** immediately. (Root stays locked; use `sudo`.) Override the default at build time with `ADMIN_USER=` / `ADMIN_PASS=`.
2. Put your Anthropic key in `/etc/sentinel/sentinel.env` (`ANTHROPIC_API_KEY=sk-ant-…`) to enable the AI agents — or set it later from the GUI.
3. The firewall is already running; check `systemctl status sentinel` and `journalctl -u sentinel`.

## Trim it further
Comment out the heavy optional engines in `packages.list` (`wine`, `suricata`, `inetsim`) or trim the offensive-tooling block to shrink the image.

## Status / honest caveats
This is the **v1 pipeline**. The debootstrap → chroot → grub → image flow is the standard, well-trodden path, but image builds are environment-sensitive and **this hasn't been test-booted yet** — expect to iterate the first run on the Kali host (most likely tweaks: the exact package names per current Kali, the `grub-install` target for your boot mode, and kernel/initramfs generation). Report the first build's output and I'll fix whatever the run surfaces.

Next planned steps once it boots clean: an EFI boot path (alongside BIOS), `mmdebstrap` for faster reproducible builds, a read-only/overlay root for tamper-resistance, and an ISO installer target.
