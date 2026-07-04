# SentinelFirewall — Operator Instructions

Everything you need to build, run, operate, and troubleshoot SentinelFirewall.
Run all commands as **root** (`sudo`). The firewall is Linux-only (built/run on Kali).

---

## 0. TL;DR cheat sheet

```bash
# Build + install (first time, or after editing source)
sudo ./install.sh                       # full: deps + build + deploy + systemd
sudo ./install.sh --build-only          # rebuild + redeploy only (faster)
-- or use sudo bash install.sh
# Run it (two equivalent ways)
sudo systemctl start sentinel           # via systemd (recommended; auto-restarts)
sudo ./run.sh start                     # via helper script

# Control
sudo systemctl status sentinel          # is it running?
sudo systemctl restart sentinel
sudo systemctl stop sentinel
sudo systemctl enable sentinel          # start on boot

# Watch it work
sudo journalctl -u sentinel -f          # live service log
sudo tail -f /var/log/sentinel/sentinel.log   # raw engine log
sudo ./run.sh logs                      # same, via helper

# The admin API key (auto-generated on first run)
sudo cat /etc/sentinel/initial-api-key.txt

# Desktop GUI
/opt/sentinel/run-gui.sh                # or: /opt/sentinel/sentinel-gui
```

---

## 1. What it is

SentinelFirewall is an AI-orchestrated Linux security platform. Core engines (all
work **without** any AI key):

- **Download/file inspection** — intercepts files in watched folders, holds them,
  runs a multi-engine malware pipeline, quarantines or releases.
- **Malware pipeline** — signatures (ClamAV/YARA/EICAR), disassembly + emulation
  (IDAEngine/Capstone/Unicorn), decompiler (rizin/ghidra), polymorphic analysis,
  sandbox detonation (bubblewrap + strace, Wine for Windows PEs), per-format
  behaviour policy, recursive archive extraction.
- **Recon early-warning** — detects port sweeps / vuln scans / scanner tooling
  *before* the attack and can pre-emptively block.
- **Device monitoring** — per-device processes/connections/uploads via a host
  agent; anomaly → isolate.
- **Network defence** — anti-Nmap nftables ruleset, honeypots, GeoBlocker, DNS
  firewall, optional public-server stealth profile.
- **Claude AI (optional)** — final-arbiter on ambiguous files + incident reports.
  Without an API key the firewall runs **fail-closed** (holds ambiguous files for
  manual review) — detection itself does not need the key.

---

## 2. Build & install

```bash
cd ~/Desktop/SentinelV3
sudo ./install.sh               # FULL: installs apt deps, builds, deploys, installs the service
sudo ./install.sh --build-only  # rebuild + redeploy the binary only (skips apt deps)
```

What `install.sh` installs (all best-effort; the firewall degrades gracefully if
any are missing): `rizin`, `clamav`, `suricata`, `yara`, `upx-ucl`, `wine`
(Windows-PE detonation), `bubblewrap p7zip-full unzip` (sandbox + archives),
`inetsim` (simulated internet), `libcapstone-dev libunicorn-dev` (disasm/emulation),
`clang llvm libbpf-dev` (eBPF/XDP), and `python3-psutil python3-requests jq`
(endpoint agent + API testing).

After a build, redeploy + restart:
```bash
sudo ./install.sh --build-only && sudo systemctl restart sentinel
```

> Edit source on the host, **build inside the Kali VM**. A full rebuild is needed
> to refresh the GUI binary too.

---

## 3. Start / Stop / Status / Restart

### Via systemd (recommended)
```bash
sudo systemctl start sentinel
sudo systemctl stop sentinel
sudo systemctl restart sentinel
sudo systemctl status sentinel          # state, PID, memory, recent lines
sudo systemctl enable sentinel          # auto-start on boot
sudo systemctl disable sentinel
```
The service auto-restarts on any exit (`Restart=always`), is OOM-protected
(`OOMScoreAdjust=-500`), and re-creates its runtime dirs on start.

### Via the helper script
```bash
sudo ./run.sh start | stop | restart | status | logs
```

Engines take **~35 s** to fully come online after start.

---

## 4. Logs

| What | Where / how |
|---|---|
| Live service log | `sudo journalctl -u sentinel -f` |
| Raw engine log file | `/var/log/sentinel/sentinel.log` |
| Tail the file | `sudo tail -f /var/log/sentinel/sentinel.log` (or `sudo ./run.sh logs`) |
| Startup stderr (helper-script start) | `/tmp/sentinel-stderr.log` |

Useful filters:
```bash
sudo grep -a "\[Findings\]"   /var/log/sentinel/sentinel.log   # per-engine verdict explanations
sudo grep -a "\[Recon\]"      /var/log/sentinel/sentinel.log   # recon alerts
sudo grep -a "verdict="       /var/log/sentinel/sentinel.log   # download verdicts
sudo grep -a "Polymorphic\] BLOCK" /var/log/sentinel/sentinel.log
```
> Use `grep -a` — the log can contain binary bytes, which makes plain `grep`
> say "binary file matches" and skip the lines.

---

## 5. The Desktop GUI

```bash
/opt/sentinel/run-gui.sh          # launches the Qt dashboard
```
Tabs: **Overview, Detection, Submit File, Engines, Downloads, Geo, DNS,
Honeypot, Recon, Devices, Rules, Vulnerabilities, AI, Live Log**.

- **Submit File** — pick a file → runs the full pipeline → shows the verdict.
- **Downloads** — inspected files + quarantine; hover the *reason* cell to see
  the per-engine findings; release/delete held files.
- **Recon** — sources scanning you, with an "attack imminence" score + tier.
- **Devices** — connected devices, their processes/connections/anomalies.
- **Engines** — toggle engines on/off live.
- **Live Log** — tails the log file.

The GUI talks to the local API and authenticates automatically.

---

## 6. The HTTP API

Base URL: **`https://127.0.0.1:8443`** (TLS, self-signed → use `curl -k`).
The control plane is **loopback-only** (not reachable from the network).

**Auth:** every endpoint except `/api/v1/health` requires a Bearer token:
```bash
KEY=$(sudo cat /etc/sentinel/initial-api-key.txt)
curl -sk -H "Authorization: Bearer $KEY" https://127.0.0.1:8443/api/v1/status | jq
```
> The header is `Authorization: Bearer <KEY>` — **not** `x-api-key`.

Key endpoints:
| Method · Path | What |
|---|---|
| `GET /api/v1/health` | liveness (no auth) |
| `GET /api/v1/status` | full engine statistics |
| `GET /api/v1/downloads` | inspected files + verdicts + `engine_findings` |
| `POST /api/v1/downloads/release` `{ "id": "..." }` | release a held file |
| `POST /api/v1/downloads/delete` `{ "id": "..." }` | delete a quarantined file |
| `POST /api/v1/inline/submit` | submit a file buffer for full analysis |
| `GET /api/v1/inline/stats` | inline-broker stats |
| `GET /api/v1/recon` | recon profiles + alerts + thresholds |
| `GET /api/v1/devices` | per-device monitoring inventory |
| `GET /api/v1/devices/<ip>` | one device's detail |
| `POST /api/v1/devices/telemetry` | host-agent ingestion |
| `GET /api/v1/engines` · `POST` | list / toggle engines |
| `GET /api/v1/geo` · `POST` | GeoBlocker |
| `GET /api/v1/dns` · `POST` | DNS firewall |
| `GET /api/v1/honeypot` | honeypot hits |
| `GET /api/v1/rules` · `POST` | firewall rules |
| `GET /api/v1/vulnerabilities` | CVE feed |
| `GET /api/v1/ai/status` · `POST /api/v1/ai/command` | AI orchestrator |

Submit a file manually:
```bash
KEY=$(sudo cat /etc/sentinel/initial-api-key.txt)
B64=$(base64 -w0 /path/to/sample)
curl -sk -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d "{\"content_b64\":\"$B64\",\"filename\":\"sample\",\"source\":\"manual\",\"timeout_ms\":110000}" \
  https://127.0.0.1:8443/api/v1/inline/submit | jq
```

---

## 7. Configuration files & directory layout

| Path | What |
|---|---|
| `/opt/sentinel/sentinel` | the firewall binary |
| `/opt/sentinel/sentinel-gui`, `run-gui.sh` | the GUI |
| `/etc/sentinel/sentinel.json` | main config (edited by you/loadConfig) |
| `/etc/sentinel/server.crt`, `server.key` | API TLS cert |
| `/etc/sentinel/initial-api-key.txt` | auto-generated admin API key (mode 600) |
| `/var/log/sentinel/sentinel.log` | engine log |
| `/var/lib/sentinel/quarantine/` | quarantined files |
| `/var/lib/sentinel/quarantine/inline/` | files held mid-download ("hold") |
| `/var/lib/sentinel/sandbox/` | sandbox detonation work dirs |
| `/var/lib/sentinel/sync_analysis/` | temp files for buffer analysis |
| `/var/lib/sentinel/ai-corpus/decisions.jsonl` | Claude→Ollama training corpus (only when a key is set) |
| `/etc/systemd/system/sentinel.service` | the service unit |
| `/etc/systemd/system/sentinel.service.d/override.conf` | your env-var overrides |

**Watched download folders** (new files here are auto-inspected): `/tmp`,
`/var/tmp`, `/home`, `/root/Downloads`, `/root/Desktop`. The firewall's own
source/build tree and VCS/cache dirs are excluded automatically.

---

## 8. Environment variables (set via systemd override)

Set these in the drop-in, then `daemon-reload` + `restart`:
```bash
sudo systemctl edit sentinel
#   [Service]
#   Environment=NAME=VALUE        (one per line, no '#', no quotes)
sudo systemctl daemon-reload && sudo systemctl restart sentinel
systemctl show sentinel -p Environment        # verify
```
> The interactive editor is finicky. To write it directly instead:
> ```bash
> printf '[Service]\nEnvironment=SENTINEL_MAX_ANALYSES=2\n' | \
>   sudo tee /etc/systemd/system/sentinel.service.d/override.conf
> sudo systemctl daemon-reload && sudo systemctl restart sentinel
> ```

| Variable | Default | Effect |
|---|---|---|
| `ANTHROPIC_API_KEY` | (unset) | Enables the Claude final-arbiter + AI reports. Without it, fail-closed. |
| `SENTINEL_MAX_ANALYSES` | `2` | Max **concurrent** heavy file analyses (memory guard). Lower to `1` on a tight VM. |
| `SENTINEL_MAX_CFG_INSNS` | `250000` | Cap on instructions disassembled per file (2nd memory guard). |
| `SENTINEL_API_DIAG` | (off) | `1` = verbose per-request API logging (debug only; floods the log). |
| `SENTINEL_STEALTH` | (off) | `1` = enable the public-server stealth profile (default-DROP). |
| `SENTINEL_STEALTH_PORTS` | `80,443` | Stealth allow-list (comma-separated). **Include 22** for SSH. |
| `SENTINEL_SIM_NET` | (off) | `1` = sandbox runs samples in a private netns with a built-in DNS+TCP sinkhole — malware reveals C2 domains/URLs, nothing reaches the real internet (experimental; auto-falls back to no-net). |
| `SENTINEL_ALLOW_REAL_DETONATION` | (off) | `1` = let the sandbox use **real** internet (dangerous; see §10). |
| `SENTINEL_API_PLAINTEXT` | (off) | `1` = serve the API as plain HTTP on loopback (if TLS misbehaves). |

---

## 9. Using the features

### Download inspection / quarantine
Drop a file into a watched folder (e.g. `~/Downloads`). The firewall holds it,
analyzes it, then:
- **clean** → released back to its original location,
- **suspicious (no AI key)** → held for review,
- **malicious** → quarantined (and auto-removed at score ≥ 0.95).

Manage held/quarantined files in the GUI **Downloads** tab, or via
`/api/v1/downloads`, `/downloads/release`, `/downloads/delete`.

### Per-engine findings (explainability)
Every verdict logs a `[Findings]` line showing what each engine saw:
```
[Findings] sample.exe -> MALICIOUS (0.95): AntiVirus: MATCH Heuristic.PackedExecutable | IDAEngine: PE entropy=7.9 packed=yes anti-debug=yes | SandboxDetonator: 2 net, process-hollowing | ...
```
Also in `engine_findings` on `/api/v1/downloads`, and as the GUI Downloads
reason-cell tooltip.

### Sandbox detonation
Runs automatically inside the pipeline (bubblewrap + strace, no host network).
Capabilities:
- **Windows PEs** run under **Wine** (`wine` installed) for real behaviour.
- **Archives** (zip/7z/tar/rar/…) are auto-extracted and each entry detonated.
- **Per-format policy**: a media/image file that opens a socket or spawns a
  process → flagged; an installer `.exe` doing the same → normal.
- Network mode is **Simulated** (connect-intent captured via strace). It never
  reaches the real internet unless you opt in with `SENTINEL_ALLOW_REAL_DETONATION=1`.
- **Simulated-internet (L7)** — set `SENTINEL_SIM_NET=1` to run samples in a
  private network namespace with a built-in fake DNS (resolves everything to a
  local sink) + TCP listeners. The malware "connects" and so reveals its **C2
  domains / URLs / protocol** (logged as `[sim] …` in the behaviour), while
  nothing leaves the box. Experimental — it auto-falls back to the no-net path if
  the namespace/sinkhole can't be set up, so it never breaks a working detonation.
  Verify it's active: `curl -sk -H "Authorization: Bearer $KEY" .../api/v1/status`
  → sandbox `sim_net_ok: true`.

### Recon early-warning
Watches for scans/probes and scores "attack imminence" per source. At the top
tier it pre-emptively blocks and (if a key is set) asks Claude for a report.
See it in the GUI **Recon** tab or `GET /api/v1/recon`. Test:
```bash
# from another host on the VM's network:
nmap -sS <kali-ip>            # port sweep
nikto -h http://<kali-ip>     # scanner fingerprint + vuln probes → may auto-block
```

### Device / endpoint monitoring (fleet)
Deploy the agent on each device you want full per-process visibility on:
```bash
# on the device (Debian/Kali):
sudo apt install -y python3-psutil python3-requests
SENTINEL_URL=https://<firewall-ip>:8443 \
SENTINEL_API_KEY=$(sudo cat /etc/sentinel/initial-api-key.txt) \
python3 agents/sentinel-endpoint-agent.py
```
The device then appears in the GUI **Devices** tab / `GET /api/v1/devices` with
its processes, connections, uploads, and anomalies. Dangerous devices are
isolated automatically. (Without an agent, a device is still monitored by
network flow.)

### Anti-Nmap / scan blocking
Installed automatically at start (kernel nftables `sentinel_scan` table): drops
stealth scans (NULL/FIN/Xmas) and rate-limits SYN scans, 1-hour auto-block.
```bash
sudo nft list table inet sentinel_scan
```

### Public-server stealth profile (opt-in)
Makes the host invisible to scanners while keeping your services reachable —
e.g. a public website stays up, everything else is "filtered".
```bash
# enable (INCLUDE your SSH port so you don't lock yourself out):
printf '[Service]\nEnvironment=SENTINEL_STEALTH=1\nEnvironment=SENTINEL_STEALTH_PORTS=80,443,22\n' | \
  sudo tee /etc/systemd/system/sentinel.service.d/override.conf
sudo systemctl daemon-reload && sudo systemctl restart sentinel
sudo nft list table inet sentinel_stealth     # confirm it's active
# turn it off instantly:
sudo nft delete table inet sentinel_stealth
# or permanently: remove the override and restart.
```
While on, it drops **everything** not in the allow-list — including honeypot
decoy ports. Add any service port you need reachable.

---

## 10. The Claude AI key (optional)

The firewall works fully without it (fail-closed). With a key it adds: the
**final-arbiter** on ambiguous files, AI incident reports, and the
Claude→Ollama training corpus.

Get a key at console.anthropic.com (Billing → API Keys). Then:
```bash
echo 'ANTHROPIC_API_KEY=sk-ant-...' | sudo tee /etc/sentinel/sentinel.env
sudo chmod 600 /etc/sentinel/sentinel.env
sudo systemctl edit sentinel
#   [Service]
#   EnvironmentFile=/etc/sentinel/sentinel.env
sudo systemctl daemon-reload && sudo systemctl restart sentinel
grep -a -i anthropic /var/log/sentinel/sentinel.log   # should NOT say "No Anthropic API key"
```
Cost guidance: see `docs/CLAUDE_COST_ANALYSIS.md`. Local-model plan:
`docs/CLAUDE_TO_OLLAMA_TRAINING.md`.

---

## 11. Tests & demo

```bash
sudo ./demo.sh                                   # guided demo
sudo bash tests/all_engines_smoke_test.sh        # engine smoke test
```

---

## 12. Memory & performance

Heavy file analysis (IDA emulation, sandbox) is memory-intensive. Two guards keep
it bounded:
- `SENTINEL_MAX_ANALYSES` (default 2) — concurrent analyses,
- `SENTINEL_MAX_CFG_INSNS` (default 250000) — instructions per file.

Healthy footprint: **~270 MB idle**, peaks **~0.5–2.5 GB** during a malware batch.
If a tight VM still struggles, set `SENTINEL_MAX_ANALYSES=1` and/or give the VM
more RAM. Watch it:
```bash
for i in $(seq 1 12); do sleep 5; ps -o rss=,etimes= -C sentinel; done
```

---

## 13. Troubleshooting

| Symptom | Fix |
|---|---|
| `journalctl` shows `oom-kill` / restart loop | Lower `SENTINEL_MAX_ANALYSES` to 1; ensure the build has the concurrency guard; add VM RAM. Do **not** set `MemoryMax` below ~3 GB. |
| API returns `{"error":"Unauthorized"}` / `null` | Use `Authorization: Bearer <key>` (not `x-api-key`); key is in `/etc/sentinel/initial-api-key.txt`. |
| `curl ... server replied: Internal Server Error` on a big file | Very large submit; the inline broker cap is 300 MB. |
| Log file huge / "binary file matches" | Normal (binary bytes in log). Use `grep -a`. Don't enable `SENTINEL_API_DIAG`. |
| Build fails with `error:` | Paste the first error block; usually a missing include or a typo. The `-Wmissing-field-initializers` lines are harmless warnings. |
| Locked out after enabling stealth | `sudo nft delete table inet sentinel_stealth` (from the console), then add your port to `SENTINEL_STEALTH_PORTS`. |
| Deployed binary differs from build | `sudo ./install.sh --build-only` to redeploy. |
| TLS handshake issues on the API | Start with `SENTINEL_API_PLAINTEXT=1` (loopback HTTP). |
| A file you trust is held | Release it in the GUI Downloads tab or `POST /api/v1/downloads/release`. |
| WildFire test files (`wildfire-test-*`) show BENIGN | Expected — they're Palo-Alto *cloud* test files, benign locally (the PE one is caught by a ClamAV signature). The `[Findings]` line confirms no engine sees malice. |

---
