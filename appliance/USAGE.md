# SentinelFirewall — Operator Guide

Everything you need to run the SentinelFirewall appliance. No Linux experience required — the box is driven by a handful of plain‑English commands.

---

## 1. First boot & login

1. Power on the appliance (or start the VM). It boots straight into SentinelFirewall — you'll see the banner and a `login:` prompt.
2. Log in with the starter account:
   - **Username:** `sentinel`
   - **Password:** `sentinel`
3. You'll be **forced to set a new password** on this first login. Choose a strong one — this is the box's admin account.
4. After login you land at the operator console. Type **`help`** any time to see the command list.

> The firewall starts **automatically** on boot and protects traffic immediately — you don't have to start anything. The commands below are for checking on it and configuring it.

---

## 2. The operator console — everyday commands

Type these **as plain words** (no `sudo`, no long paths). Each one also works as `sentinel <command>`.

| Command | What it does |
|---|---|
| `help` | Show the full command list |
| `status` | Firewall health: running?, license, AI key, threats blocked, network |
| `logs` | Live activity log (Ctrl‑C to stop). `logs 100` = last 100 lines |
| `monitor` | **Live threat monitor** — verdicts and blocks as they happen |
| `gui` | Launch the **graphical control panel** (fullscreen) |
| `start` / `stop` / `restart` | Control the firewall service |
| `enable` / `disable` | Run on boot, or not |
| `key sk-ant-…` | Set the Claude AI key (enables AI analysis). `key` alone shows if it's set |
| `net` | **Network setup** wizard (IP address, Wi‑Fi/Ethernet, DNS) |
| `update` | Refresh threat signatures (ClamAV) |
| `license` | Show license status |
| `activate` | Activate / renew the license online (enter server + login code) |
| `fingerprint` | Show this machine's license fingerprint |
| `version` | Version info |

### The three you'll use most
```bash
status      # is everything healthy?
monitor     # watch threats live
gui         # open the full graphical panel
```

---

## 3. The graphical control panel

The appliance is **terminal‑first with a GUI on demand** — there's no desktop to slow it down or widen the attack surface.

- Type **`gui`** at the console. The SentinelFirewall control panel opens **fullscreen**.
- From the GUI you get: the **live threat monitor**, the **AI key** field, the **vulnerabilities** tab, device inventory, and the engine dashboard.
- **Close the window** to return to the terminal.

Notes:
- Run `gui` at the **VM/appliance console** (it needs a screen). For remote management over SSH, use the text commands or the API instead.
- In VirtualBox, set the display adapter to **VMSVGA** or **VBoxVGA** (any `vmwgfx` warnings are harmless).

---

## 4. Common tasks (copy‑paste recipes)

**Turn on AI‑powered analysis** (needs a Claude API key):
```bash
key sk-ant-your-key-here
```

**Set up networking** (static IP, change interface, DNS):
```bash
net          # opens the guided menu (nmtui)
```

**Watch what the firewall is catching, live:**
```bash
monitor
```

**See the last 200 log lines:**
```bash
logs 200
```

**Update malware signatures now:**
```bash
update
```

**Check overall health at a glance:**
```bash
status
```

---

## 5. Advanced / headless control — the REST API

For automation or remote management, the appliance exposes a local HTTPS API on **`https://127.0.0.1:8443`**. Every request needs the admin key.

**Get your API key** (printed on first boot):
```bash
KEY=$(sudo grep -vE '^#|^$' /etc/sentinel/initial-api-key.txt | tail -1)
```
**Every call uses this header:** `-H "Authorization: Bearer $KEY"` (and `-k`, because the cert is self‑signed).

### Health & status
```bash
curl -sk https://127.0.0.1:8443/api/v1/status  -H "Authorization: Bearer $KEY" | jq
curl -sk https://127.0.0.1:8443/api/v1/health  -H "Authorization: Bearer $KEY" | jq
curl -sk https://127.0.0.1:8443/api/v1/engines -H "Authorization: Bearer $KEY" | jq
curl -sk https://127.0.0.1:8443/api/v1/alerts  -H "Authorization: Bearer $KEY" | jq
```

### Scan a file (inline analysis pipeline)
```bash
curl -sk -X POST https://127.0.0.1:8443/api/v1/inline/submit -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' \
  -d '{"source":"DOWNLOAD","filename":"sample.bin","content_b64":"<base64-of-file>"}' | jq
```

### Block traffic by country (GeoBlocker — IPv4 **and** IPv6)
```bash
# update the GeoIP database, then block a country
curl -sk -X POST https://127.0.0.1:8443/api/v1/geo -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"action":"update-db"}'
curl -sk -X POST https://127.0.0.1:8443/api/v1/geo -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"action":"block","country":"CN"}'
# look up any IP
curl -sk "https://127.0.0.1:8443/api/v1/geo/lookup/8.8.8.8" -H "Authorization: Bearer $KEY" | jq
```

### Block an IP / scan the network / list devices
```bash
curl -sk -X POST https://127.0.0.1:8443/api/v1/block-ip -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"ip":"203.0.113.10","reason":"manual block"}'
curl -sk -X POST https://127.0.0.1:8443/api/v1/scan-devices -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"cidr":"192.168.1.0/24","deep_scan":true}'
curl -sk https://127.0.0.1:8443/api/v1/devices -H "Authorization: Bearer $KEY" | jq
```

### Full endpoint reference
| Area | Endpoint(s) |
|---|---|
| Status | `GET /status`, `GET /health`, `GET /engines` (+`POST` to toggle), `GET /alerts` |
| File analysis | `POST /inline/submit`, `GET /inline/decision/<id>`, `GET /inline/stats` |
| Downloads | `GET /downloads`, `GET/POST /downloads/policy`, `POST /downloads/release`, `POST /downloads/delete` |
| Geo blocking | `GET /geo`, `POST /geo`, `GET /geo/lookup/<ip>` |
| Network control | `POST /block-ip`, `POST /scan-devices`, `GET /device-scan-results`, `GET /devices`, `GET /devices/<ip>`, `POST /devices/telemetry` |
| DNS firewall | `GET /dns`, `POST /dns` |
| Rules | `GET /rules`, `POST /rules`, `DELETE /rules/<id>` |
| Segmentation | `GET /segmentation`, `POST /segmentation/evaluate` |
| Threat intel | `GET /recon`, `GET /recon/predictions`, `GET /honeypot`, `GET /vpn-tor/detections` |
| Vulnerabilities | `GET /vulnerabilities`, `POST /vulnerabilities/remediate` |
| AI | `GET /ai/status`, `GET /ai/agents`, `GET /ai/actions`, `POST /ai/command`, `POST /ai/actions/enabled`, `GET/POST /ai/key` |
| Knowledge base | `GET /knowledge-base` |

---

## 6. Licensing & activation

- **Out of the box the firewall runs** (unlocked) — no activation needed to use it.
- To lock it to this hardware (anti‑theft / commercial licensing):
  ```bash
  fingerprint        # shows this machine's unique fingerprint
  activate           # enter your license server + login code to obtain a license
  license            # confirm it's valid
  ```
- A copied image on different hardware computes a different fingerprint and **won't validate** — that's the theft protection.

---

## 7. Where things live

| Item | Location |
|---|---|
| Firewall program | `/opt/sentinel/sentinel` |
| Graphical console | `/opt/sentinel/sentinel-gui` |
| Activity log | `/var/log/sentinel/sentinel.log` |
| Config | `/etc/sentinel/sentinel.json` |
| AI key / env | `/etc/sentinel/sentinel.env` |
| API key (first boot) | `/etc/sentinel/initial-api-key.txt` |
| Quarantined files | `/var/lib/sentinel/quarantine/` |
| License | `/etc/sentinel/license.key` |

---

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `status` shows **stopped** | `restart`, then `logs 50` to see why |
| GUI won't open | Run `gui` at the **console** (not over SSH); ensure the VM display adapter is VMSVGA/VBoxVGA |
| AI features off | `key sk-ant-…` to set the Claude key, then `restart` |
| No threat signatures / old DB | `update` |
| Geo blocking shows `database_source: builtin-stub` | run the geo `update-db` (needs internet) |
| Forgot the new password | Boot to GRUB → `e` → add `init=/bin/bash` to the `linux` line → Ctrl‑X → `mount -o remount,rw / ; passwd sentinel` |
| VM disk error on boot (VirtualBox) | Storage controller → **Host I/O Cache ON**; keep the disk file off OneDrive/Downloads |

---

**Quick start, in one line:** log in → set a new password → `key sk-ant-…` → `net` → `monitor`. That's a fully running, AI‑assisted firewall.
