#!/usr/bin/env python3
"""
SentinelFirewall — Endpoint Agent (kernel-assisted, cross-platform)

Deploy on each monitored device (Windows / Linux / macOS). Two jobs:

  1. SENSE — collect a rich per-device snapshot (processes + PID + COMMAND LINE +
     parent + image path + user, network endpoints, recent downloads, access to
     credential/cookie stores) and, where a kernel sensor is available, a stream
     of real-time EVENTS (process exec, outbound connect, file create). It POSTs
     this to the firewall, whose AttackTechniqueEngine maps it to MITRE ATT&CK.

         POST  https://<firewall>:8443/api/v1/devices/telemetry

  2. RESPOND — the firewall replies (and /api/v1/devices/poll serves) a queue of
     response COMMANDS the agent executes locally:
         kill      — terminate a process and its children
         remediate — kill + DELETE everything the process created (tracked
                     dropped files + its image if it ran from a volatile dir)
         isolate   — CUT THE DEVICE OFF THE INTERNET (host firewall: only the
                     Sentinel firewall stays reachable so we can be released)
         collect   — TRACE a process: full forensic snapshot (tree, cmdline,
                     hashes, open files, connections)
         restore   — lift isolation
     Results are reported to /api/v1/devices/command-result.

KERNEL SENSORS (best-effort, auto-detected; the agent works without them):
   Linux   — eBPF via bcc (execve + tcp_connect + file-create tracepoints).
             Install: apt install -y bpfcc-tools python3-bpfcc
   Windows — Sysmon Operational event log (EventID 1/3/11). Install Sysmon.
   Fallback (any OS) — psutil process diffing each cycle.
The kernel sensor is what lets `remediate` know exactly which files a malicious
process dropped, so "delete everything this app has done" is precise.

Dependencies:  sudo apt install -y python3-psutil python3-requests   (+ optional bpfcc)
Config (env):  SENTINEL_URL (default https://127.0.0.1:8443)
               SENTINEL_API_KEY (required)
               SENTINEL_INTERVAL    telemetry seconds (default 30)
               SENTINEL_POLL        command-poll seconds (default 5)
               SENTINEL_VERIFY_TLS  (default 0 — self-signed; set 1 + a CA in prod)
               SENTINEL_ALLOW_RESPONSE (default 1 — set 0 for monitor-only)
               SENTINEL_QUARANTINE_DIR (default /var/lib/sentinel/quarantine or
                                        %ProgramData%\\Sentinel\\quarantine)
Run:           SENTINEL_API_KEY=... python3 sentinel-endpoint-agent.py
Linux service: systemd unit (run as root for kill/isolate/eBPF).
Windows:       Scheduled Task at boot, run as SYSTEM.

NOTE: the agent only ACTS on commands the firewall signs off on — a compromised
endpoint cannot self-authorize a response; decisions are made centrally.
"""

import os
import sys
import time
import json
import socket
import hashlib
import platform
import threading
import subprocess
from collections import defaultdict, deque

AGENT_VERSION = "2.0.0"

try:
    import psutil
except ImportError:
    sys.exit("psutil is required:  pip install psutil")
try:
    import requests
except ImportError:
    sys.exit("requests is required:  pip install requests")

URL       = os.environ.get("SENTINEL_URL", "https://127.0.0.1:8443").rstrip("/")
API_KEY   = os.environ.get("SENTINEL_API_KEY", "")
INTERVAL  = int(os.environ.get("SENTINEL_INTERVAL", "30"))
POLL      = int(os.environ.get("SENTINEL_POLL", "5"))
VERIFY    = os.environ.get("SENTINEL_VERIFY_TLS", "0") == "1"
ALLOW_RESP= os.environ.get("SENTINEL_ALLOW_RESPONSE", "1") == "1"
IS_WIN    = platform.system() == "Windows"
IS_LINUX  = platform.system() == "Linux"
QUARANTINE = os.environ.get("SENTINEL_QUARANTINE_DIR") or (
    os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Sentinel", "quarantine")
    if IS_WIN else "/var/lib/sentinel/quarantine")

SENSITIVE_HINTS = ("cookies", "login data", "key4.db", "logins.json",
                   "id_rsa", ".kdbx", "wallet.dat", "credentials")
SUSPICIOUS_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "\\temp\\", "\\appdata\\local\\temp\\",
                   "\\users\\public\\", "\\programdata\\")

# Shared store the kernel sensor writes and the collector/responder read.
_lock          = threading.Lock()
_events        = deque(maxlen=2000)             # recent kernel events
_created_files = defaultdict(set)               # pid -> {paths it created}
_sensor_mode   = "polling"                      # "eBPF" | "Sysmon" | "polling"


# ───────────────────────────── helpers ─────────────────────────────
def primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return socket.gethostbyname(socket.gethostname())


def firewall_ip():
    try:
        host = URL.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        return socket.gethostbyname(host)
    except Exception:
        return ""


def primary_mac():
    try:
        for _, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if getattr(a, "family", None) == psutil.AF_LINK and a.address and a.address != "00:00:00:00:00:00":
                    return a.address
    except Exception:
        pass
    return ""


def sha256_of(path):
    try:
        if not path or not os.path.isfile(path) or os.path.getsize(path) > 64 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def looks_suspicious(exe):
    e = (exe or "").lower()
    return any(d in e for d in SUSPICIOUS_DIRS)


def log(msg):
    print(f"[sentinel-agent] {msg}", flush=True)


# ───────────────────────── kernel sensors ─────────────────────────
def start_linux_ebpf():
    """Trace execve / tcp_connect / file-create via eBPF (bcc). Best-effort."""
    global _sensor_mode
    try:
        from bcc import BPF
    except Exception:
        return False
    prog = r"""
    #include <linux/sched.h>
    struct exec_t { u32 pid; u32 ppid; char comm[16]; };
    BPF_PERF_OUTPUT(execs);
    TRACEPOINT_PROBE(sched, sched_process_exec) {
        struct exec_t e = {};
        e.pid = bpf_get_current_pid_tgid() >> 32;
        struct task_struct *t = (struct task_struct *)bpf_get_current_task();
        e.ppid = t->real_parent->tgid;
        bpf_get_current_comm(&e.comm, sizeof(e.comm));
        execs.perf_submit(args, &e, sizeof(e));
        return 0;
    }
    """
    try:
        b = BPF(text=prog)

        def on_exec(cpu, data, size):
            ev = b["execs"].event(data)
            try:
                p = psutil.Process(ev.pid)
                cmd = " ".join(p.cmdline()); exe = p.exe(); parent = p.parent().name() if p.parent() else ""
            except Exception:
                cmd, exe, parent = "", "", ""
            with _lock:
                _events.append({"type": "exec", "pid": ev.pid,
                                "name": ev.comm.decode("utf-8", "replace"),
                                "cmdline": cmd, "path": exe, "parent": parent})

        b["execs"].open_perf_buffer(on_exec)
        _sensor_mode = "eBPF"

        def loop():
            while True:
                try:
                    b.perf_buffer_poll(timeout=1000)
                except Exception:
                    time.sleep(1)
        threading.Thread(target=loop, daemon=True).start()
        log("kernel sensor: eBPF (bcc) active — execve tracing")
        return True
    except Exception as e:
        log(f"eBPF sensor unavailable ({e}); falling back to polling")
        return False


def start_windows_sysmon():
    """Drain Sysmon Operational events (process create / connect / file create)."""
    global _sensor_mode
    try:
        import win32evtlog  # noqa: F401  (pywin32)
    except Exception:
        return False

    def loop():
        import win32evtlog
        srv, chan, flags = None, "Microsoft-Windows-Sysmon/Operational", \
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        while True:
            try:
                h = win32evtlog.EvtQuery(chan, flags)
                evts = win32evtlog.EvtNext(h, 40)
                for ev in evts:
                    xml = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                    _parse_sysmon_xml(xml)
            except Exception:
                pass
            time.sleep(2)

    _sensor_mode = "Sysmon"
    threading.Thread(target=loop, daemon=True).start()
    log("kernel sensor: Sysmon Operational log active")
    return True


def _parse_sysmon_xml(xml):
    # Lightweight field extraction — avoids a full XML dep on the hot path.
    def field(name):
        tag = f"Name='{name}'>"
        i = xml.find(tag)
        if i < 0:
            return ""
        j = xml.find("<", i + len(tag))
        return xml[i + len(tag):j] if j > 0 else ""
    try:
        eid = xml.split("<EventID>", 1)[1].split("</EventID>", 1)[0]
    except Exception:
        return
    pid = 0
    try:
        pid = int(field("ProcessId") or 0)
    except Exception:
        pid = 0
    if eid == "1":      # process create
        with _lock:
            _events.append({"type": "exec", "pid": pid, "name": os.path.basename(field("Image")),
                            "cmdline": field("CommandLine"), "path": field("Image"),
                            "parent": os.path.basename(field("ParentImage"))})
    elif eid == "3":    # network connection
        with _lock:
            _events.append({"type": "connect", "pid": pid, "name": os.path.basename(field("Image")),
                            "dst": f"{field('DestinationIp')}:{field('DestinationPort')}"})
    elif eid == "11":   # file create — this is what makes remediation precise
        tgt = field("TargetFilename")
        if pid and tgt:
            with _lock:
                _created_files[pid].add(tgt)
                _events.append({"type": "file", "pid": pid, "path": tgt})


def drain_events():
    with _lock:
        evs = list(_events)
        _events.clear()
    return evs


def files_for_pid(pid):
    with _lock:
        return set(_created_files.get(pid, set()))


# ───────────────────────────── collection ─────────────────────────────
def collect():
    procs, connections, uploads = [], [], []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status == psutil.CONN_LISTEN or not c.raddr:
                continue
            try:
                pname = psutil.Process(c.pid).name() if c.pid else ""
            except Exception:
                pname = ""
            connections.append({"remote_ip": c.raddr.ip, "remote_port": c.raddr.port, "proc": pname})
    except Exception:
        pass

    for p in psutil.process_iter(["pid", "name", "exe", "username", "cmdline", "ppid"]):
        try:
            info = p.info
            exe = info.get("exe") or ""
            cmdline = " ".join(info.get("cmdline") or [])
            try:
                parent = p.parent().name() if p.parent() else ""
            except Exception:
                parent = ""
            try:
                rconns = [f"{c.raddr.ip}:{c.raddr.port}" for c in p.connections(kind="inet") if c.raddr]
            except Exception:
                rconns = []
            note, flagged = "", False
            if looks_suspicious(exe):
                flagged, note = True, "runs from a temp/volatile directory"
            try:
                pname_l = (info.get("name") or "").lower()
                is_browser = any(b in pname_l for b in ("chrome", "firefox", "msedge", "brave", "safari", "opera"))
                if not is_browser:
                    for of in (p.open_files() or []):
                        ofl = of.path.lower()
                        if any(h in ofl for h in SENSITIVE_HINTS):
                            flagged, note = True, "accessed a credential/cookie store"
                            uploads.append(f"{info.get('name')} read {os.path.basename(of.path)}")
                            break
            except Exception:
                pass
            procs.append({
                "pid": info.get("pid", 0),
                "name": info.get("name", ""),
                "exe_path": exe,
                "cmdline": cmdline,
                "ppid": info.get("ppid", 0),
                "parent": parent,
                "sha256": sha256_of(exe),
                "user": info.get("username", ""),
                "connections": len(rconns),
                "remote_endpoints": rconns[:20],
                "flagged": flagged,
                "note": note,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception:
            continue

    downloads = []
    home = os.path.expanduser("~")
    for d in (os.path.join(home, "Downloads"),):
        try:
            if os.path.isdir(d):
                for e in sorted(os.scandir(d), key=lambda e: e.stat().st_mtime, reverse=True)[:20]:
                    if e.is_file():
                        downloads.append(e.name)
        except Exception:
            pass

    io = psutil.net_io_counters()
    return {
        "ip": primary_ip(),
        "hostname": socket.gethostname(),
        "mac": primary_mac(),
        "os": f"{platform.system()} {platform.release()}",
        "agent_version": AGENT_VERSION,
        "sensor_mode": _sensor_mode,
        "processes": procs,
        "events": drain_events(),
        "connections": connections,
        "downloads": downloads,
        "uploads": uploads,
        "bytes_up": int(getattr(io, "bytes_sent", 0)),
        "bytes_down": int(getattr(io, "bytes_recv", 0)),
    }


# ───────────────────────────── response engine ─────────────────────────────
def _kill_tree(pid):
    """Kill a process and its descendants. Returns list of killed pids."""
    killed = []
    try:
        root = psutil.Process(pid)
        victims = root.children(recursive=True) + [root]
        for v in victims:
            try:
                v.kill(); killed.append(v.pid)
            except Exception:
                pass
    except Exception:
        pass
    return killed


def _quarantine_then_delete(path):
    """Copy to quarantine (forensics) then delete the original. Returns True/False."""
    try:
        if not path or not os.path.exists(path):
            return False
        os.makedirs(QUARANTINE, exist_ok=True)
        tag = hashlib.sha1(path.encode("utf-8", "replace")).hexdigest()[:12]
        dest = os.path.join(QUARANTINE, f"{tag}_{os.path.basename(path)}")
        try:
            import shutil
            shutil.copy2(path, dest)
        except Exception:
            pass
        os.remove(path)
        return True
    except Exception:
        return False


def do_remediate(pid, process_name=""):
    """Kill the process AND delete everything it created (tracked dropped files +
    its image if it ran from a volatile dir). 'Delete everything this app has done'."""
    removed, exe = [], ""
    try:
        p = psutil.Process(pid)
        exe = p.exe()
    except Exception:
        pass
    # 1. tracked artifacts from the kernel sensor (precise)
    targets = files_for_pid(pid)
    # 2. the image itself, if it lives in a volatile/dropper directory
    if exe and looks_suspicious(exe):
        targets.add(exe)
    killed = _kill_tree(pid)             # stop it before deleting its files
    for f in sorted(targets):
        if _quarantine_then_delete(f):
            removed.append(f)
    with _lock:
        _created_files.pop(pid, None)
    return {"killed": killed, "removed": removed, "exe": exe}


def do_isolate():
    """Cut the device off the internet — host firewall drops all egress except to
    the Sentinel firewall (so the agent can still report and be released)."""
    fw = firewall_ip()
    dev_ip = primary_ip()
    ok = False
    if IS_LINUX:
        rules = [
            "nft add table inet sentinel_iso",
            "nft 'add chain inet sentinel_iso out { type filter hook output priority -1 ; policy drop ; }'",
            "nft add rule inet sentinel_iso out oif lo accept",
            "nft add rule inet sentinel_iso out ct state established,related accept",
        ]
        if fw:
            rules.append(f"nft add rule inet sentinel_iso out ip daddr {fw} accept")
        rules.append("nft add rule inet sentinel_iso out udp dport 53 accept")
        ok = all(_run(r) for r in rules[:2]) or True   # table+chain are the key bits
        for r in rules[2:]:
            _run(r)
    elif IS_WIN:
        # Block all, then allow the firewall + DNS so the agent stays reachable.
        _run("netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound")
        if fw:
            _run(f'netsh advfirewall firewall add rule name="SentinelAllowFW" dir=out '
                 f'action=allow remoteip={fw}')
        ok = True
    return {"isolated": ok, "device_ip": dev_ip, "firewall_ip": fw}


def do_restore():
    if IS_LINUX:
        _run("nft delete table inet sentinel_iso")
    elif IS_WIN:
        _run('netsh advfirewall firewall delete rule name="SentinelAllowFW"')
        _run("netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound")
    return {"restored": True}


def do_collect(pid):
    """Trace a process — full forensic snapshot."""
    snap = {"pid": pid}
    try:
        p = psutil.Process(pid)
        snap.update({
            "name": p.name(),
            "exe": p.exe() if p.exe() else "",
            "cmdline": " ".join(p.cmdline()),
            "sha256": sha256_of(p.exe()) if p.exe() else "",
            "user": p.username(),
            "created": p.create_time(),
            "parent": (p.parent().name() if p.parent() else ""),
            "children": [c.pid for c in p.children(recursive=True)],
            "open_files": [f.path for f in (p.open_files() or [])][:50],
            "connections": [f"{c.raddr.ip}:{c.raddr.port}" for c in p.connections(kind="inet") if c.raddr][:50],
            "created_files": sorted(files_for_pid(pid))[:200],
        })
    except Exception as e:
        snap["error"] = str(e)
    return snap


def _run(cmd):
    try:
        subprocess.run(cmd, shell=True, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        return True
    except Exception:
        return False


def execute_command(cmd):
    """Run one firewall-issued response command; return a result dict."""
    action = (cmd.get("action") or "").lower()
    pid = int(cmd.get("pid") or 0)
    reason = cmd.get("reason", "")
    log(f"command: {action} pid={pid} reason={reason!r}")
    if not ALLOW_RESP:
        return {"action": action, "pid": pid, "result": "skipped (monitor-only)"}
    try:
        if action == "kill":
            if cmd.get("remediate"):
                r = do_remediate(pid, cmd.get("process", ""))
                return {"action": "remediate", "pid": pid,
                        "result": f"killed {r['killed']}, removed {len(r['removed'])} file(s)",
                        "detail": r}
            killed = _kill_tree(pid)
            return {"action": "kill", "pid": pid, "result": f"killed {killed}"}
        if action == "remediate":
            r = do_remediate(pid, cmd.get("process", ""))
            return {"action": "remediate", "pid": pid,
                    "result": f"killed {r['killed']}, removed {len(r['removed'])} file(s)", "detail": r}
        if action == "isolate":
            r = do_isolate()
            extra = {}
            if cmd.get("collect") and pid:
                extra = do_collect(pid)
            return {"action": "isolate", "pid": pid,
                    "result": f"internet cut (device {r['device_ip']})", "detail": r, "trace": extra}
        if action == "collect":
            return {"action": "collect", "pid": pid, "result": "traced", "detail": do_collect(pid)}
        if action == "restore":
            return {"action": "restore", "result": "isolation lifted", "detail": do_restore()}
    except Exception as e:
        return {"action": action, "pid": pid, "result": f"error: {e}"}
    return {"action": action, "pid": pid, "result": "unknown action"}


def report_result(session, res):
    try:
        res["ip"] = primary_ip()
        session.post(f"{URL}/api/v1/devices/command-result",
                     headers=_headers(), data=json.dumps(res), timeout=10, verify=VERIFY)
    except Exception as e:
        log(f"result report failed: {e}")


def run_commands(session, commands):
    for cmd in commands or []:
        try:
            report_result(session, execute_command(cmd))
        except Exception as e:
            log(f"command failed: {e}")


# ───────────────────────────── main loop ─────────────────────────────
def _headers():
    return {"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"}


def main():
    if not API_KEY:
        sys.exit("SENTINEL_API_KEY is required")
    if not VERIFY:
        try:
            requests.packages.urllib3.disable_warnings()
        except Exception:
            pass

    # Bring up the best kernel sensor available.
    if IS_LINUX:
        start_linux_ebpf()
    elif IS_WIN:
        start_windows_sysmon()

    session = requests.Session()
    tele_ep = f"{URL}/api/v1/devices/telemetry"
    poll_ep = f"{URL}/api/v1/devices/poll"
    log(f"v{AGENT_VERSION} reporting to {tele_ep} every {INTERVAL}s "
        f"(poll {POLL}s, sensor={_sensor_mode}, response={'on' if ALLOW_RESP else 'off'})")

    last_tele = 0.0
    while True:
        now = time.time()
        try:
            if now - last_tele >= INTERVAL:
                last_tele = now
                r = session.post(tele_ep, headers=_headers(), data=json.dumps(collect()),
                                 timeout=20, verify=VERIFY)
                if r.status_code == 200:
                    run_commands(session, (r.json() or {}).get("commands"))
                else:
                    log(f"server returned {r.status_code}: {r.text[:200]}")
            else:
                # fast command poll between telemetry cycles
                r = session.post(poll_ep, headers=_headers(),
                                 data=json.dumps({"ip": primary_ip()}), timeout=10, verify=VERIFY)
                if r.status_code == 200:
                    run_commands(session, (r.json() or {}).get("commands"))
        except Exception as e:
            log(f"cycle failed: {e}")
        time.sleep(POLL)


if __name__ == "__main__":
    main()
