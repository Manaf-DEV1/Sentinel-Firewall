# ============================================================================
#  SentinelFirewall v4
#  Created by: Manaf AL-Dulaimi
#  © 2026 Manaf AL-Dulaimi. All rights reserved.
# ============================================================================

"""
sentinel_main.py — Python Orchestrator (Subprocess Mode)
=========================================================
This script is launched BY the C++ FirewallEngine via PythonBridge.
It runs all Python security modules and communicates with C++ via stdin/stdout JSON.
Protocol:
  C++ → Python:  {"cmd":"BLOCK_IP","arg":"1.2.3.4"}\n
  Python → C++:  {"type":"SCAN_RESULT","data":{...}}\n
Modules managed here:
  - network_scanner  (psutil-based connection scanner)
  - ai_monitor       (Isolation Forest anomaly detection)
  - fuse_engine      (OS firewall blocking)
  - threat_intel     (GeoIP, Tor, AbuseIPDB)
  - ddos_guard       (multi-vector DDoS detection)
  - advanced_av      (YARA, entropy, PE analysis)
  - advanced_modules (eBPF loader, DNS sinkhole, CDR, geofence, honeytokens,
                      memory forensics, MITRE ATT&CK, SBOM)
  - identity_engine  (LDAP/AD/Okta zero-trust)
  - sandbox_engine   (file detonation + VirusTotal)
  - compliance_engine(GDPR/HIPAA/SOC2/PCI-DSS reports)
  - reporter         (email + Slack + ISP abuse)
"""
import sys
import os
import json
import time
import threading
import select
from datetime import datetime
from collections import deque
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
def try_import(name, classname):
    try:
        mod = __import__(name)
        return getattr(mod, classname)
    except ImportError as e:
        print(json.dumps({"type":"LOG","level":"WARN",
              "msg":f"Module {name} not available: {e}"}), flush=True)
        return None
NetworkScanner   = try_import("network_scanner",  "NetworkScanner")
AIMonitor        = try_import("ai_monitor",        "AIMonitor")
FuseEngine       = try_import("fuse_engine",       "FuseEngine")
Reporter         = try_import("reporter",          "Reporter")
ThreatIntel      = try_import("threat_intel",      "ThreatIntelEngine")
DDoSGuard        = try_import("ddos_guard",        "DDoSGuard")
AdvancedAV       = try_import("advanced_av",       "AdvancedAV")
IdentityEngine   = try_import("identity_engine",   "IdentityEngine")
SandboxEngine    = try_import("sandbox_engine",    "SandboxEngine")
ComplianceEngine = try_import("compliance_engine", "ComplianceEngine")
try:
    from advanced_modules import (
        EBPFLoader, DNSSinkhole, CDREngine, GeofenceEngine,
        HoneyTokenSystem, MemoryForensics, MITREMapper,
        analyze_payload_entropy, SBOMAnalyzer
    )
    HAS_ADVANCED = True
except ImportError as e:
    HAS_ADVANCED = False
    print(json.dumps({"type":"LOG","level":"WARN","msg":f"Advanced modules: {e}"}), flush=True)
RISK_THRESHOLD = 65
SCAN_INTERVAL  = 4
BASELINE_SECS  = 60
STATE_FILE     = os.environ.get("SENTINEL_DATA","firewall_data") + "/fw_state.json"
DRY_RUN        = "--dry-run" in sys.argv
PERMANENT_WHITELIST = {"127.0.0.1", "::1", "0.0.0.0"}
events      = deque(maxlen=500)
geo_points  = []
running     = True
def log(level, msg):
    print(json.dumps({"type":"LOG","level":level,"msg":msg}), flush=True)
def send(data: dict):
    """Send structured data to C++ parent."""
    print(json.dumps(data, default=str), flush=True)
def cmd_listener(fuse, identity, sandbox, intel, av, dns_sinkhole, geofence):
    global running
    while running:
        try:
            if select.select([sys.stdin], [], [], 1.0)[0]:
                line = sys.stdin.readline().strip()
                if not line:
                    continue
                try:
                    cmd = json.loads(line)
                except json.JSONDecodeError:
                    continue
                verb = cmd.get("cmd","")
                arg  = cmd.get("arg","")
                if   verb == "QUIT":
                    running = False
                elif verb == "BLOCK_IP" and fuse:
                    fuse._add_to_blacklist(arg, {"risk_score": 100})
                    if not DRY_RUN:
                        fuse._block_ip_firewall(arg)
                    log("INFO", f"Blocked {arg}")
                elif verb == "UNBLOCK_IP" and fuse:
                    fuse.unblock_ip(arg)
                    log("INFO", f"Unblocked {arg}")
                elif verb == "WHITELIST_IP":
                    PERMANENT_WHITELIST.add(arg)
                    log("INFO", f"Whitelisted {arg}")
                elif verb == "FLUSH_BLACKLIST" and fuse:
                    for ip in list(fuse.blacklist.keys()):
                        fuse.unblock_ip(ip)
                    log("INFO", "Blacklist flushed")
                elif verb == "ASSIGN_DEPT" and identity:
                    parts = arg.split("|")
                    if len(parts) == 2:
                        identity.register_session(parts[1], parts[0], "c++_bridge")
                elif verb == "CREATE_DEPT" and identity:
                    try:
                        d = json.loads(arg)
                        identity.groups[d["name"]] = {
                            "description":  d["name"],
                            "allowed_apps": d.get("allow_apps",[]),
                            "denied_apps":  d.get("deny_apps",[]),
                            "allowed_ports":d.get("ports",[80,443]),
                        }
                        log("INFO", f"Created department {d['name']}")
                    except Exception as e:
                        log("WARN", f"CREATE_DEPT failed: {e}")
                elif verb == "DELETE_DEPT" and identity:
                    identity.groups.pop(arg, None)
                elif verb == "GET_SCAN_JSON":
                    if os.path.exists(STATE_FILE):
                        with open(STATE_FILE) as f:
                            sys.stdout.write(f.read().replace("\n","") + "\n")
                            sys.stdout.flush()
                elif verb == "GET_DEPTS" and identity:
                    send(identity.get_group_policies())
                elif verb == "REPORT_ABUSE" and intel:
                    profile  = intel.analyze(arg)
                    incident = {"type":"Manual report","risk_score":100,
                                "time":datetime.utcnow().isoformat()}
                    intel.generate_abuse_report(arg, incident, profile)
                    log("INFO", f"Abuse report filed for {arg}")
                elif verb == "SANDBOX_FILE" and sandbox:
                    result = sandbox.analyze(arg, async_mode=True)
                    send({"type":"SANDBOX_RESULT","data":result})
                elif verb == "VT_SCAN" and sandbox:
                    result = sandbox._virustotal_lookup(arg)
                    send({"type":"VT_RESULT","data":result})
                elif verb == "ADD_DNS_BLOCK" and dns_sinkhole:
                    dns_sinkhole.add_domain(arg)
                    log("INFO", f"DNS sinkholed: {arg}")
                elif verb == "CDR_FILE":
                    from advanced_modules import CDREngine
                    cdr = CDREngine()
                    result = cdr.disarm(arg)
                    send({"type":"CDR_RESULT","data":result})
                elif verb == "UPDATE_CONFIG":
                    try:
                        cfg = json.loads(arg)
                        if "vt_key" in cfg and av:
                            av.vt_key = cfg["vt_key"]
                        log("INFO", "Config updated from C++ settings")
                    except Exception:
                        pass
        except Exception as e:
            log("WARN", f"cmd_listener error: {e}")
def main():
    global running
    log("INFO", f"Python orchestrator starting (dry_run={DRY_RUN})")
    os.makedirs("firewall_data", exist_ok=True)
    os.makedirs("snapshots",     exist_ok=True)
    os.makedirs("reports",       exist_ok=True)
    scanner  = NetworkScanner() if NetworkScanner else None
    monitor  = AIMonitor()      if AIMonitor      else None
    fuse     = FuseEngine(dry_run=DRY_RUN) if FuseEngine else None
    reporter = Reporter()       if Reporter       else None
    intel    = ThreatIntel()    if ThreatIntel    else None
    ddos     = DDoSGuard()      if DDoSGuard      else None
    av       = AdvancedAV()     if AdvancedAV     else None
    identity = IdentityEngine() if IdentityEngine else None
    sandbox  = SandboxEngine()  if SandboxEngine  else None
    compliance = ComplianceEngine() if ComplianceEngine else None
    dns_sinkhole = None
    geofence     = None
    honeytokens  = None
    mem_forensics = None
    mitre_mapper = None
    if HAS_ADVANCED:
        try:
            dns_sinkhole  = DNSSinkhole(); dns_sinkhole.start()
            geofence      = GeofenceEngine(intel_engine=intel)
            honeytokens   = HoneyTokenSystem()
            mem_forensics = MemoryForensics()
            mitre_mapper  = MITREMapper()
            log("INFO", "Advanced modules started (DNS sinkhole, geofence, honeytokens, memory forensics)")
        except Exception as e:
            log("WARN", f"Advanced module init failed: {e}")
    if monitor and scanner:
        log("INFO", f"AI baseline collection ({BASELINE_SECS}s)…")
        monitor.collect_real_baseline(scanner,
                                      duration_seconds=BASELINE_SECS,
                                      interval=3)
        monitor.train()
        log("INFO", "AI model trained — ARMED")
    if fuse:
        for ip in list(fuse.blacklist.keys()):
            fuse.blocked_ips.add(ip)
    if av:
        try:
            av.post_shutdown_scan()
        except Exception as e:
            log("WARN", f"Post-shutdown scan error: {e}")
    t = threading.Thread(
        target=cmd_listener,
        args=(fuse, identity, sandbox, intel, av, dns_sinkhole, geofence),
        daemon=True
    )
    t.start()
    log("INFO", "Command listener ready")
    last_av_scan     = time.time()
    last_mem_scan    = time.time()
    last_compliance  = time.time()
    scan_count       = 0
    while running:
        loop_start = time.time()
        ts = datetime.utcnow().strftime("%H:%M:%S")
        try:
            if scanner:
                scan = scanner.full_scan()
                scanner.flag_suspicious(scan)
                scan_count += 1
                if ddos:
                    ddos_result = ddos.analyze(scan.get("active_connections",[]))
                    if ddos_result.get("is_under_attack"):
                        for atk in ddos_result.get("attacks",[]):
                            send({"type":"DDOS_ALERT","data":atk})
                threats = []
                if monitor:
                    scored = monitor.score_scan(scan, scanner)
                    for result in scored:
                        ip    = result["ip"]
                        score = result["risk_score"]
                        if ip in PERMANENT_WHITELIST:
                            continue
                        if fuse and fuse.is_blacklisted(ip):
                            continue
                        if identity:
                            id_chk = identity.check_access(ip, "unknown")
                            if not id_chk["allowed"]:
                                if fuse:
                                    fuse._add_to_blacklist(ip, {"risk_score":80})
                                    if not DRY_RUN:
                                        fuse._block_ip_firewall(ip)
                                send({"type":"IDENTITY_BLOCK","ip":ip,
                                      "reason":id_chk["reason"]})
                                continue
                        if geofence:
                            geo_chk = geofence.check(ip, 0)
                            if not geo_chk["allowed"]:
                                if fuse and not DRY_RUN:
                                    fuse._block_ip_firewall(ip)
                                send({"type":"GEOFENCE_BLOCK","ip":ip,
                                      "reason":geo_chk["reason"]})
                                continue
                        if result["is_threat"]:
                            profile = None
                            if intel:
                                try:
                                    profile = intel.analyze(ip)
                                    if profile.get("lat") and profile.get("lng"):
                                        geo_points.append({
                                            "ip":ip,"lat":profile["lat"],
                                            "lng":profile["lng"],
                                            "city":profile.get("city","?"),
                                            "country":profile.get("country","?"),
                                            "isp":profile.get("isp","?"),
                                            "risk":score,"count":1,
                                            "is_tor":profile.get("is_tor",False)
                                        })
                                except Exception:
                                    pass
                            if fuse:
                                fuse_result = fuse.trip(ip, result, scan)
                            if reporter and fuse:
                                reporter.report(ip, result, fuse_result, scan)
                            if intel and profile:
                                try:
                                    intel.generate_abuse_report(ip, {
                                        "type":"Automated threat detection",
                                        "risk_score":score,
                                        "time":datetime.utcnow().isoformat()
                                    }, profile)
                                except Exception:
                                    pass
                            mitre_tag = {}
                            if mitre_mapper:
                                mitre_tag = mitre_mapper.map_event(
                                    "AI_THREAT", {"detail":result.get("trend","")})
                            ev = {
                                "type":"AI_THREAT","ip":ip,"score":score,
                                "detail":f"score={score} trend={result.get('trend','?')}",
                                "mitre":mitre_tag,
                                "geo": profile if profile else {}
                            }
                            events.appendleft(ev)
                            threats.append(ev)
                            send({"type":"THREAT","data":ev})
                av_summary = av.get_summary() if av else {}
                state = {
                    "phase":          "ARMED",
                    "last_updated":   datetime.utcnow().isoformat(),
                    "total_scans":    scan_count,
                    "total_blocked":  fuse.blocked_count if fuse else 0,
                    "fuse_status":    fuse.status() if fuse else {},
                    "active_connections": scan.get("active_connections",[])[:80],
                    "open_ports":     scan.get("open_ports",[]),
                    "logged_in_users":scan.get("logged_in_users",[]),
                    "recent_events":  list(events)[:100],
                    "geo_points":     geo_points[-200:],
                    "av_summary":     av_summary,
                    "ddos_status":    ddos.get_status() if ddos else {},
                    "identity_groups":identity.get_group_policies() if identity else {},
                    "identity_sessions": identity.get_active_sessions() if identity else [],
                    "dns_sinkhole":   dns_sinkhole.get_status() if dns_sinkhole else {},
                    "threats":        threats,
                    "pkts_seen":      1,
                }
                with open(STATE_FILE, "w") as f:
                    json.dump(state, f, default=str)
            if av and (time.time() - last_av_scan >= 120):
                av_threats = av.scan_all_processes()
                last_av_scan = time.time()
                for t2 in av_threats:
                    send({"type":"AV_THREAT","data":t2})
            if mem_forensics and (time.time() - last_mem_scan >= 300):
                findings = mem_forensics.scan_processes()
                last_mem_scan = time.time()
                for f2 in findings:
                    if f2.get("severity",0) >= 7:
                        send({"type":"MEM_THREAT","data":f2})
        except KeyboardInterrupt:
            running = False
            break
        except Exception as e:
            log("WARN", f"Scan loop error: {e}")
        elapsed = time.time() - loop_start
        sleep_t = max(0, SCAN_INTERVAL - elapsed)
        time.sleep(sleep_t)
    log("INFO", "Python orchestrator shutting down")
    if av:
        av._save_ts()
    if dns_sinkhole:
        dns_sinkhole.stop()
if __name__ == "__main__":
    main()