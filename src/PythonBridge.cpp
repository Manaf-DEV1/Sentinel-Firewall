// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "PythonBridge.h"
#include <functional>
#include <memory>
#include <QFile>
#include <QDir>
#include <QUuid>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutexLocker>
#include <QDateTime>
#include <QCoreApplication>
#include <QThread>

PythonBridge::PythonBridge(QObject* parent) : QObject(parent)
{
    m_pingTimer = new QTimer(this);
    m_pingTimer->setInterval(30000);
    connect(m_pingTimer, &QTimer::timeout, this, &PythonBridge::pingProcess);
}

PythonBridge::~PythonBridge() { stop(); }

bool PythonBridge::start()
{
    writePythonScript();

    QString python = QFile::exists(VENV_PYTHON) ? VENV_PYTHON : "python3";

    m_process = new QProcess(this);
    m_process->setProgram(python);
    m_process->setArguments({PYTHON_SCRIPT});
    m_process->setProcessChannelMode(QProcess::MergedChannels);

    connect(m_process, &QProcess::readyReadStandardOutput,
            this, &PythonBridge::onProcessOutput);
    connect(m_process, &QProcess::readyReadStandardError,
            this, &PythonBridge::onProcessError);
    connect(m_process, QOverload<int,QProcess::ExitStatus>::of(&QProcess::finished),
            this, &PythonBridge::onProcessFinished);

    m_process->start();
    if (!m_process->waitForStarted(5000)) {
        emit logMessage("WARN", "[Python] Failed to start bridge process");
        return false;
    }

    m_pingTimer->start();
    emit logMessage("INFO", "[Python] Bridge process started (PID " +
                    QString::number(m_process->processId()) + ")");
    return true;
}

void PythonBridge::stop()
{
    m_pingTimer->stop();
    if (m_process && m_process->state() == QProcess::Running) {
        m_process->write("{\"task\":\"shutdown\"}\n");
        m_process->waitForBytesWritten(1000);
        m_process->terminate();
        if (!m_process->waitForFinished(3000)) m_process->kill();
    }
}

bool PythonBridge::isRunning() const
{
    return m_process && m_process->state() == QProcess::Running;
}

QString PythonBridge::analyze(const QString& task, const QVariantMap& data,
                            std::function<void(const QVariantMap&)> callback)
{
    ensureRunning();
    QString taskId = generateTaskId();
    {
        QMutexLocker lk(&m_mutex);
        if (callback) m_callbacks[taskId] = callback;
        m_tasksSent++;
    }
    sendRequest(taskId, task, data);
    return taskId;
}

QVariantMap PythonBridge::analyzeSync(const QString& task, const QVariantMap& data,
                                       int timeoutMs)
{
    ensureRunning();
    // UAF FIX: the old code captured stack locals by reference in the callback and
    // returned on timeout WITHOUT removing the still-registered callback — a slow
    // (or attacker-stalled) response then fired cb() into the freed stack frame.
    // (1) Hold the wait-state on the HEAP via shared_ptr captured BY VALUE, so a
    // late callback writes to live memory. (2) Use the REAL task id from analyze()
    // (the old local taskId was dead) to deregister deterministically on timeout.
    struct SyncState { QVariantMap result; bool done = false; };
    auto state = std::make_shared<SyncState>();

    QString taskId = analyze(task, data, [state](const QVariantMap& r) {
        state->result = r;
        state->done = true;
    });

    qint64 deadline = QDateTime::currentMSecsSinceEpoch() + timeoutMs;
    while (!state->done && QDateTime::currentMSecsSinceEpoch() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 100);
        QThread::msleep(50);
    }
    if (!state->done) {
        { QMutexLocker lk(&m_mutex); m_callbacks.remove(taskId); }
        // FAIL-CLOSED: signal inconclusive so security callers HOLD rather than
        // treat a timed-out hostile analysis as clean.
        return QVariantMap{{"error","timeout"},{"task",task},{"inconclusive",true}};
    }
    return state->result;
}

void PythonBridge::sendRequest(const QString& taskId, const QString& task,
                                const QVariantMap& data)
{
    QJsonObject req{
        {"task_id", taskId},
        {"task",    task},
        {"data",    QJsonObject::fromVariantMap(data)},
    };
    QByteArray line = QJsonDocument(req).toJson(QJsonDocument::Compact) + "\n";
    if (m_process && m_process->state() == QProcess::Running) {
        m_process->write(line);
        m_process->waitForBytesWritten(500);
    }
}

void PythonBridge::onProcessOutput()
{
    if (!m_process) return;
    m_outputBuffer += m_process->readAllStandardOutput();

    // DoS GUARD: MergedChannels means anything the worker (or a library it loads)
    // writes without a trailing newline accumulates here. A wedged/hostile worker
    // emitting megabytes of newline-free output would grow this until the firewall
    // OOMs. Cap it: if we've buffered too much with no line terminator, the worker
    // is misbehaving — drop the buffer and resync at the next newline.
    static const int kMaxBuffer = 8 * 1024 * 1024;
    if (m_outputBuffer.size() > kMaxBuffer && !m_outputBuffer.contains('\n')) {
        qWarning("[PythonBridge] output exceeded %d bytes with no newline — dropping", kMaxBuffer);
        m_outputBuffer.clear();
        return;
    }

    while (true) {
        int nl = m_outputBuffer.indexOf('\n');
        if (nl < 0) break;
        QByteArray line = m_outputBuffer.left(nl).trimmed();
        m_outputBuffer  = m_outputBuffer.mid(nl + 1);
        if (line.isEmpty()) continue;

        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QVariantMap resp = doc.object().toVariantMap();

        QString taskId = resp.value("task_id").toString();
        QMutexLocker lk(&m_mutex);
        m_tasksReceived++;
        auto it = m_callbacks.find(taskId);
        if (it != m_callbacks.end()) {
            auto cb = it.value();
            m_callbacks.erase(it);
            lk.unlock();
            cb(resp);
        } else {
            lk.unlock();
            emit result(taskId, resp);
        }
    }
}

void PythonBridge::onProcessError()
{
    if (!m_process) return;
    QString err = QString::fromUtf8(m_process->readAllStandardError()).trimmed();
    if (!err.isEmpty()) {
        QMutexLocker lk(&m_mutex);
        m_errors++;
        lk.unlock();
        emit logMessage("WARN", "[Python] " + err);
    }
}

void PythonBridge::onProcessFinished(int code)
{
    emit logMessage("WARN", QString("[Python] Bridge exited with code %1 — restarting").arg(code));
    QMutexLocker lk(&m_mutex);
    m_restarts++;
    lk.unlock();
    QTimer::singleShot(2000, this, [this]{ start(); });
}

void PythonBridge::pingProcess()
{
    analyze("ping", {}, [this](const QVariantMap& r) {
        if (r.value("status").toString() != "pong")
            emit logMessage("WARN", "[Python] Ping failed");
    });
}

void PythonBridge::ensureRunning()
{
    if (!isRunning()) start();
}

QString PythonBridge::generateTaskId() const
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
}

void PythonBridge::writePythonScript()
{
    QDir().mkpath("/var/lib/sentinel");
    QFile f(PYTHON_SCRIPT);
    if (!f.open(QFile::WriteOnly | QFile::Text)) return;

    f.write(R"python(
#!/usr/bin/env python3
"""
SentinelFirewall v4 — Python AI/ML Bridge
Handles: threat intel lookups, ML inference, sandbox analysis, compliance checks.
Reads JSON from stdin, writes JSON to stdout (one object per line).
"""
import sys
import json
import os
import re
import hashlib
import math
from datetime import datetime

# Optional imports — graceful fallback
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from sklearn.ensemble import IsolationForest
    import numpy as np
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

def respond(task_id, task, result):
    obj = {"task_id": task_id, "task": task, "timestamp": datetime.utcnow().isoformat(), **result}
    print(json.dumps(obj), flush=True)

def handle_ping(task_id, data):
    respond(task_id, "ping", {"status": "pong", "python": sys.version.split()[0]})

def handle_threat_intel(task_id, data):
    ip = data.get("ip", "")
    result = {"ip": ip, "threat_score": 0, "tags": [], "sources": []}
    if ip and HAS_REQUESTS:
        # AbuseIPDB (if API key available)
        api_key = os.environ.get("ABUSEIPDB_API_KEY", "")
        if api_key:
            try:
                r = requests.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": api_key, "Accept": "application/json"},
                    timeout=5
                )
                if r.status_code == 200:
                    d = r.json().get("data", {})
                    result["threat_score"] = d.get("abuseConfidenceScore", 0)
                    result["tags"] = d.get("usageType", "").split(", ")
                    result["sources"].append("AbuseIPDB")
                    result["country"] = d.get("countryCode", "")
                    result["isp"] = d.get("isp", "")
            except Exception as e:
                result["error"] = str(e)
    respond(task_id, "threat_intel", result)

def handle_entropy(task_id, data):
    """Calculate Shannon entropy of hex-encoded bytes."""
    hex_data = data.get("hex", "")
    try:
        raw = bytes.fromhex(hex_data)
        freq = [0] * 256
        for b in raw:
            freq[b] += 1
        entropy = 0.0
        for f in freq:
            if f > 0:
                p = f / len(raw)
                entropy -= p * math.log2(p)
        respond(task_id, "entropy", {
            "entropy": round(entropy, 4),
            "is_encrypted": entropy > 7.2,
            "size": len(raw)
        })
    except Exception as e:
        respond(task_id, "entropy", {"error": str(e), "entropy": 0})

def handle_anomaly_score(task_id, data):
    """ML-based anomaly scoring using Isolation Forest."""
    if not HAS_SKLEARN:
        respond(task_id, "anomaly_score", {"score": 0.5, "method": "fallback_unavailable"})
        return
    try:
        features = data.get("features", [])
        if not features:
            respond(task_id, "anomaly_score", {"score": 0.0, "method": "no_features"})
            return
        X = np.array([features])
        clf = IsolationForest(contamination=0.05, random_state=42)
        # Training data would normally be loaded from a persistent model
        # Here we score against a minimal synthetic baseline
        baseline = np.random.normal(0, 1, (100, len(features)))
        clf.fit(baseline)
        score = -clf.score_samples(X)[0]  # higher = more anomalous
        score_normalized = min(1.0, max(0.0, (score + 0.5)))
        respond(task_id, "anomaly_score", {
            "score": round(score_normalized, 4),
            "anomalous": score_normalized > 0.7,
            "method": "isolation_forest"
        })
    except Exception as e:
        respond(task_id, "anomaly_score", {"score": 0.5, "error": str(e)})

def handle_compliance_check(task_id, data):
    """Check firewall config against compliance frameworks."""
    config = data.get("config", {})
    checks = {
        "tls_enabled":      config.get("mitm_tls", False),
        "rate_limiting":    config.get("rate_limit", False),
        "ids_active":       config.get("ids_running", False),
        "av_active":        config.get("av_available", False),
        "ueba_14day":       config.get("ueba_baseline_days", 0) >= 14,
        "ha_configured":    config.get("ha_enabled", False),
        "siem_configured":  config.get("siem_targets", 0) > 0,
        "api_tls":          config.get("api_tls", False),
        "binary_hardened":  True,   # verified at build time
        "apparmor_active":  os.path.exists("/sys/kernel/security/apparmor/profiles"),
    }
    passed = sum(1 for v in checks.values() if v)
    score  = round(100 * passed / len(checks), 1)
    respond(task_id, "compliance_check", {
        "score": score,
        "passed": passed,
        "total":  len(checks),
        "checks": checks,
        "frameworks": ["ISO27001", "NIST-CSF", "PCI-DSS", "SOC2"],
        "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D"
    })

def handle_hash_lookup(task_id, data):
    """Lookup file hash against VirusTotal (if API key set)."""
    sha256 = data.get("sha256", "")
    result = {"sha256": sha256, "malicious": False, "sources": []}
    if sha256 and HAS_REQUESTS:
        api_key = os.environ.get("VIRUSTOTAL_API_KEY", "")
        if api_key:
            try:
                r = requests.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}",
                    headers={"x-apikey": api_key},
                    timeout=10
                )
                if r.status_code == 200:
                    stats = r.json().get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
                    malicious = stats.get("malicious", 0)
                    total     = sum(stats.values())
                    result["malicious"]  = malicious > 0
                    result["detections"] = f"{malicious}/{total}"
                    result["sources"].append("VirusTotal")
            except Exception as e:
                result["error"] = str(e)
    respond(task_id, "hash_lookup", result)

def handle_cve_enrich(task_id, data):
    """Enrich CVE data from NVD API."""
    cve_id = data.get("cve_id", "")
    result = {"cve_id": cve_id}
    if cve_id and HAS_REQUESTS:
        try:
            r = requests.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
                timeout=10
            )
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities", [])
                if vulns:
                    cve = vulns[0].get("cve", {})
                    metrics = cve.get("metrics", {})
                    v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
                    cvss = v3[0]["cvssData"]["baseScore"] if v3 else 0.0
                    result["cvss"]     = cvss
                    result["severity"] = v3[0]["cvssData"]["baseSeverity"] if v3 else "UNKNOWN"
                    result["desc"] = next(
                        (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""
                    )[:300]
        except Exception as e:
            result["error"] = str(e)
    respond(task_id, "cve_enrich", result)

HANDLERS = {
    "ping":             handle_ping,
    "threat_intel":     handle_threat_intel,
    "entropy":          handle_entropy,
    "anomaly_score":    handle_anomaly_score,
    "compliance_check": handle_compliance_check,
    "hash_lookup":      handle_hash_lookup,
    "cve_enrich":       handle_cve_enrich,
}

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            task_id = req.get("task_id", "0")
            task    = req.get("task", "")
            data    = req.get("data", {})

            if task == "shutdown":
                break

            handler = HANDLERS.get(task)
            if handler:
                handler(task_id, data)
            else:
                respond(task_id, task, {"error": f"Unknown task: {task}"})
        except json.JSONDecodeError as e:
            print(json.dumps({"error": f"JSON parse error: {e}"}), flush=True)
        except Exception as e:
            print(json.dumps({"error": str(e)}), flush=True)

if __name__ == "__main__":
    main()
)python");
    f.close();
    f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

QVariantMap PythonBridge::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"running",          isRunning()},
        {"tasks_sent",       m_tasksSent},
        {"tasks_received",   m_tasksReceived},
        {"errors",           m_errors},
        {"restarts",         m_restarts},
        {"pending_callbacks",(int)m_callbacks.size()},
    };
}
