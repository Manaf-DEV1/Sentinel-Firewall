// ============================================================================
//  SentinelFirewall
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  DeviceMonitor — per-device endpoint visibility + behavioural anomaly layer.
//
//  This is the aggregation/analysis layer the fleet needs: it holds one record
//  per monitored device (running processes + PIDs, established connections,
//  files/cookies up- and down-loaded, bytes transferred) and continuously scores
//  each device for abnormal behaviour. Telemetry arrives two ways:
//
//    1. From a HOST AGENT on each device (agents/sentinel-endpoint-agent.py),
//       which POSTs a process/connection/transfer snapshot to
//       POST /api/v1/devices/telemetry — this gives per-PID / per-app /
//       per-cookie visibility you can ONLY get on the device itself.
//    2. From the FIREWALL's own network view (observeConnection) — which device
//       IP talked to which remote endpoint — so even un-agented devices get
//       connection-level monitoring.
//
//  When a device crosses the risk threshold (e.g. an app contacting a
//  non-allowlisted destination, exfil-sized uploads, a process the agent flagged
//  as abnormal), it emits deviceAnomaly (→ AI evaluation + IT alert) and, if
//  dangerous, deviceDangerous (→ the owner isolates the device / kills the app
//  via DeviceController, and Claude writes a full report of what the app did).
//
//  HONEST SCOPE: full per-PID/cookie/file visibility REQUIRES the host agent on
//  the device — the firewall alone sees only network flows per device IP. This
//  engine fuses both and degrades gracefully to flow-only when no agent reports.
// ============================================================================
#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QList>
#include <QMutex>
#include <QTimer>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>

struct DeviceProcess {
    int     pid = 0;
    QString name;
    QString exePath;
    QString sha256;
    QString user;
    int     connectionCount = 0;
    QStringList remoteEndpoints;   // "1.2.3.4:443"
    bool    flaggedByAgent = false;
    QString agentNote;             // why the agent flagged it (if it did)
};

struct DeviceRecord {
    QString ip;
    QString mac;
    QString hostname;
    QString os;
    QString agentVersion;          // empty ⇒ no agent (flow-only monitoring)
    qint64  firstSeenMs = 0;
    qint64  lastSeenMs  = 0;
    QList<DeviceProcess> processes;
    QStringList connections;       // "remoteIP:port (proc)"
    QStringList downloads;         // files/objects downloaded (agent-reported)
    QStringList uploads;           // files/cookies/data uploaded (agent-reported)
    qint64  bytesUp   = 0;
    qint64  bytesDown = 0;
    QStringList anomalies;         // current anomaly descriptions
    double  riskScore = 0.0;       // 0..1
    bool    isolated  = false;
    bool    monitored = true;
    bool    alertedDangerous = false;
    QString lastAnomalySig;        // dedup: only re-alert when the anomaly set changes
};

class DeviceMonitor : public QObject {
    Q_OBJECT
public:
    explicit DeviceMonitor(QObject* parent = nullptr);
    ~DeviceMonitor();

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    // Destinations a device is ALLOWED to reach without it being an anomaly.
    // Accepts IPs, CIDRs, or domain/IP substrings. RFC1918/loopback are always
    // allowed (intra-LAN traffic). Anything else a device connects to is flagged.
    void setConnectionAllowlist(const QStringList& entries);
    void setDangerThreshold(double t) { m_dangerThreshold = qBound(0.1, t, 0.99); }
    void setStalePruneSec(int s)      { m_stalePruneSec = qMax(60, s); }
    void setExfilBytesThreshold(qint64 b) { m_exfilBytes = qMax(qint64(0), b); }

    // ── Ingestion ──
    // A host agent's full snapshot for one device. See the agent script for the
    // expected shape (hostname, os, agent_version, processes[], connections[],
    // downloads[], uploads[], bytes_up, bytes_down).
    void ingestTelemetry(const QString& ip, const QVariantMap& telemetry);
    // Firewall-side: device <ip> opened a connection to <remoteIP:remotePort>.
    void observeConnection(const QString& deviceIP, const QString& remoteIP,
                           int remotePort, const QString& proc = QString());
    // Reflect a DeviceController isolate/restore back into the inventory.
    void markIsolated(const QString& ip, bool isolated);

    // ── Firewall → agent command channel ──
    // The firewall queues a response command for a device's endpoint agent
    // (e.g. {action:"kill", pid:N, remediate:true} or {action:"isolate"}). The
    // agent pulls them on its next poll via GET /api/v1/devices/<ip>/commands.
    void         queueAgentCommand(const QString& ip, const QVariantMap& cmd);
    QVariantList takeAgentCommands(const QString& ip);     // returns + clears
    int          pendingCommandCount() const;

    // ── Query (API/GUI) ──
    QVariantList devices() const;                 // one row per device, riskiest first
    QVariantMap  deviceDetail(const QString& ip) const;
    QVariantMap  stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    // Crossed into anomalous behaviour — IT alert + (caller) AI evaluation.
    void deviceAnomaly(const QString& ip, double risk,
                       const QStringList& anomalies, const QVariantMap& detail);
    // Dangerous — caller should isolate the device / kill the app and have Claude
    // write a full report. Fired once per dangerous episode (hysteresis).
    void deviceDangerous(const QString& ip, const QVariantMap& detail);

private slots:
    void pruneCycle();

private:
    DeviceRecord& deviceRef(const QString& ip);            // caller holds m_mutex
    void   evaluate(DeviceRecord& d);                      // recompute anomalies + risk
    bool   isAllowedDestination(const QString& ip) const;  // RFC1918/loopback/allowlist
    static bool isPrivateIP(const QString& ip);
    QVariantMap toMap(const DeviceRecord& d) const;

    mutable QMutex m_mutex;
    bool    m_running = false;
    QTimer* m_pruneTimer = nullptr;

    QHash<QString, DeviceRecord> m_devices;
    QHash<QString, QVariantList> m_agentCommands;   // ip → queued agent commands
    qint64  m_totalCommands = 0;
    QStringList m_allowlist;
    double  m_dangerThreshold = 0.70;
    int     m_stalePruneSec   = 3600;    // forget a device after 1h silence
    qint64  m_exfilBytes      = 200LL * 1024 * 1024;   // >200MB up = exfil-suspect

    qint64  m_totalTelemetry = 0;
    qint64  m_totalAnomalies = 0;
    qint64  m_totalDangerous = 0;
};
