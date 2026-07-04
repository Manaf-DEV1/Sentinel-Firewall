#pragma once
//
// ConnectionMonitor — the live data source for the network-behavioral engines.
//
// The detection engines (BeaconDetector, UEBAEngine, SSLInspector) have real
// analysis logic but no data feed. This engine fills that gap: it polls
// /proc/net/tcp{,6} on a timer, diffs the connection table, and feeds each
// observed external connection into those engines via their intake methods.
//
// HONEST SCOPE: /proc/net/tcp gives CONNECTION-LEVEL visibility (who is talking
// to whom, on what port, and — by sampling over time — how often). That is
// sufficient for beaconing/periodicity/destination detection. It does NOT
// provide packet payloads or microsecond inter-packet timing (that needs
// pcap/AF_PACKET with elevated privileges). BeaconDetector's periodicity math
// operates on the per-sample timestamps we feed it here.
//
#include <QObject>
#include <QTimer>
#include <QHash>
#include <QSet>
#include <QString>
#include <QDateTime>

class BeaconDetector;
class UEBAEngine;
class SSLInspector;
class FirewallEngine;

class ConnectionMonitor : public QObject {
    Q_OBJECT
public:
    explicit ConnectionMonitor(QObject* parent = nullptr);
    ~ConnectionMonitor();

    void setBeaconDetector(BeaconDetector* b)  { m_beacon = b; }
    void setUEBAEngine(UEBAEngine* u)           { m_ueba = u; }
    void setSSLInspector(SSLInspector* s)       { m_ssl = s; }
    void setFirewallEngine(FirewallEngine* f)   { m_fw = f; }

    void setPollIntervalMs(int ms)              { m_pollIntervalMs = ms; }

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    // Stats for the API/status surface.
    QHash<QString, QVariant> stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onPollTick();

private:
    struct ConnSample {
        QString localIP;
        int     localPort = 0;
        QString remoteIP;
        int     remotePort = 0;
        QString proto;       // "TCP" / "TCP6"
        bool    isExternal = false;
    };

    QList<ConnSample> readProcNetTcp() const;     // parse /proc/net/tcp{,6}
    QString localEntity() const;                  // hostname/primary IP as UEBA entity
    bool isTlsPort(int port) const;
    bool isLikelyBenignInfra(const QString& ip) const;  // CDN/cloud allowlist

    BeaconDetector*  m_beacon = nullptr;
    UEBAEngine*      m_ueba   = nullptr;
    SSLInspector*    m_ssl    = nullptr;
    FirewallEngine*  m_fw     = nullptr;

    QTimer* m_pollTimer = nullptr;
    int     m_pollIntervalMs = 5000;   // 5s sampling — gives BeaconDetector cadence data
    bool    m_running = false;

    // Track which external connections we've already routed to SSLInspector
    // (one processConnection per unique flow is enough).
    QSet<QString>  m_seenTlsFlows;

    // Track flows active in the PREVIOUS poll, so we can detect NEW-connection
    // events (appear→close→reappear) — the real beacon-callback signal —
    // instead of feeding a sample every poll a connection stays open (which
    // would mislabel persistent CDN/keep-alive links as 5s beacons).
    QSet<QString>  m_prevActiveFlows;
    quint64        m_beaconEventsFed = 0;
    quint64        m_benignSkipped = 0;

    // Counters
    quint64 m_pollCount = 0;
    quint64 m_connectionsObserved = 0;
    quint64 m_externalConnectionsObserved = 0;
    QDateTime m_startedAt;
};
