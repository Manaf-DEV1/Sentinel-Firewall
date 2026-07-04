// ============================================================================
//  SentinelFirewall
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  ReconDetectionEngine — "detect the attack BEFORE it happens."
//
//  Where the anti-Nmap nftables ruleset is reactive per-packet, this engine is
//  CORRELATIVE and PREDICTIVE: it watches the reconnaissance phase of the kill
//  chain (MITRE PRE-ATT&CK / TA0043) and, per source IP, scores how close that
//  source is to launching a real attack. It fuses the signals an attacker emits
//  while *casing the target* — port sweeps, version/service fingerprinting,
//  host discovery, vulnerability probing, login enumeration, and the network
//  fingerprints of known offensive tooling (nmap, masscan, nikto, sqlmap,
//  gobuster, nuclei, hydra, …) — into a single 0..1 "attack imminence" score
//  with graded actions:
//
//      > observeThreshold  (0.30)  OBSERVING        log + (caller) start capture
//      > confirmThreshold  (0.60)  RECON_CONFIRMED  alert + tar-pit/rate-limit
//      > imminentThreshold (0.85)  ATTACK_IMMINENT  pre-emptive block + AI report
//
//  The engine only DETECTS and scores; the owner (FirewallEngine) decides what
//  to do on reconAlert/attackImminent (e.g. call blockScanner(), notify AI/SIEM).
//  It is self-contained (QtCore only) — no dependency on other engines.
// ============================================================================
#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>

// Per-source reconnaissance profile. One per observed source IP.
struct ReconProfile {
    QString  srcIP;
    qint64   firstSeenMs = 0;
    qint64   lastSeenMs  = 0;
    QSet<quint16> portsHit;            // distinct destination ports probed
    QSet<QString> distinctPaths;       // distinct HTTP paths (capped) — behavioral scan signal
    bool     enumCounted      = false; // one-shot: already credited for path-diversity enum
    int      synProbes        = 0;     // connection attempts (T1595.001)
    int      vulnProbeHits     = 0;    // CVE-path / injection probes (T1595.002)
    int      scannerFpHits      = 0;   // known offensive-tool fingerprints
    int      enumHits           = 0;   // dir/api/user enumeration (T1592/T1589)
    int      hostDiscoveryHits  = 0;   // ICMP/ARP sweeps (T1018)
    int      authFailures       = 0;   // brute force / password spray (T1110)
    int      totalEvents        = 0;
    QSet<QString> techniques;          // MITRE technique IDs observed
    QStringList notableProbes;         // capped sample of what they hit (for the report)
    double   imminence = 0.0;          // 0..1
    QString  tier = "IDLE";            // IDLE | OBSERVING | RECON_CONFIRMED | ATTACK_IMMINENT
    bool     alertedConfirmed = false;
    bool     alertedImminent  = false;
};

class ReconDetectionEngine : public QObject {
    Q_OBJECT
public:
    explicit ReconDetectionEngine(QObject* parent = nullptr);
    ~ReconDetectionEngine();

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    // Tunables. Defaults match the doc above. windowSec is the sliding window the
    // velocity multiplier looks at; staleSec ages out idle profiles.
    void setThresholds(double observe, double confirm, double imminent);
    void setWindowSec(int s)  { m_windowSec = qMax(5, s); }
    void setStaleSec(int s)   { m_staleSec  = qMax(60, s); }

    // ── Ingestion (feed from packet path / IDS / honeypot / WAF) ──
    // A TCP/UDP connection attempt to dstPort. tcpFlags optional ("S","SA",
    // "F","FPU"=Xmas,""=NULL) so stealth-scan shapes can be scored.
    void observeConnection(const QString& srcIP, quint16 dstPort,
                           const QString& tcpFlags = QString());
    // An HTTP(S) request — the richest recon signal (paths + User-Agent).
    void observeHttp(const QString& srcIP, const QString& method,
                     const QString& path, const QString& userAgent = QString());
    // ICMP echo / ARP-style host discovery.
    void observeHostDiscovery(const QString& srcIP);
    // An authentication attempt (login enumeration / brute / spray).
    void observeAuthAttempt(const QString& srcIP, bool failed,
                            const QString& user = QString());
    // Bridge from the existing IDS: feed any IDS alert keyed by source IP.
    void observeIDSAlert(const QString& srcIP, const QVariantMap& alert);

    // ── Query (for API/GUI) ──
    QVariantList activeProfiles() const;     // current recon profiles, newest first
    QVariantList recentAlerts(int max = 100) const;
    QVariantMap  statistics() const;
    double       imminenceFor(const QString& ip) const;
    QVariantMap  profileFor(const QString& ip) const;
    void         clearProfile(const QString& ip);

signals:
    // Fired when a source CROSSES into a higher tier (not on every event).
    void reconAlert(const QString& srcIP, double imminence,
                    const QString& tier, const QVariantMap& detail);
    // Convenience: only the top tier (caller should pre-emptively block + AI report).
    void attackImminent(const QString& srcIP, const QVariantMap& detail);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void decayCycle();   // ages out stale profiles, recomputes tiers

private:
    // Returns a reference to the (created-if-absent) profile. Caller holds m_mutex.
    ReconProfile& profileRef(const QString& srcIP);
    void recompute(ReconProfile& p);                  // updates imminence + tier
    QVariantMap profileToMap(const ReconProfile& p) const;
    // Called with m_mutex HELD: recomputes p, and if it just crossed into a
    // higher alert tier, fills the out-params, records the alert, and returns
    // true. The caller then UNLOCKS and calls emitElevation() to fire signals.
    bool elevateLocked(ReconProfile& p, QVariantMap& detailOut, QString& tierOut,
                       double& immOut, bool& imminentOut);
    // Fires the signals for a tier rise. Must be called WITHOUT m_mutex held.
    void emitElevation(const QString& srcIP, double imm, const QString& tier,
                       const QVariantMap& detail, bool imminent);

    static bool   isScannerUserAgent(const QString& ua, QString* toolOut);
    static bool   isVulnProbePath(const QString& path, QString* whatOut);
    static bool   isStealthScanFlags(const QString& flags);
    static bool   isSensitivePort(quint16 port);

    mutable QMutex m_mutex;
    bool    m_running = false;
    QTimer* m_decayTimer = nullptr;

    QHash<QString, ReconProfile> m_profiles;
    QVariantList m_recentAlerts;                       // ring for API/GUI
    static constexpr int MAX_ALERTS = 500;

    double m_observeThreshold  = 0.30;
    double m_confirmThreshold  = 0.60;
    double m_imminentThreshold = 0.85;
    int    m_windowSec = 60;
    int    m_staleSec  = 1800;   // forget a source after 30 min idle

    qint64 m_totalEvents   = 0;
    qint64 m_totalAlerts   = 0;
    qint64 m_totalImminent = 0;
};
