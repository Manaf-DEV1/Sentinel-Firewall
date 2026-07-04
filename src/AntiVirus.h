// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QProcess>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>
#include <atomic>

struct AVResult {
    bool        infected   = false;
    QString     malwareName;
    QString     engine;    
    double      confidence = 0.0;
    QString     filePath;
    QDateTime   timestamp;
};

class AntiVirus : public QObject {
    Q_OBJECT
public:
    explicit AntiVirus(QObject* parent = nullptr);

    AVResult scanFile(const QString& path);
    AVResult scanBytes(const QByteArray& data, const QString& name = "");
    void     updateSignatures();
    bool     isAvailable() const { return m_clamavAvailable; }

    QVariantList recentResults(int max = 100) const;
    QVariantMap  statistics() const;

signals:
    void malwareFound(const AVResult& result);
    void logMessage(const QString& level, const QString& msg);

private:
    AVResult scanWithClamAV(const QString& path);
    AVResult scanWithYARA(const QByteArray& data, const QString& name);
    AVResult heuristicScan(const QByteArray& data, const QString& name);
    double   calculateEntropy(const QByteArray& data) const;
    void     initYARARules();
    void     checkClamAV();
    // Resolve the clamd UNIX socket across distro layouts (Kali uses
    // /run/clamav/clamd.ctl). Returns the first that exists, or "" if none.
    QString  resolveClamdSocket() const;
    // clamd may come up AFTER the firewall starts (it can't run until freshclam
    // has fetched the DB). Re-probe — without permanently latching "unavailable"
    // — so signature scanning switches on as soon as the daemon is live.
    bool     clamavReady();

    mutable QMutex      m_mutex;
    // These clamd-state scalars are read+written from concurrent scan threads
    // (DownloadInspector's analysis pool) — atomic to avoid a data race (UB) that
    // could intermittently flip the engine to "unavailable" under load.
    std::atomic<bool>    m_clamavAvailable{false};
    std::atomic<bool>    m_statusLogged{false};   // one-time post-wiring status log
    std::atomic<qint64>  m_lastClamProbeMs{0};    // throttle re-probes
    QString             m_clamSocket;            // cached resolved socket path
    QString             m_clamavVersion;
    QList<QByteArray>   m_yaraRules;   
    QList<AVResult>     m_results;

    qint64  m_scanned  = 0;
    qint64  m_infected = 0;

    struct YARARule {
        QString   name;
        QList<QByteArray> patterns;  
        int       minMatches = 1;    
    };
    QList<YARARule> m_signatures;
    static constexpr int MAX_RESULTS = 5000;
};
