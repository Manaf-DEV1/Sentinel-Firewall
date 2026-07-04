// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QSslSocket>
#include <QNetworkAccessManager>

enum class SIEMProtocol { SYSLOG_UDP, SYSLOG_TLS, ELASTICSEARCH, SPLUNK_HEC, WEBHOOK_JSON };

struct SIEMTarget {
    QString      name;
    SIEMProtocol protocol;
    QString      host;
    quint16      port       = 514;
    QString      apiKey;
    QString      index      = "sentinel-alerts";
    bool         enabled    = true;
    bool         tlsVerify  = true;
    int          retries    = 3;
};

class SIEMConnector : public QObject {
    Q_OBJECT
public:
    explicit SIEMConnector(QObject* parent = nullptr);
    ~SIEMConnector();

    void addTarget(const SIEMTarget& target);
    void removeTarget(const QString& name);
    void clearTargets();

    void sendAlert(const QVariantMap& alert);
    void sendEvent(const QVariantMap& event);
    void flush();

    QVariantMap statistics() const;

    // ── Config surface (used by the REST API / GUI SIEM tab) ──
    void         setConfigPath(const QString& p);          // where targets persist (JSON, 0600)
    bool         loadTargets();                             // load persisted targets at startup
    QVariantList targetsInfo() const;                       // list targets WITHOUT secrets
    bool         addTargetFromMap(const QVariantMap& m, QString* err = nullptr); // build+add+persist
    bool         removeTargetPersist(const QString& name);  // remove + persist
    static QString protocolToString(SIEMProtocol p);
    static bool    protocolFromString(const QString& s, SIEMProtocol& out);

signals:
    void logMessage(const QString& level, const QString& msg);

private slots:
    void processSendQueue();

private:
    void sendSyslogTLS(const SIEMTarget& t, const QString& msg);
    void sendSyslogUDP(const SIEMTarget& t, const QString& msg);
    void sendElasticsearch(const SIEMTarget& t, const QVariantMap& doc);
    void sendSplunkHEC(const SIEMTarget& t, const QVariantMap& event);
    void sendWebhook(const SIEMTarget& t, const QVariantMap& payload);
    QString formatCEF(const QVariantMap& alert) const;
    QString formatSyslog(const QString& cef) const;

    mutable QMutex          m_mutex;
    QList<SIEMTarget>       m_targets;
    QList<QVariantMap>      m_sendQueue;
    QNetworkAccessManager*  m_nam       = nullptr;
    QTimer*                 m_flushTimer = nullptr;
    QString                 m_configPath;          // persisted-targets file; empty = no persistence
    void                    saveTargetsLocked() const;   // call with m_mutex held

    qint64  m_sent    = 0;
    qint64  m_failed  = 0;
    static constexpr int MAX_QUEUE = 10000;
};
