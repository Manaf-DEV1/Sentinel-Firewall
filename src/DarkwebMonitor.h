// ============================================================================
//  SentinelFirewall v9.14
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QList>
#include <QNetworkAccessManager>

class FirewallEngine;
class XDREngine;
class ForensicTimeline;
class PostExploitLogger;
class SecretStore;

enum class DarkwebSource {
    UNKNOWN_SOURCE,
    HIBP,
    PASTEBIN,
    GHOSTBIN,
    PSBDMP,
    TOR_ONION,
    TELEGRAM_CHANNEL,
    STEALER_LOG,
    BREACH_FORUM,
    DOXBIN,
    LEAK_SITE
};

enum class DarkwebSeverity {
    INFO, LOW, MEDIUM, HIGH, CRITICAL
};

struct DarkwebHit {
    QString id;
    QString sourceType;
    DarkwebSource source = DarkwebSource::UNKNOWN_SOURCE;
    QString sourceUrl;
    QString matchedTerm;
    QString matchType;
    QString context;
    QString contextHash;
    QString severity;
    DarkwebSeverity severityEnum = DarkwebSeverity::INFO;
    int    severityScore = 0;
    QStringList mitreTechniques;
    QHash<QString, QString> metadata;
    QDateTime detectedAt;
    QDateTime firstSeenAt;
    int    occurrenceCount = 1;
    bool   forwarded = false;
};

struct DarkwebFeed {
    QString name;
    QString url;
    DarkwebSource source;
    bool requiresTor = false;
    int  pollMinutes = 60;
    QDateTime lastPolled;
};

class DarkwebMonitor : public QObject {
    Q_OBJECT
public:
    explicit DarkwebMonitor(QObject* parent = nullptr);
    ~DarkwebMonitor();

    void setFirewallEngine(FirewallEngine* fw);
    void setXDREngine(XDREngine* x);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setSecretStore(SecretStore* s);

    void setHIBPApiKey(const QString& key);
    void setTelegramBotToken(const QString& token);
    void setTorProxy(const QString& host, int port);
    void enableTor(bool on);
    void enableTelegram(bool on);

    void setMonitoredDomains(const QStringList& domains);
    void setMonitoredKeywords(const QStringList& keywords);
    void setMonitoredEmailPatterns(const QStringList& patterns);
    void setMonitoredIPRanges(const QStringList& cidrs);
    void setTelegramChannels(const QStringList& channels);
    void setStealerLogPatterns(const QStringList& patterns);
    void addFeed(const DarkwebFeed& f);
    void setPollIntervalMinutes(int min);
    void setPersistencePath(const QString& path);
    void setMaxHits(int n);
    void setMaxHitAgeDays(int days);

    void start();
    void stop();
    bool isRunning() const;

    void checkHIBPNow();
    void checkPasteSitesNow();
    void checkTorSourcesNow();
    void checkTelegramNow();
    void checkStealerDumpsNow();
    void checkAllNow();

    QList<DarkwebHit> recentHits(int limit = 100) const;
    QList<DarkwebHit> hitsBySource(DarkwebSource src, int limit = 100) const;
    QList<DarkwebHit> hitsBySeverity(const QString& sev, int limit = 100) const;
    QList<DarkwebFeed> feeds() const;
    QStringList domainsByExposure() const;

    bool exportHitsToCSV(const QString& path) const;
    bool exportHitsToJSONL(const QString& path) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newHit(const DarkwebHit& h);
    void criticalHit(const DarkwebHit& h);
    void breachDetected(const QString& domain, const QString& breachName, qint64 count);

private slots:
    void onPollTimer();
    void onCleanupTimer();

private:
    void   queryHIBPDomain(const QString& domain);
    void   queryHIBPBreachedEmails(const QString& domain);
    void   queryGenericFeed(const QNetworkRequest& req, DarkwebSource src,
                              const QString& sourceUrl, bool useTor = false);
    void   queryTelegramChannel(const QString& channel);
    void   queryStealerSource(const QString& url);
    void   processFeedBody(const QString& body, DarkwebSource src, const QString& sourceUrl);
    bool   matchAndRecord(const QString& body, DarkwebSource src,
                            const QString& sourceUrl, const QString& matchedTerm,
                            const QString& matchType, DarkwebSeverity severity);
    QString hashContext(const QString& s) const;
    void   recordHit(DarkwebHit h);
    void   forwardHit(const DarkwebHit& h);
    bool   loadPersistence();
    bool   savePersistence();
    QString sourceToString(DarkwebSource s) const;
    DarkwebSource stringToSource(const QString& s) const;
    QString severityToString(DarkwebSeverity s) const;
    DarkwebSeverity stringToSeverity(const QString& s) const;
    bool   ipInCidr(const QString& ip, const QString& cidr) const;
    QStringList extractEmails(const QString& body) const;
    QStringList extractIPs(const QString& body) const;
    QStringList extractDomains(const QString& body) const;

    bool m_running = false;
    bool m_torEnabled = false;
    bool m_telegramEnabled = false;
    int  m_pollMinutes = 60;
    int  m_maxHits = 5000;
    int  m_maxHitAgeDays = 90;
    QString m_hibpKey;
    QString m_telegramToken;
    QString m_torHost = "127.0.0.1";
    int     m_torPort = 9050;
    QString m_persistencePath = "/var/lib/sentinel/darkweb_hits.jsonl";

    QStringList m_domains;
    QStringList m_keywords;
    QStringList m_emailPatterns;
    QStringList m_ipRanges;
    QStringList m_telegramChannels;
    QStringList m_stealerPatterns;
    QList<DarkwebFeed> m_feeds;

    QTimer* m_timer = nullptr;
    QTimer* m_cleanupTimer = nullptr;
    QNetworkAccessManager* m_nam = nullptr;
    QNetworkAccessManager* m_torNam = nullptr;

    FirewallEngine*    m_fw = nullptr;
    XDREngine*         m_xdr = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    SecretStore*       m_secrets = nullptr;

    mutable QMutex m_mutex;
    QList<DarkwebHit> m_hits;
    QSet<QString>     m_seenHashes;
    QHash<QString, int> m_domainExposure;
    qint64 m_totalHits = 0;
    qint64 m_pollsCompleted = 0;
    qint64 m_apiErrors = 0;
    qint64 m_breachesFound = 0;
    qint64 m_stealersFound = 0;
};
