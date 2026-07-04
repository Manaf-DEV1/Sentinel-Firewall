// ============================================================================
//  SentinelFirewall v9.13
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QVariantMap>
#include <QFileSystemWatcher>

class FirewallEngine;
class XDREngine;
class ForensicTimeline;
class PostExploitLogger;
class DNSFirewall;

enum class HoneytokenType {
    UNKNOWN_TYPE,
    CREDENTIAL,
    API_KEY,
    SSH_KEY,
    AWS_KEY,
    GIT_TOKEN,
    SLACK_WEBHOOK,
    JWT,
    K8S_SA_TOKEN,
    DOCKER_TOKEN,
    JIRA_TOKEN,
    DATABASE_URL,
    DNS_CANARY,
    WEB_BUG,
    HONEYFILE,
    BREADCRUMB,
    FAKE_ADMIN_SHARE,
    FAKE_DOCUMENT
};

enum class TripwireSeverity {
    INFO, LOW, MEDIUM, HIGH, CRITICAL
};

struct Honeytoken {
    QString id;
    HoneytokenType type = HoneytokenType::UNKNOWN_TYPE;
    QString typeStr;
    QString value;
    QString location;
    QString description;
    QString deploymentContext;
    bool       triggered = false;
    int        triggerCount = 0;
    QString triggeredBy;
    QString triggerSource;
    QDateTime  triggeredAt;
    QDateTime  createdAt;
    QDateTime  lastSeenAt;
    qint64     lastAccessAtimeMs = 0;
    qint64     lastAccessMtimeMs = 0;
    TripwireSeverity severity = TripwireSeverity::HIGH;
    QStringList notifyEngines;
    bool       persistent = true;
};

struct TripwireRule {
    QString id;
    QString tokenIdMatch;
    TripwireSeverity onTriggerSeverity = TripwireSeverity::CRITICAL;
    bool autoBlockSource = true;
    bool isolateAffectedHost = false;
    bool forwardToXDR = true;
    bool forwardToPostExploit = true;
    QString notes;
};

class DeceptionEngine : public QObject {
    Q_OBJECT
public:
    explicit DeceptionEngine(QObject* parent = nullptr);
    ~DeceptionEngine();

    void setFirewallEngine(FirewallEngine* fw);
    void setXDREngine(XDREngine* x);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setDNSFirewall(DNSFirewall* d);

    void setPersistencePath(const QString& path);
    void setDecoyRoot(const QString& path);
    void setCanaryDomain(const QString& domain);
    void setCanaryWebbugBase(const QString& baseUrl);
    void setFsCheckIntervalSec(int sec);
    void setRotateInterval(int hours);

    void start();
    void stop();
    bool isRunning() const;

    QString plantFakeCredential(const QString& location, const QString& username, const QString& password);
    QString plantFakeAPIKey(const QString& location, const QString& service);
    QString plantFakeSSHKey(const QString& location);
    QString plantFakeAWSKey(const QString& location);
    QString plantFakeGitToken(const QString& location);
    QString plantFakeSlackWebhook(const QString& location);
    QString plantFakeJWT(const QString& location);
    QString plantFakeK8sSAToken(const QString& location);
    QString plantFakeDockerToken(const QString& location);
    QString plantFakeJiraToken(const QString& location);
    QString plantFakeDatabaseURL(const QString& location, const QString& dbType);
    QString plantBreadcrumb(const QString& location, const QString& enticement);
    QString plantHoneyfile(const QString& location, const QString& content);
    QString plantFakeAdminShare(const QString& mountPath);
    QString plantFakeDocument(const QString& location, const QString& title);

    QString plantDNSCanary(const QString& subdomain, const QString& context);
    QString plantWebBug(const QString& context);

    void reportTrigger(const QString& tokenValue, const QString& triggeredBy,
                        const QString& source = QString());
    void reportDNSQuery(const QString& fqdn, const QString& clientIp);
    void reportWebHit(const QString& url, const QString& clientIp,
                       const QString& userAgent = QString());

    bool removeToken(const QString& tokenId);
    int  rotateTokens();
    int  rotateExpiredTokens();

    QList<Honeytoken> allTokens() const;
    QList<Honeytoken> triggeredTokens() const;
    QList<Honeytoken> tokensByType(HoneytokenType t) const;
    Honeytoken tokenById(const QString& id) const;
    QStringList canarySubdomains() const;
    QStringList webBugUrls() const;
    QVariantMap stats() const;

    void addTripwireRule(const TripwireRule& rule);
    QList<TripwireRule> rules() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void honeytokenTriggered(const Honeytoken& token);
    void criticalTrigger(const Honeytoken& token);
    void tokenPlanted(const Honeytoken& token);
    void tokenRotated(const QString& oldId, const QString& newId);

private slots:
    void onFsChange(const QString& path);
    void onFsAccessCheck();
    void onRotationTimer();

private:
    QString generateId() const;
    QString writeTokenFile(const QString& path, const QString& content, bool restrictPerms = true);
    QString typeToString(HoneytokenType t) const;
    HoneytokenType stringToType(const QString& s) const;
    QString severityToString(TripwireSeverity s) const;
    void   sampleAccessTimes(Honeytoken& t);
    void   recordTrigger(Honeytoken& t, const QString& triggeredBy, const QString& source);
    void   plantDefaults();
    void   savePersistence();
    void   loadPersistence();
    QString fakeAWSAccessKey() const;
    QString fakeAWSSecretKey() const;
    QString fakeGithubToken() const;
    QString fakeSlackWebhookValue() const;
    QString fakeJWT() const;
    QString fakeK8sToken() const;

    FirewallEngine*    m_fw = nullptr;
    XDREngine*         m_xdr = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    DNSFirewall*       m_dnsFw = nullptr;

    bool   m_running = false;
    bool   m_plantedDefaults = false;
    QString m_persistencePath = "/var/lib/sentinel/deception_tokens.json";
    QString m_decoyRoot       = "/var/lib/sentinel/decoys";
    QString m_canaryDomain    = "canary.sentinel.local";
    QString m_webbugBase      = "http://canary.sentinel.local/trap";
    int    m_fsCheckIntervalSec = 30;
    int    m_rotateIntervalHours = 168;

    QFileSystemWatcher* m_watcher = nullptr;
    QTimer*             m_fsCheckTimer = nullptr;
    QTimer*             m_rotationTimer = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, Honeytoken> m_tokens;
    QHash<QString, QString>    m_valueToId;
    QHash<QString, QString>    m_pathToId;
    QHash<QString, QString>    m_fqdnToId;
    QHash<QString, QString>    m_urlToId;
    QList<TripwireRule>        m_rules;
    qint64 m_triggeredCount = 0;
    qint64 m_planted = 0;
    qint64 m_rotated = 0;
};
