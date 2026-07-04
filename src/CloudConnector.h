// ============================================================================
//  SentinelFirewall v9.11
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QTimer>
#include <QNetworkAccessManager>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QDateTime>
#include <QStringList>
#include <QList>
#include <QVariantMap>

class FirewallEngine;
class XDREngine;
class ForensicTimeline;
class PostExploitLogger;
class SecretStore;

enum class CloudProvider {
    UNKNOWN, AWS, AZURE, GCP
};

enum class CloudFindingType {
    UNKNOWN_TYPE,
    AWS_GUARDDUTY,
    AWS_SECURITY_HUB,
    AWS_CLOUDTRAIL,
    AWS_S3_PUBLIC,
    AWS_IAM_ANOMALY,
    AZURE_DEFENDER,
    AZURE_SENTINEL_INCIDENT,
    AZURE_AAD_RISK,
    AZURE_RESOURCE_POLICY,
    GCP_SCC,
    GCP_EVENT_THREAT,
    GCP_IAM_RECOMMENDER,
    GCP_VPC_FLOW_ALERT
};

struct CloudFinding {
    QString id;
    CloudProvider provider = CloudProvider::UNKNOWN;
    QString cloud;
    CloudFindingType type = CloudFindingType::UNKNOWN_TYPE;
    QString typeStr;
    QString account;
    QString region;
    QString resource;
    QString resourceType;
    QString severity;
    int severityScore = 0;
    QString title;
    QString description;
    QString recommendation;
    QStringList mitreTactics;
    QStringList mitreTechniques;
    QStringList iocs;
    QHash<QString, QString> attributes;
    QDateTime detectedAt;
    QDateTime ingestedAt;
};

struct CloudUploadStats {
    QString endpoint;
    qint64 itemsSent = 0;
    qint64 lastSent = 0;
    QDateTime lastSentAt;
};

class CloudConnector : public QObject {
    Q_OBJECT
public:
    explicit CloudConnector(QObject* parent = nullptr);
    ~CloudConnector();

    void setFirewallEngine(FirewallEngine* fw);
    void setXDREngine(XDREngine* x);
    void setForensicTimeline(ForensicTimeline* t);
    void setPostExploitLogger(PostExploitLogger* p);
    void setSecretStore(SecretStore* s);

    void enableAWS(const QString& accessKey, const QString& secretKey,
                    const QStringList& regions, const QString& sessionToken = QString());
    void enableAzure(const QString& tenantId, const QString& clientId,
                      const QString& clientSecret, const QString& subscriptionId = QString());
    void enableGCP(const QString& serviceAccountJsonPath);

    void setPollInterval(int seconds);
    void setMaxFindingsKept(int n);
    void setPersistencePath(const QString& path);
    void enableCloudForward(bool aws, bool azure, bool gcp);
    void setForwardLogGroup(const QString& awsLogGroup, const QString& azureWorkspace,
                              const QString& gcpLogName);

    void start();
    void stop();
    bool isRunning() const;
    void pollNow();

    bool forwardSentinelEvent(const QString& severity, const QString& title,
                                const QString& description,
                                const QHash<QString, QString>& metadata = {});

    QList<CloudFinding> recentFindings(int limit = 100) const;
    QList<CloudFinding> findingsByProvider(CloudProvider p, int limit = 100) const;
    QList<CloudFinding> findingsBySeverity(const QString& severity, int limit = 100) const;
    int findingCount() const;
    QStringList enabledProviders() const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newFinding(const CloudFinding& f);
    void criticalCloudFinding(const CloudFinding& f);
    void cloudForwardSucceeded(const QString& provider, const QString& title);
    void cloudForwardFailed(const QString& provider, const QString& reason);

private slots:
    void onPoll();

private:
    void pollAWS();
    void pollAWSGuardDuty(const QString& region);
    void pollAWSSecurityHub(const QString& region);
    void pollAzure();
    void pollGCP();

    bool ensureAzureToken();
    bool ensureGCPToken();

    QByteArray awsSign(const QString& method, const QString& service,
                         const QString& region, const QString& host,
                         const QString& path, const QString& query,
                         const QByteArray& payload,
                         QHash<QString, QString>& headersInOut);
    QByteArray hmacSha256(const QByteArray& key, const QByteArray& data) const;
    QByteArray sha256Hex(const QByteArray& data) const;

    QString gcpJwt() const;

    void   recordFinding(CloudFinding f);
    void   forwardToXDR(const CloudFinding& f);
    void   recordToTimeline(const CloudFinding& f);
    void   reportToPostExploit(const CloudFinding& f);
    bool   savePersistence();
    bool   loadPersistence();
    QString normalizeSeverity(const QString& cloudSpecific, CloudProvider p, int& scoreOut) const;
    QString providerToString(CloudProvider p) const;
    QString findingTypeToString(CloudFindingType t) const;
    QString getJsonStringValue(const QJsonObject& obj, const QString& path,
                                 const QString& defaultValue = QString()) const;

    bool m_awsEnabled = false;
    bool m_azureEnabled = false;
    bool m_gcpEnabled = false;
    QString m_awsKey, m_awsSecret, m_awsSessionToken;
    QStringList m_awsRegions;
    QString m_azureTenant, m_azureClient, m_azureSecret, m_azureSubscription;
    QString m_gcpJsonPath, m_gcpProjectId, m_gcpClientEmail, m_gcpPrivateKey;

    QString m_azureToken;
    QDateTime m_azureTokenExpires;
    QString m_gcpToken;
    QDateTime m_gcpTokenExpires;

    int     m_pollIntervalSec = 300;
    int     m_maxFindingsKept = 1000;
    bool    m_running = false;
    bool    m_forwardAWS = false;
    bool    m_forwardAzure = false;
    bool    m_forwardGCP = false;
    QString m_forwardAwsLogGroup = "/sentinel/alerts";
    QString m_forwardAzureWorkspaceId;
    QString m_forwardGcpLogName = "projects/PROJECT/logs/sentinel";

    QString m_persistencePath = "/var/lib/sentinel/cloud_findings.jsonl";

    QTimer* m_timer = nullptr;
    QNetworkAccessManager* m_nam = nullptr;

    FirewallEngine*    m_fw = nullptr;
    XDREngine*         m_xdr = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    SecretStore*       m_secrets = nullptr;

    mutable QMutex m_mutex;
    QList<CloudFinding> m_findings;
    QSet<QString>       m_seenFindingIds;
    QHash<QString, CloudUploadStats> m_uploadStats;
    qint64 m_totalFindings = 0;
    qint64 m_pollsCompleted = 0;
    qint64 m_forwardsSent = 0;
    qint64 m_apiErrors = 0;
};
