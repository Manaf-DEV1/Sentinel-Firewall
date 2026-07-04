#pragma once
#include <QObject>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QDateTime>
#include <QStringList>
#include <QVariantMap>
#include <QTimer>

class FirewallEngine;
class UEBAEngine;
class GeoBlocker;
class ForensicTimeline;
class SecretStore;
class PostExploitLogger;
class DeviceFingerprint;

enum class TrustLevel {
    UNKNOWN, LOW, MEDIUM, HIGH, FULL
};

enum class AccessDecision {
    ALLOW, DENY, STEP_UP_MFA, STEP_UP_REVIEW, REVOKE
};

enum class DenialReason {
    NO_POLICY, POSTURE_FAILED, MFA_REQUIRED, GEO_BLOCKED,
    HOURS_RESTRICTED, RISK_TOO_HIGH, BEHAVIOR_ANOMALY,
    SESSION_EXPIRED, JWT_INVALID, DEVICE_UNKNOWN, RATE_LIMITED, OTHER
};

struct DevicePosture {
    QString deviceId;
    QString deviceFingerprint;
    QString osName;
    QString osVersion;
    QString kernelVersion;
    bool    avRunning = false;
    QString avProduct;
    bool    diskEncrypted = false;
    bool    firewallEnabled = false;
    bool    domainJoined = false;
    bool    secureBoot = false;
    bool    edrInstalled = false;
    QDateTime lastPatchDate;
    QStringList installedCertificates;
    QStringList runningSecurityServices;
    QDateTime attestedAt;
    bool    valid = false;
};

struct RiskScore {
    double overall = 0.0;
    double devicePostureScore = 0.0;
    double behaviorAnomalyScore = 0.0;
    double geoLocationScore = 0.0;
    double timeOfDayScore = 0.0;
    double networkContextScore = 0.0;
    QStringList contributingFactors;
    QDateTime computedAt;
};

struct JWTToken {
    QString raw;
    QString header;
    QString payload;
    QString signature;
    QHash<QString, QString> claims;
    QDateTime issuedAt;
    QDateTime expiresAt;
    bool valid = false;
};

struct ZTNAPolicy {
    QString id;
    QString userOrGroup;
    QString device;
    QString application;
    QStringList requiredPostureChecks;
    QStringList allowedFromGeo;
    QStringList deniedFromGeo;
    QString allowedHoursStart;
    QString allowedHoursEnd;
    bool    mfaRequired = true;
    int     sessionMinutes = 60;
    TrustLevel minTrustLevel = TrustLevel::MEDIUM;
    double  maxAllowedRiskScore = 0.6;
    int     maxConcurrentSessions = 3;
    bool    continuousReauth = true;
    int     reauthIntervalSec = 300;
};

struct ZTNAApplication {
    QString name;
    QString host;
    quint16 port = 0;
    QString protocol;
    QString tier;
    bool isPrivileged = false;
    bool requiresMFA = true;
};

struct ZTNASession {
    QString sessionId;
    QString user;
    QString deviceId;
    QString sourceIp;
    QString application;
    QString jwtToken;
    QDateTime  grantedAt;
    QDateTime  expiresAt;
    QDateTime  lastReauthAt;
    bool       revoked = false;
    QString    revokeReason;
    bool       mfaCompleted = false;
    QStringList postureResults;
    DevicePosture posture;
    RiskScore  initialRisk;
    RiskScore  currentRisk;
    int        reauthCount = 0;
    int        accessRequestCount = 0;
    QString    matchedPolicyId;
};

struct AccessRequest {
    QString sessionId;
    QString resource;
    QString method;
    QString sourceIp;
    QDateTime ts;
};

struct AccessRecord {
    QString id;
    QString sessionId;
    QString user;
    QString application;
    AccessDecision decision = AccessDecision::DENY;
    DenialReason denialReason = DenialReason::OTHER;
    double riskAtDecision = 0.0;
    QString rationale;
    QDateTime ts;
};

class ZTNABroker : public QObject {
    Q_OBJECT
public:
    explicit ZTNABroker(QObject* parent = nullptr);
    ~ZTNABroker();

    void setFirewallEngine(FirewallEngine* fw);
    void setUEBAEngine(UEBAEngine* u);
    void setGeoBlocker(GeoBlocker* g);
    void setForensicTimeline(ForensicTimeline* t);
    void setSecretStore(SecretStore* s);
    void setPostExploitLogger(PostExploitLogger* p);
    void setDeviceFingerprint(DeviceFingerprint* d);

    QString addPolicy(const ZTNAPolicy& p);
    bool   removePolicy(const QString& id);
    QList<ZTNAPolicy> policies() const;

    QString registerApplication(const ZTNAApplication& app);
    bool   unregisterApplication(const QString& name);
    QList<ZTNAApplication> applications() const;

    bool   submitDeviceAttestation(const QString& deviceId, const DevicePosture& p);
    DevicePosture getPosture(const QString& deviceId) const;

    QString grantAccess(const QString& user, const QString& deviceId,
                         const QString& sourceIp, const QString& application);
    AccessDecision evaluateAccessRequest(const AccessRequest& req);
    bool   completeMFA(const QString& sessionId, const QString& mfaCode);
    bool   revokeSession(const QString& sessionId);
    int    revokeSessionsByUser(const QString& user, const QString& reason);
    int    revokeSessionsByDevice(const QString& deviceId, const QString& reason);
    bool   verifyAccess(const QString& sessionId);
    JWTToken validateJWT(const QString& token);

    RiskScore evaluateRisk(const QString& user, const QString& deviceId,
                            const QString& sourceIp, const QString& application);

    void setSigningKey(const QByteArray& key);
    void enableContinuousReauth(bool on);
    void setDefaultDenyAll(bool on);
    void start();
    void stop();
    bool isRunning() const;

    QList<ZTNASession> activeSessions() const;
    QList<AccessRecord> recentDecisions(int limit = 200) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void accessGranted(const ZTNASession& session);
    void accessDenied(const QString& user, const QString& reason);
    void sessionRevoked(const QString& sessionId);
    void mfaRequested(const QString& sessionId, const QString& user);
    void riskEscalated(const QString& sessionId, double oldScore, double newScore);
    void postureViolation(const QString& deviceId, const QString& failedCheck);

private slots:
    void onContinuousReauthTick();

private:
    bool checkPosture(const DevicePosture& p, const QStringList& requiredChecks,
                      QStringList& results);
    bool checkAllowedHours(const ZTNAPolicy& policy);
    bool checkGeoFence(const QString& sourceIp, const ZTNAPolicy& policy,
                        QString& geoFailReason);
    TrustLevel computeTrustLevel(const DevicePosture& p);
    JWTToken issueJWT(const ZTNASession& session);
    QString  base64UrlEncode(const QByteArray& data);
    QByteArray base64UrlDecode(const QString& s);
    QByteArray hmacSign(const QByteArray& message);
    QString  generateSessionId() const;
    ZTNAPolicy* findMatchingPolicy(const QString& user, const QString& app);
    void    recordDecision(const AccessRecord& rec);
    void    auditDecision(const AccessRecord& rec);
    QString denialReasonString(DenialReason r) const;
    QString accessDecisionString(AccessDecision d) const;
    QString trustLevelString(TrustLevel t) const;

    bool m_running = false;
    bool m_defaultDeny = true;
    bool m_continuousReauthEnabled = true;
    QTimer* m_reauthTimer = nullptr;

    FirewallEngine*    m_fw = nullptr;
    UEBAEngine*        m_ueba = nullptr;
    GeoBlocker*        m_geo = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    SecretStore*       m_secrets = nullptr;
    PostExploitLogger* m_postExploit = nullptr;
    DeviceFingerprint* m_devFingerprint = nullptr;

    QByteArray m_signingKey;

    mutable QMutex m_mutex;
    QHash<QString, ZTNAPolicy>      m_policies;
    QHash<QString, ZTNAApplication> m_applications;
    QHash<QString, ZTNASession>     m_sessions;
    QHash<QString, DevicePosture>   m_postures;
    QHash<QString, QStringList>     m_userSessions;
    QList<AccessRecord>             m_decisions;
    QHash<QString, int>             m_pendingMFA;
    QSet<QString>                   m_blockedCountries;
    qint64 m_grants = 0;
    qint64 m_denials = 0;
    qint64 m_revokes = 0;
    qint64 m_mfaIssued = 0;
    qint64 m_mfaCompleted = 0;
    qint64 m_continuousReauthRuns = 0;
    qint64 m_continuousReauthRevokes = 0;
};
