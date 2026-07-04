// ============================================================================
//  SentinelFirewall v4 — FleetConnector
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  Appliance-side agent for the central-managed fleet (enterprise/ministry
//  deployments). Each appliance enrolls with a central manager, then ships
//  health/telemetry up on a timer and pulls policy down. It is OFF unless a
//  manager URL is configured, so standalone appliances are unaffected.
//
//  Manager-side API contract (the central console must implement this):
//    POST {manager}/api/v1/fleet/enroll
//         body: {appliance_id, hostname, version, token}
//         200 : {appliance_id, appliance_key}        // key authenticates future calls
//    POST {manager}/api/v1/fleet/heartbeat   (Authorization: Bearer <appliance_key>)
//         body: {appliance_id, ts, status:{...statistics()...}}
//         200 : {ok:true, policy_available:bool}
//    GET  {manager}/api/v1/fleet/policy       (Authorization: Bearer <appliance_key>)
//         200 : {policy_id, policy:{...}}  |  204 No Content
//
//  SECURITY: TLS verification to the manager is ON by default. Policy received
//  from the manager is NOT auto-applied here — it is surfaced via policyReceived()
//  for the separate, structured-and-validated apply path (we never execute
//  arbitrary remote config; same rule as CommanderAutoFix).
// ============================================================================
#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QDateTime>
#include <functional>

class FleetConnector : public QObject {
    Q_OBJECT
public:
    explicit FleetConnector(QObject* parent = nullptr);
    ~FleetConnector();

    void setManagerUrl(const QString& url);          // empty ⇒ connector stays dormant
    void setEnrollmentToken(const QString& token);   // one-time operator-provisioned secret
    void setConfigPath(const QString& path);         // persists appliance identity + issued key (0600)
    void setHeartbeatIntervalSec(int s);
    void setVerifyTls(bool on);                      // default ON; off only for a self-signed lab manager
    void setStatusProvider(std::function<QVariantMap()> fn);   // usually FirewallEngine::statistics

    void start();          // load identity → enroll if needed → start heartbeat
    void stop();
    bool isEnrolled() const;
    QVariantMap statistics() const;

    // Runtime (re)configuration from the API/GUI; persists + re-enrolls if needed.
    // Q_INVOKABLE so the API thread can dispatch it onto this object's thread.
    Q_INVOKABLE void configure(const QString& managerUrl, const QString& token, bool verifyTls);

signals:
    void logMessage(const QString& level, const QString& msg);
    void enrolled(const QString& applianceId);
    void policyReceived(const QString& policyId, const QVariantMap& policy);

private slots:
    void onHeartbeatTimer();

private:
    void loadIdentity();
    void saveIdentity() const;     // call with m_mutex held
    void enroll();
    void sendHeartbeat();
    void pullPolicy();
    QNetworkRequest managerRequest(const QString& path, bool withAuth) const;

    mutable QMutex          m_mutex;
    QNetworkAccessManager*  m_nam   = nullptr;
    QTimer*                 m_timer = nullptr;

    QString  m_managerUrl;
    QString  m_enrollToken;
    QString  m_configPath = "/etc/sentinel/fleet.json";
    QString  m_applianceId;
    QString  m_applianceKey;       // issued by the manager at enrollment
    bool     m_enrolled   = false;
    bool     m_verifyTls  = true;
    int      m_intervalSec = 60;
    std::function<QVariantMap()> m_statusProvider;

    qint64    m_heartbeatsSent   = 0;
    qint64    m_heartbeatsFailed = 0;
    QDateTime m_lastContact;
    QString   m_lastPolicyId;
};
