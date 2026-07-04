// ============================================================================
//  SentinelFirewall v9.15
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QVariantMap>
#include <QMutex>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QDateTime>
#include <QList>

class FirewallEngine;
class ForensicTimeline;
class XDREngine;

enum class DepartmentRole {
    GUEST,
    USER,
    READ_ONLY,
    ANALYST,
    OPERATOR,
    ADMIN,
    SUPER_ADMIN
};

enum class AccessLevel {
    NONE,
    READ,
    WRITE,
    ADMIN
};

enum class ComplianceTag {
    NONE_REGIME,
    PCI_DSS,
    HIPAA,
    ISO27001,
    SOC2,
    GDPR,
    NESA_QATAR,
    QCB_QATAR,
    QFC_QATAR,
    NIST_CSF
};

struct DepartmentUser {
    QString id;
    QString username;
    QString email;
    QString displayName;
    DepartmentRole role = DepartmentRole::USER;
    QString department;
    QStringList groups;
    QSet<QString> enginePermissions;
    bool   mfaEnabled = false;
    bool   active = true;
    QDateTime  createdAt;
    QDateTime  lastLoginAt;
    QString lastLoginIp;
    int    failedLoginAttempts = 0;
};

struct Department {
    QString name;
    QString description;
    QString ownerEmail;
    QStringList allowApps;
    QStringList denyApps;
    QList<int>  allowedPorts;
    QList<ComplianceTag> complianceTags;
    bool   mfaRequired = false;
    int    timeWindowStartHour = 0;
    int    timeWindowEndHour   = 24;
    QStringList allowedWeekdays;
    QString alertEmail;
    QString alertWebhook;
    int    minAlertSeverityScore = 30;
    QDateTime  createdAt;
    QDateTime  updatedAt;
    int    userCount = 0;
    int    deviceCount = 0;
};

struct ApprovalRequest {
    QString id;
    QString requestedBy;
    QString requestedAt;
    QString action;
    QString reason;
    QString targetEngine;
    QString status;
    QString reviewedBy;
    QString reviewedAt;
    QString reviewReason;
};

class DepartmentManager : public QObject {
    Q_OBJECT
public:
    explicit DepartmentManager(QObject* parent = nullptr);
    ~DepartmentManager();

    void setFirewallEngine(FirewallEngine* fw);
    void setForensicTimeline(ForensicTimeline* t);
    void setXDREngine(XDREngine* x);
    void setPersistencePath(const QString& path);

    void start();
    void stop();
    bool isRunning() const;

    void create(const QString& name, const QStringList& allowApps,
                const QStringList& denyApps, const QList<int>& ports);
    bool createDepartment(const Department& d);
    bool updateDepartment(const QString& name, const Department& d);
    bool remove(const QString& name);
    bool removeDepartment(const QString& name);
    bool setComplianceTags(const QString& name, const QList<ComplianceTag>& tags);
    bool setTimeWindow(const QString& name, int startHour, int endHour,
                        const QStringList& weekdays);
    bool setAlertRouting(const QString& name, const QString& email,
                          const QString& webhook, int minSeverityScore);
    bool setMfaRequired(const QString& name, bool required);

    bool addUser(const DepartmentUser& u);
    bool removeUser(const QString& username);
    bool assignUserToDepartment(const QString& username, const QString& dept);
    bool setUserRole(const QString& username, DepartmentRole role);
    bool grantEnginePermission(const QString& username, const QString& engine);
    bool revokeEnginePermission(const QString& username, const QString& engine);
    bool recordLogin(const QString& username, const QString& fromIp, bool success);

    void assignIP(const QString& ip, const QString& dept);
    void assignDeviceMac(const QString& mac, const QString& dept);
    QString getDeptForIP(const QString& ip) const;
    QString getDeptForMac(const QString& mac) const;
    QString getDeptForUser(const QString& username) const;

    bool canAccess(const QString& ip, const QString& app, int port) const;
    AccessLevel canAccessEngine(const QString& username, const QString& engine) const;
    bool canModifyRule(const QString& username, const QString& ruleScope) const;
    bool isWithinTimeWindow(const QString& dept) const;

    QString createApprovalRequest(const QString& requestedBy, const QString& action,
                                     const QString& reason, const QString& targetEngine);
    bool reviewApprovalRequest(const QString& requestId, const QString& reviewedBy,
                                  bool approved, const QString& reviewReason);
    QList<ApprovalRequest> pendingApprovals() const;

    QString routeAlert(const QString& dept, int severityScore) const;
    QVariantMap complianceReport(const QString& dept) const;

    QVariantMap allDepts() const;
    QList<DepartmentUser> allUsers() const;
    DepartmentUser userByName(const QString& username) const;
    QList<Department> departmentList() const;
    Department departmentByName(const QString& name) const;
    QVariantMap stats() const;

    void save();
    void load();

signals:
    void changed(const QString& msg);
    void logMessage(const QString& level, const QString& msg);
    void permissionDenied(const QString& username, const QString& engine, const QString& reason);
    void departmentCreated(const QString& name);
    void departmentRemoved(const QString& name);
    void userLoginFailed(const QString& username, const QString& fromIp);
    void approvalRequested(const ApprovalRequest& req);
    void approvalDecided(const ApprovalRequest& req);

private:
    AccessLevel roleDefaultAccess(DepartmentRole r) const;
    QString     roleToString(DepartmentRole r) const;
    DepartmentRole stringToRole(const QString& s) const;
    QString     complianceToString(ComplianceTag t) const;
    ComplianceTag stringToCompliance(const QString& s) const;
    QString     accessLevelToString(AccessLevel a) const;
    void        recordAudit(const QString& action, const QString& actor,
                              const QString& target, const QString& detail,
                              const QString& severity = "INFO");

    QHash<QString, Department>       m_depts;
    QHash<QString, DepartmentUser>   m_users;
    QHash<QString, QString>          m_ipToDept;
    QHash<QString, QString>          m_macToDept;
    QHash<QString, ApprovalRequest>  m_approvals;

    FirewallEngine*    m_fw = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    XDREngine*         m_xdr = nullptr;

    bool    m_running = false;
    QString m_persistencePath = "/var/lib/sentinel/departments.json";
    mutable QMutex m_mutex;
    qint64 m_permissionsChecked = 0;
    qint64 m_permissionsDenied = 0;
    qint64 m_approvalsCreated = 0;
    qint64 m_approvalsApproved = 0;
    qint64 m_approvalsRejected = 0;
};
