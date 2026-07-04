// ============================================================================
//  SentinelFirewall v9.15
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DepartmentManager.h"
#include "FirewallEngine.h"
#include "ForensicTimeline.h"
#include "XDREngine.h"

#include <QMutexLocker>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDateTime>
#include <QUuid>


DepartmentManager::DepartmentManager(QObject* parent) : QObject(parent)
{
    Department admin;
    admin.name = "ADMIN";
    admin.description = "Administrative department - full access";
    admin.allowApps = {"*"};
    admin.allowedPorts = {0};
    admin.complianceTags = {ComplianceTag::ISO27001, ComplianceTag::NIST_CSF};
    admin.mfaRequired = true;
    admin.minAlertSeverityScore = 0;
    admin.createdAt = QDateTime::currentDateTimeUtc();
    admin.updatedAt = admin.createdAt;
    m_depts["ADMIN"] = admin;

    Department guest;
    guest.name = "GUEST";
    guest.description = "Restricted guest network";
    guest.allowApps = {"http.general", "https.general"};
    guest.denyApps = {"ssh", "rdp", "smb", "ftp", "bittorrent", "tor", "vpn.generic", "p2p"};
    guest.allowedPorts = {80, 443};
    guest.timeWindowStartHour = 8;
    guest.timeWindowEndHour = 18;
    guest.allowedWeekdays = {"Sun", "Mon", "Tue", "Wed", "Thu"};
    guest.minAlertSeverityScore = 70;
    guest.createdAt = QDateTime::currentDateTimeUtc();
    guest.updatedAt = guest.createdAt;
    m_depts["GUEST"] = guest;

    Department finance;
    finance.name = "FINANCE";
    finance.description = "Financial systems";
    finance.allowApps = {"http.general", "https.general", "rdp", "smb"};
    finance.denyApps = {"bittorrent", "tor", "vpn.consumer"};
    finance.allowedPorts = {80, 443, 445, 3389, 1521, 5432};
    finance.complianceTags = {ComplianceTag::PCI_DSS, ComplianceTag::QFC_QATAR,
                                 ComplianceTag::QCB_QATAR};
    finance.mfaRequired = true;
    finance.minAlertSeverityScore = 40;
    finance.createdAt = QDateTime::currentDateTimeUtc();
    finance.updatedAt = finance.createdAt;
    m_depts["FINANCE"] = finance;

    Department ot;
    ot.name = "OT";
    ot.description = "Operational Technology / SCADA network";
    ot.allowApps = {"modbus", "s7comm", "ethernetip", "bacnet", "dnp3"};
    ot.denyApps = {"*"};
    ot.allowedPorts = {102, 502, 44818, 47808, 20000};
    ot.complianceTags = {ComplianceTag::NESA_QATAR, ComplianceTag::NIST_CSF};
    ot.minAlertSeverityScore = 30;
    ot.createdAt = QDateTime::currentDateTimeUtc();
    ot.updatedAt = ot.createdAt;
    m_depts["OT"] = ot;
}


DepartmentManager::~DepartmentManager() { stop(); }

void DepartmentManager::setFirewallEngine(FirewallEngine* fw)    { m_fw = fw; }
void DepartmentManager::setForensicTimeline(ForensicTimeline* t) { m_timeline = t; }
void DepartmentManager::setXDREngine(XDREngine* x)                { m_xdr = x; }
void DepartmentManager::setPersistencePath(const QString& p)      { m_persistencePath = p; }

bool DepartmentManager::isRunning() const                          { return m_running; }


QString DepartmentManager::roleToString(DepartmentRole r) const
{
    switch (r) {
        case DepartmentRole::SUPER_ADMIN: return "SUPER_ADMIN";
        case DepartmentRole::ADMIN:       return "ADMIN";
        case DepartmentRole::OPERATOR:    return "OPERATOR";
        case DepartmentRole::ANALYST:     return "ANALYST";
        case DepartmentRole::READ_ONLY:   return "READ_ONLY";
        case DepartmentRole::USER:        return "USER";
        case DepartmentRole::GUEST:       return "GUEST";
    }
    return "USER";
}


DepartmentRole DepartmentManager::stringToRole(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "SUPER_ADMIN") return DepartmentRole::SUPER_ADMIN;
    if (u == "ADMIN")       return DepartmentRole::ADMIN;
    if (u == "OPERATOR")    return DepartmentRole::OPERATOR;
    if (u == "ANALYST")     return DepartmentRole::ANALYST;
    if (u == "READ_ONLY")   return DepartmentRole::READ_ONLY;
    if (u == "USER")        return DepartmentRole::USER;
    if (u == "GUEST")       return DepartmentRole::GUEST;
    return DepartmentRole::USER;
}


QString DepartmentManager::complianceToString(ComplianceTag t) const
{
    switch (t) {
        case ComplianceTag::PCI_DSS:     return "PCI_DSS";
        case ComplianceTag::HIPAA:       return "HIPAA";
        case ComplianceTag::ISO27001:    return "ISO27001";
        case ComplianceTag::SOC2:        return "SOC2";
        case ComplianceTag::GDPR:        return "GDPR";
        case ComplianceTag::NESA_QATAR:  return "NESA_QATAR";
        case ComplianceTag::QCB_QATAR:   return "QCB_QATAR";
        case ComplianceTag::QFC_QATAR:   return "QFC_QATAR";
        case ComplianceTag::NIST_CSF:    return "NIST_CSF";
        default:                           return "NONE";
    }
}


ComplianceTag DepartmentManager::stringToCompliance(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "PCI_DSS")    return ComplianceTag::PCI_DSS;
    if (u == "HIPAA")      return ComplianceTag::HIPAA;
    if (u == "ISO27001")   return ComplianceTag::ISO27001;
    if (u == "SOC2")       return ComplianceTag::SOC2;
    if (u == "GDPR")       return ComplianceTag::GDPR;
    if (u == "NESA_QATAR") return ComplianceTag::NESA_QATAR;
    if (u == "QCB_QATAR")  return ComplianceTag::QCB_QATAR;
    if (u == "QFC_QATAR")  return ComplianceTag::QFC_QATAR;
    if (u == "NIST_CSF")   return ComplianceTag::NIST_CSF;
    return ComplianceTag::NONE_REGIME;
}


QString DepartmentManager::accessLevelToString(AccessLevel a) const
{
    switch (a) {
        case AccessLevel::ADMIN: return "ADMIN";
        case AccessLevel::WRITE: return "WRITE";
        case AccessLevel::READ:  return "READ";
        default:                   return "NONE";
    }
}


AccessLevel DepartmentManager::roleDefaultAccess(DepartmentRole r) const
{
    switch (r) {
        case DepartmentRole::SUPER_ADMIN: return AccessLevel::ADMIN;
        case DepartmentRole::ADMIN:       return AccessLevel::ADMIN;
        case DepartmentRole::OPERATOR:    return AccessLevel::WRITE;
        case DepartmentRole::ANALYST:     return AccessLevel::READ;
        case DepartmentRole::READ_ONLY:   return AccessLevel::READ;
        case DepartmentRole::USER:        return AccessLevel::READ;
        case DepartmentRole::GUEST:       return AccessLevel::NONE;
    }
    return AccessLevel::NONE;
}


void DepartmentManager::recordAudit(const QString& action, const QString& actor,
                                       const QString& target, const QString& detail,
                                       const QString& severity)
{
    if (m_timeline) {
        QHash<QString, QString> meta;
        meta["action"] = action;
        meta["actor"]  = actor;
        meta["target"] = target;
        m_timeline->recordEvent("DepartmentManager", "dept_audit", severity,
            actor, target, detail, meta);
    }
}


void DepartmentManager::create(const QString& name, const QStringList& allowApps,
                                  const QStringList& denyApps, const QList<int>& ports)
{
    Department d;
    d.name         = name;
    d.allowApps    = allowApps;
    d.denyApps     = denyApps;
    d.allowedPorts = ports;
    d.createdAt    = QDateTime::currentDateTimeUtc();
    d.updatedAt    = d.createdAt;
    d.minAlertSeverityScore = 30;
    createDepartment(d);
}


bool DepartmentManager::createDepartment(const Department& d)
{
    if (d.name.isEmpty()) return false;
    {
        QMutexLocker lk(&m_mutex);
        Department dept = d;
        if (!dept.createdAt.isValid()) dept.createdAt = QDateTime::currentDateTimeUtc();
        dept.updatedAt = QDateTime::currentDateTimeUtc();
        m_depts[d.name] = dept;
    }
    emit changed(QString("Department created: %1").arg(d.name));
    emit departmentCreated(d.name);
    recordAudit("create_department", "system", d.name,
        QString("Department '%1' created with %2 allowed apps, %3 denied apps")
            .arg(d.name).arg(d.allowApps.size()).arg(d.denyApps.size()));
    save();
    return true;
}


bool DepartmentManager::updateDepartment(const QString& name, const Department& d)
{
    {
        QMutexLocker lk(&m_mutex);
        if (!m_depts.contains(name)) return false;
        Department dept = d;
        dept.name = name;
        dept.createdAt = m_depts[name].createdAt;
        dept.userCount = m_depts[name].userCount;
        dept.deviceCount = m_depts[name].deviceCount;
        dept.updatedAt = QDateTime::currentDateTimeUtc();
        m_depts[name] = dept;
    }
    recordAudit("update_department", "system", name, "Department configuration updated");
    save();
    return true;
}


bool DepartmentManager::remove(const QString& name)
{
    return removeDepartment(name);
}


bool DepartmentManager::removeDepartment(const QString& name)
{
    if (name == "ADMIN" || name == "GUEST") return false;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_depts.contains(name)) return false;
        m_depts.remove(name);
        for (auto it = m_ipToDept.begin(); it != m_ipToDept.end(); ++it)
            if (it.value() == name) it.value() = "GUEST";
        for (auto& u : m_users) if (u.department == name) u.department = "GUEST";
    }
    emit changed(QString("Department deleted: %1").arg(name));
    emit departmentRemoved(name);
    recordAudit("remove_department", "system", name, "Department deleted, users moved to GUEST");
    save();
    return true;
}


bool DepartmentManager::setComplianceTags(const QString& name, const QList<ComplianceTag>& tags)
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(name)) return false;
    m_depts[name].complianceTags = tags;
    m_depts[name].updatedAt = QDateTime::currentDateTimeUtc();
    lk.unlock();
    save();
    return true;
}


bool DepartmentManager::setTimeWindow(const QString& name, int startHour, int endHour,
                                         const QStringList& weekdays)
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(name)) return false;
    m_depts[name].timeWindowStartHour = qBound(0, startHour, 24);
    m_depts[name].timeWindowEndHour   = qBound(0, endHour, 24);
    m_depts[name].allowedWeekdays      = weekdays;
    m_depts[name].updatedAt = QDateTime::currentDateTimeUtc();
    lk.unlock();
    save();
    return true;
}


bool DepartmentManager::setAlertRouting(const QString& name, const QString& email,
                                           const QString& webhook, int minSeverityScore)
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(name)) return false;
    m_depts[name].alertEmail = email;
    m_depts[name].alertWebhook = webhook;
    m_depts[name].minAlertSeverityScore = minSeverityScore;
    m_depts[name].updatedAt = QDateTime::currentDateTimeUtc();
    lk.unlock();
    save();
    return true;
}


bool DepartmentManager::setMfaRequired(const QString& name, bool required)
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(name)) return false;
    m_depts[name].mfaRequired = required;
    m_depts[name].updatedAt = QDateTime::currentDateTimeUtc();
    lk.unlock();
    save();
    return true;
}


bool DepartmentManager::addUser(const DepartmentUser& u)
{
    if (u.username.isEmpty()) return false;
    {
        QMutexLocker lk(&m_mutex);
        if (m_users.contains(u.username)) return false;
        DepartmentUser user = u;
        if (user.id.isEmpty()) user.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        if (!user.createdAt.isValid()) user.createdAt = QDateTime::currentDateTimeUtc();
        if (user.department.isEmpty()) user.department = "GUEST";
        m_users[user.username] = user;
        if (m_depts.contains(user.department)) m_depts[user.department].userCount++;
    }
    recordAudit("add_user", "system", u.username,
        QString("User '%1' added to department '%2' with role %3")
            .arg(u.username, u.department, roleToString(u.role)));
    save();
    return true;
}


bool DepartmentManager::removeUser(const QString& username)
{
    QString dept;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_users.contains(username)) return false;
        dept = m_users[username].department;
        m_users.remove(username);
        if (m_depts.contains(dept) && m_depts[dept].userCount > 0)
            m_depts[dept].userCount--;
    }
    recordAudit("remove_user", "system", username,
        QString("User '%1' removed from department '%2'").arg(username, dept));
    save();
    return true;
}


bool DepartmentManager::assignUserToDepartment(const QString& username, const QString& dept)
{
    QString oldDept;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_users.contains(username) || !m_depts.contains(dept)) return false;
        oldDept = m_users[username].department;
        m_users[username].department = dept;
        if (m_depts.contains(oldDept) && m_depts[oldDept].userCount > 0)
            m_depts[oldDept].userCount--;
        m_depts[dept].userCount++;
    }
    recordAudit("assign_user", "system", username,
        QString("User '%1' moved from '%2' to '%3'").arg(username, oldDept, dept));
    save();
    return true;
}


bool DepartmentManager::setUserRole(const QString& username, DepartmentRole role)
{
    DepartmentRole old;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_users.contains(username)) return false;
        old = m_users[username].role;
        m_users[username].role = role;
    }
    recordAudit("set_user_role", "system", username,
        QString("User '%1' role changed from %2 to %3")
            .arg(username, roleToString(old), roleToString(role)),
        role >= DepartmentRole::ADMIN ? "MEDIUM" : "INFO");
    save();
    return true;
}


bool DepartmentManager::grantEnginePermission(const QString& username, const QString& engine)
{
    QMutexLocker lk(&m_mutex);
    if (!m_users.contains(username)) return false;
    m_users[username].enginePermissions.insert(engine);
    lk.unlock();
    recordAudit("grant_permission", "system", username,
        QString("Engine '%1' permission granted to '%2'").arg(engine, username));
    save();
    return true;
}


bool DepartmentManager::revokeEnginePermission(const QString& username, const QString& engine)
{
    QMutexLocker lk(&m_mutex);
    if (!m_users.contains(username)) return false;
    bool removed = m_users[username].enginePermissions.remove(engine);
    lk.unlock();
    if (removed) {
        recordAudit("revoke_permission", "system", username,
            QString("Engine '%1' permission revoked from '%2'").arg(engine, username));
        save();
    }
    return removed;
}


bool DepartmentManager::recordLogin(const QString& username, const QString& fromIp, bool success)
{
    {
        QMutexLocker lk(&m_mutex);
        if (!m_users.contains(username)) return false;
        if (success) {
            m_users[username].lastLoginAt = QDateTime::currentDateTimeUtc();
            m_users[username].lastLoginIp = fromIp;
            m_users[username].failedLoginAttempts = 0;
        } else {
            m_users[username].failedLoginAttempts++;
        }
    }
    if (!success) {
        emit userLoginFailed(username, fromIp);
        recordAudit("login_failed", username, fromIp,
            QString("Failed login attempt for '%1' from %2").arg(username, fromIp), "MEDIUM");
    } else {
        recordAudit("login_success", username, fromIp,
            QString("Login from %1").arg(fromIp));
    }
    return true;
}


void DepartmentManager::assignIP(const QString& ip, const QString& dept)
{
    QString old;
    {
        QMutexLocker lk(&m_mutex);
        old = m_ipToDept.value(ip, "GUEST");
        if (old == dept) return;
        if (m_depts.contains(old) && m_depts[old].deviceCount > 0) m_depts[old].deviceCount--;
        m_ipToDept[ip] = dept;
        if (m_depts.contains(dept)) m_depts[dept].deviceCount++;
    }
    emit changed(QString("%1 → %2").arg(ip, dept));
    recordAudit("assign_ip", "system", ip,
        QString("IP %1 moved from dept '%2' to '%3'").arg(ip, old, dept));
    save();
}


void DepartmentManager::assignDeviceMac(const QString& mac, const QString& dept)
{
    QString old;
    {
        QMutexLocker lk(&m_mutex);
        old = m_macToDept.value(mac, "GUEST");
        if (old == dept) return;
        m_macToDept[mac] = dept;
    }
    recordAudit("assign_mac", "system", mac,
        QString("MAC %1 moved from dept '%2' to '%3'").arg(mac, old, dept));
    save();
}


QString DepartmentManager::getDeptForIP(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_ipToDept.value(ip, "GUEST");
}


QString DepartmentManager::getDeptForMac(const QString& mac) const
{
    QMutexLocker lk(&m_mutex);
    return m_macToDept.value(mac, "GUEST");
}


QString DepartmentManager::getDeptForUser(const QString& username) const
{
    QMutexLocker lk(&m_mutex);
    return m_users.contains(username) ? m_users[username].department : QString("GUEST");
}


bool DepartmentManager::isWithinTimeWindow(const QString& dept) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(dept)) return false;
    const Department& d = m_depts[dept];
    if (d.timeWindowStartHour == 0 && d.timeWindowEndHour == 24 && d.allowedWeekdays.isEmpty()) {
        return true;
    }
    QDateTime now = QDateTime::currentDateTime();
    int hour = now.time().hour();
    if (hour < d.timeWindowStartHour || hour >= d.timeWindowEndHour) return false;
    if (!d.allowedWeekdays.isEmpty()) {
        QString dayName = now.toString("ddd");
        if (!d.allowedWeekdays.contains(dayName, Qt::CaseInsensitive)) return false;
    }
    return true;
}


bool DepartmentManager::canAccess(const QString& ip, const QString& app, int port) const
{
    QMutexLocker lk(&m_mutex);
    QString dname = m_ipToDept.value(ip, "GUEST");
    if (!m_depts.contains(dname)) return false;
    const Department& d = m_depts[dname];

    if (dname == "ADMIN") return true;

    for (const QString& denied : d.denyApps) {
        if (denied == "*") return false;
        if (app.contains(denied, Qt::CaseInsensitive)) return false;
    }

    bool appOk = d.allowApps.contains("*");
    if (!appOk)
        for (const QString& allowed : d.allowApps)
            if (app.contains(allowed, Qt::CaseInsensitive)) { appOk = true; break; }
    if (!appOk) return false;

    if (!d.allowedPorts.contains(0) && port > 0)
        if (!d.allowedPorts.contains(port)) return false;

    return true;
}


AccessLevel DepartmentManager::canAccessEngine(const QString& username, const QString& engine) const
{
    QMutexLocker lk(&m_mutex);
    const_cast<DepartmentManager*>(this)->m_permissionsChecked++;
    if (!m_users.contains(username)) {
        const_cast<DepartmentManager*>(this)->m_permissionsDenied++;
        lk.unlock();
        emit const_cast<DepartmentManager*>(this)->permissionDenied(username, engine, "unknown user");
        return AccessLevel::NONE;
    }
    const DepartmentUser& u = m_users[username];
    if (!u.active) {
        const_cast<DepartmentManager*>(this)->m_permissionsDenied++;
        lk.unlock();
        emit const_cast<DepartmentManager*>(this)->permissionDenied(username, engine, "inactive user");
        return AccessLevel::NONE;
    }
    if (u.enginePermissions.contains(engine) || u.enginePermissions.contains("*")) {
        return AccessLevel::WRITE;
    }
    return roleDefaultAccess(u.role);
}


bool DepartmentManager::canModifyRule(const QString& username, const QString& ruleScope) const
{
    AccessLevel a = canAccessEngine(username, "RuleEngine");
    if (a < AccessLevel::WRITE) return false;
    QMutexLocker lk(&m_mutex);
    if (!m_users.contains(username)) return false;
    const DepartmentUser& u = m_users[username];
    if (u.role >= DepartmentRole::ADMIN) return true;
    if (ruleScope.isEmpty() || ruleScope == "*") return false;
    return ruleScope == u.department;
}


QString DepartmentManager::createApprovalRequest(const QString& requestedBy, const QString& action,
                                                    const QString& reason, const QString& targetEngine)
{
    ApprovalRequest req;
    req.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    req.requestedBy = requestedBy;
    req.requestedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    req.action = action;
    req.reason = reason;
    req.targetEngine = targetEngine;
    req.status = "PENDING";
    {
        QMutexLocker lk(&m_mutex);
        m_approvals[req.id] = req;
        m_approvalsCreated++;
    }
    emit approvalRequested(req);
    recordAudit("approval_requested", requestedBy, targetEngine,
        QString("Approval requested: action='%1' reason='%2'").arg(action, reason),
        "MEDIUM");
    save();
    return req.id;
}


bool DepartmentManager::reviewApprovalRequest(const QString& requestId, const QString& reviewedBy,
                                                bool approved, const QString& reviewReason)
{
    ApprovalRequest req;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_approvals.contains(requestId)) return false;
        if (!m_users.contains(reviewedBy)) return false;
        if (m_users[reviewedBy].role < DepartmentRole::ADMIN) return false;
        m_approvals[requestId].status = approved ? "APPROVED" : "REJECTED";
        m_approvals[requestId].reviewedBy = reviewedBy;
        m_approvals[requestId].reviewedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
        m_approvals[requestId].reviewReason = reviewReason;
        if (approved) m_approvalsApproved++;
        else          m_approvalsRejected++;
        req = m_approvals[requestId];
    }
    emit approvalDecided(req);
    recordAudit("approval_decided", reviewedBy, req.targetEngine,
        QString("Approval %1 for action '%2' (requestedBy=%3, reason=%4)")
            .arg(approved ? "APPROVED" : "REJECTED", req.action, req.requestedBy, reviewReason),
        approved ? "INFO" : "MEDIUM");
    save();
    return true;
}


QList<ApprovalRequest> DepartmentManager::pendingApprovals() const
{
    QMutexLocker lk(&m_mutex);
    QList<ApprovalRequest> out;
    for (const auto& a : m_approvals) if (a.status == "PENDING") out.append(a);
    return out;
}


QString DepartmentManager::routeAlert(const QString& dept, int severityScore) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_depts.contains(dept)) return QString();
    const Department& d = m_depts[dept];
    if (severityScore < d.minAlertSeverityScore) return QString();
    if (!d.alertWebhook.isEmpty()) return d.alertWebhook;
    if (!d.alertEmail.isEmpty())    return "mailto:" + d.alertEmail;
    return QString();
}


QVariantMap DepartmentManager::complianceReport(const QString& dept) const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap r;
    if (!m_depts.contains(dept)) return r;
    const Department& d = m_depts[dept];
    QStringList tags;
    for (ComplianceTag t : d.complianceTags) tags.append(complianceToString(t));
    r["department"]      = dept;
    r["compliance_tags"] = tags;
    r["mfa_required"]    = d.mfaRequired;
    r["user_count"]      = d.userCount;
    r["device_count"]    = d.deviceCount;
    int adminUsers = 0, mfaUsers = 0;
    for (const auto& u : m_users) {
        if (u.department != dept) continue;
        if (u.role >= DepartmentRole::ADMIN) adminUsers++;
        if (u.mfaEnabled)                    mfaUsers++;
    }
    r["admin_users"]    = adminUsers;
    r["mfa_users"]      = mfaUsers;
    r["mfa_coverage"]   = d.userCount > 0 ? double(mfaUsers) / d.userCount : 0.0;
    return r;
}


QVariantMap DepartmentManager::allDepts() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap result;
    for (auto it = m_depts.constBegin(); it != m_depts.constEnd(); ++it) {
        const Department& d = it.value();
        QVariantMap dm;
        dm["allow_apps"]    = QVariant(d.allowApps);
        dm["deny_apps"]     = QVariant(d.denyApps);
        QVariantList pl; for (int p : d.allowedPorts) pl << p;
        dm["ports"]         = pl;
        dm["description"]   = d.description;
        dm["owner_email"]   = d.ownerEmail;
        dm["mfa_required"]  = d.mfaRequired;
        dm["time_start"]    = d.timeWindowStartHour;
        dm["time_end"]      = d.timeWindowEndHour;
        dm["weekdays"]      = QVariant(d.allowedWeekdays);
        QStringList tags;
        for (ComplianceTag t : d.complianceTags) tags.append(complianceToString(t));
        dm["compliance"]    = QVariant(tags);
        dm["created"]       = d.createdAt.toString(Qt::ISODate);
        dm["updated"]       = d.updatedAt.toString(Qt::ISODate);
        dm["user_count"]    = d.userCount;
        dm["device_count"]  = d.deviceCount;
        result[it.key()] = dm;
    }
    return result;
}


QList<DepartmentUser> DepartmentManager::allUsers() const
{
    QMutexLocker lk(&m_mutex);
    return m_users.values();
}


DepartmentUser DepartmentManager::userByName(const QString& username) const
{
    QMutexLocker lk(&m_mutex);
    return m_users.value(username);
}


QList<Department> DepartmentManager::departmentList() const
{
    QMutexLocker lk(&m_mutex);
    return m_depts.values();
}


Department DepartmentManager::departmentByName(const QString& name) const
{
    QMutexLocker lk(&m_mutex);
    return m_depts.value(name);
}


QVariantMap DepartmentManager::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["departments"]            = m_depts.size();
    m["users"]                  = m_users.size();
    m["ip_assignments"]         = m_ipToDept.size();
    m["mac_assignments"]        = m_macToDept.size();
    m["pending_approvals"]      = 0;
    int pending = 0;
    for (const auto& a : m_approvals) if (a.status == "PENDING") pending++;
    m["pending_approvals"]      = pending;
    m["permissions_checked"]    = (qulonglong)m_permissionsChecked;
    m["permissions_denied"]     = (qulonglong)m_permissionsDenied;
    m["approvals_created"]      = (qulonglong)m_approvalsCreated;
    m["approvals_approved"]     = (qulonglong)m_approvalsApproved;
    m["approvals_rejected"]     = (qulonglong)m_approvalsRejected;
    m["persistence_path"]       = m_persistencePath;
    int byRole_super = 0, byRole_admin = 0, byRole_op = 0, byRole_analyst = 0, byRole_read = 0, byRole_user = 0;
    for (const auto& u : m_users) {
        switch (u.role) {
            case DepartmentRole::SUPER_ADMIN: byRole_super++; break;
            case DepartmentRole::ADMIN:       byRole_admin++; break;
            case DepartmentRole::OPERATOR:    byRole_op++; break;
            case DepartmentRole::ANALYST:     byRole_analyst++; break;
            case DepartmentRole::READ_ONLY:   byRole_read++; break;
            case DepartmentRole::USER:        byRole_user++; break;
            default: break;
        }
    }
    QVariantMap byRole;
    byRole["super_admin"] = byRole_super;
    byRole["admin"]       = byRole_admin;
    byRole["operator"]    = byRole_op;
    byRole["analyst"]     = byRole_analyst;
    byRole["read_only"]   = byRole_read;
    byRole["user"]        = byRole_user;
    m["users_by_role"]    = byRole;
    return m;
}


void DepartmentManager::save()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QJsonObject root;

    QJsonObject depts;
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_depts.constBegin(); it != m_depts.constEnd(); ++it) {
            const Department& d = it.value();
            QJsonObject dj;
            dj["allow_apps"]    = QJsonArray::fromStringList(d.allowApps);
            dj["deny_apps"]     = QJsonArray::fromStringList(d.denyApps);
            QJsonArray pa; for (int p : d.allowedPorts) pa.append(p);
            dj["ports"]         = pa;
            dj["description"]   = d.description;
            dj["owner_email"]   = d.ownerEmail;
            dj["mfa_required"]  = d.mfaRequired;
            dj["time_start"]    = d.timeWindowStartHour;
            dj["time_end"]      = d.timeWindowEndHour;
            dj["weekdays"]      = QJsonArray::fromStringList(d.allowedWeekdays);
            QJsonArray ca;
            for (ComplianceTag t : d.complianceTags) ca.append(complianceToString(t));
            dj["compliance"]    = ca;
            dj["alert_email"]   = d.alertEmail;
            dj["alert_webhook"] = d.alertWebhook;
            dj["min_severity"]  = d.minAlertSeverityScore;
            dj["created"]       = d.createdAt.toString(Qt::ISODate);
            depts[it.key()] = dj;
        }
        root["_departments"] = depts;

        QJsonObject users;
        for (auto it = m_users.constBegin(); it != m_users.constEnd(); ++it) {
            const DepartmentUser& u = it.value();
            QJsonObject uj;
            uj["id"]             = u.id;
            uj["email"]          = u.email;
            uj["display_name"]   = u.displayName;
            uj["role"]           = roleToString(u.role);
            uj["department"]     = u.department;
            uj["groups"]         = QJsonArray::fromStringList(u.groups);
            uj["mfa_enabled"]    = u.mfaEnabled;
            uj["active"]         = u.active;
            QJsonArray perms;
            for (const QString& p : u.enginePermissions) perms.append(p);
            uj["engine_permissions"] = perms;
            uj["created"]        = u.createdAt.toString(Qt::ISODate);
            uj["last_login"]     = u.lastLoginAt.toString(Qt::ISODate);
            users[it.key()] = uj;
        }
        root["_users"] = users;

        QJsonObject ip2dept;
        for (auto it = m_ipToDept.constBegin(); it != m_ipToDept.constEnd(); ++it)
            ip2dept[it.key()] = it.value();
        root["_ip_assignments"] = ip2dept;

        QJsonObject mac2dept;
        for (auto it = m_macToDept.constBegin(); it != m_macToDept.constEnd(); ++it)
            mac2dept[it.key()] = it.value();
        root["_mac_assignments"] = mac2dept;

        QJsonArray approvals;
        for (const auto& a : m_approvals) {
            QJsonObject aj;
            aj["id"]            = a.id;
            aj["requested_by"]  = a.requestedBy;
            aj["requested_at"]  = a.requestedAt;
            aj["action"]        = a.action;
            aj["reason"]        = a.reason;
            aj["target_engine"] = a.targetEngine;
            aj["status"]        = a.status;
            aj["reviewed_by"]   = a.reviewedBy;
            aj["reviewed_at"]   = a.reviewedAt;
            aj["review_reason"] = a.reviewReason;
            approvals.append(aj);
        }
        root["_approvals"] = approvals;
    }

    QFile f(m_persistencePath + ".tmp");
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return;
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    f.flush();
    f.close();
    QFile::remove(m_persistencePath);
    QFile::rename(m_persistencePath + ".tmp", m_persistencePath);
}


void DepartmentManager::load()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly)) return;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) return;
    f.close();
    QJsonObject root = doc.object();

    QMutexLocker lk(&m_mutex);
    QJsonObject depts = root["_departments"].toObject();
    for (auto it = depts.constBegin(); it != depts.constEnd(); ++it) {
        QJsonObject dj = it.value().toObject();
        Department d;
        d.name = it.key();
        for (auto v : dj["allow_apps"].toArray()) d.allowApps << v.toString();
        for (auto v : dj["deny_apps"].toArray())   d.denyApps  << v.toString();
        for (auto v : dj["ports"].toArray())        d.allowedPorts << v.toInt();
        d.description    = dj["description"].toString();
        d.ownerEmail     = dj["owner_email"].toString();
        d.mfaRequired    = dj["mfa_required"].toBool();
        d.timeWindowStartHour = dj["time_start"].toInt();
        d.timeWindowEndHour   = dj["time_end"].toInt(24);
        for (auto v : dj["weekdays"].toArray()) d.allowedWeekdays << v.toString();
        for (auto v : dj["compliance"].toArray()) d.complianceTags.append(stringToCompliance(v.toString()));
        d.alertEmail     = dj["alert_email"].toString();
        d.alertWebhook   = dj["alert_webhook"].toString();
        d.minAlertSeverityScore = dj["min_severity"].toInt(30);
        d.createdAt      = QDateTime::fromString(dj["created"].toString(), Qt::ISODate);
        m_depts[d.name] = d;
    }

    QJsonObject users = root["_users"].toObject();
    for (auto it = users.constBegin(); it != users.constEnd(); ++it) {
        QJsonObject uj = it.value().toObject();
        DepartmentUser u;
        u.username      = it.key();
        u.id            = uj["id"].toString();
        u.email         = uj["email"].toString();
        u.displayName   = uj["display_name"].toString();
        u.role          = stringToRole(uj["role"].toString());
        u.department    = uj["department"].toString();
        for (auto v : uj["groups"].toArray()) u.groups << v.toString();
        u.mfaEnabled    = uj["mfa_enabled"].toBool();
        u.active        = uj["active"].toBool(true);
        for (auto v : uj["engine_permissions"].toArray()) u.enginePermissions.insert(v.toString());
        u.createdAt     = QDateTime::fromString(uj["created"].toString(), Qt::ISODate);
        u.lastLoginAt   = QDateTime::fromString(uj["last_login"].toString(), Qt::ISODate);
        m_users[u.username] = u;
    }

    QJsonObject ip2dept = root["_ip_assignments"].toObject();
    for (auto it = ip2dept.constBegin(); it != ip2dept.constEnd(); ++it)
        m_ipToDept[it.key()] = it.value().toString();
    QJsonObject mac2dept = root["_mac_assignments"].toObject();
    for (auto it = mac2dept.constBegin(); it != mac2dept.constEnd(); ++it)
        m_macToDept[it.key()] = it.value().toString();

    for (const QJsonValue& v : root["_approvals"].toArray()) {
        QJsonObject aj = v.toObject();
        ApprovalRequest a;
        a.id            = aj["id"].toString();
        a.requestedBy   = aj["requested_by"].toString();
        a.requestedAt   = aj["requested_at"].toString();
        a.action        = aj["action"].toString();
        a.reason        = aj["reason"].toString();
        a.targetEngine  = aj["target_engine"].toString();
        a.status        = aj["status"].toString();
        a.reviewedBy    = aj["reviewed_by"].toString();
        a.reviewedAt    = aj["reviewed_at"].toString();
        a.reviewReason  = aj["review_reason"].toString();
        m_approvals[a.id] = a;
    }
}


void DepartmentManager::start()
{
    if (m_running) return;
    m_running = true;
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    load();
    emit logMessage("INFO",
        QString("[Dept] Started - %1 departments, %2 users, %3 IP assignments, "
                "%4 MAC assignments, %5 pending approvals, persistence=%6")
            .arg(m_depts.size()).arg(m_users.size()).arg(m_ipToDept.size())
            .arg(m_macToDept.size()).arg(pendingApprovals().size())
            .arg(m_persistencePath));
}


void DepartmentManager::stop()
{
    if (!m_running) return;
    m_running = false;
    save();
}
