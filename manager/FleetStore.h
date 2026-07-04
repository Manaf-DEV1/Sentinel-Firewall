// ============================================================================
//  SentinelManager — FleetStore
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  The central manager's data model for the managed fleet: enrolled appliances
//  (with their last status/health), policies, and policy assignment. Pure logic,
//  no HTTP — JSON-persisted and thread-safe. The appliance key is never stored
//  in the clear; only a salted SHA-256 hash is kept.
// ============================================================================
#pragma once

#include <QObject>
#include <QString>
#include <QHash>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>

struct Appliance {
    QString     id;
    QString     hostname;
    QString     version;
    QString     keyHash;        // salted SHA-256 of the issued appliance_key
    QString     keySalt;
    QDateTime   enrolledAt;
    QDateTime   lastSeen;
    QVariantMap lastStatus;     // most recent heartbeat payload
    QString     assignedPolicyId;
};

struct Policy {
    QString     id;
    QString     name;
    QVariantMap body;           // structured config (engine toggles / SIEM targets / rules…)
    QDateTime   createdAt;
};

class FleetStore : public QObject {
    Q_OBJECT
public:
    explicit FleetStore(QObject* parent = nullptr);

    void setPersistPath(const QString& path);
    void setEnrollmentToken(const QString& token);   // shared one-time secret for new appliances
    void setOnlineWindowSec(int s);                  // last-seen freshness for "online"
    void load();

    // ── Appliance-facing ──
    bool        validateEnrollToken(const QString& token) const;
    // Enrolls (or re-keys) an appliance; returns the cleartext appliance_key ONCE.
    QString     enroll(const QString& applianceId, const QString& hostname, const QString& version);
    bool        authenticate(const QString& applianceId, const QString& bearerKey) const;
    void        recordHeartbeat(const QString& applianceId, const QVariantMap& status);
    // {policy_id, policy} for this appliance, or empty if none assigned.
    QVariantMap policyFor(const QString& applianceId) const;

    // ── Operator-facing ──
    QVariantList appliances() const;                 // summary list (id/host/version/online/policy)
    QVariantMap  appliance(const QString& id) const; // full record incl. last status
    QString      upsertPolicy(const QString& name, const QVariantMap& body); // returns policy_id
    QVariantList policies() const;
    bool         assignPolicy(const QString& applianceIdOrStar, const QString& policyId);
    QVariantMap  health() const;                     // counts for the console

signals:
    void logMessage(const QString& level, const QString& msg);

private:
    void   saveLocked() const;                       // call with m_mutex held
    bool   isOnline(const Appliance& a) const;

    mutable QMutex            m_mutex;
    QString                   m_persistPath;
    QString                   m_enrollToken;
    int                       m_onlineWindowSec = 180;
    QHash<QString, Appliance> m_appliances;
    QHash<QString, Policy>    m_policies;
};
