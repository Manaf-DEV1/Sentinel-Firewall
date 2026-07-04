// ============================================================================
//  SentinelManager — FleetStore
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "FleetStore.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QUuid>
#include <QFile>
#include <QDir>
#include <QFileInfo>

static QString randomHex(int bytes)
{
    QByteArray b(bytes, 0);
    for (int i = 0; i < bytes; ++i)
        b[i] = static_cast<char>(QRandomGenerator::system()->bounded(256));
    return QString::fromLatin1(b.toHex());
}

static QString hashKey(const QString& key, const QString& salt)
{
    return QString::fromLatin1(
        QCryptographicHash::hash((salt + ":" + key).toUtf8(), QCryptographicHash::Sha256).toHex());
}

FleetStore::FleetStore(QObject* parent) : QObject(parent) {}

void FleetStore::setPersistPath(const QString& path)     { QMutexLocker lk(&m_mutex); m_persistPath = path; }
void FleetStore::setEnrollmentToken(const QString& t)    { QMutexLocker lk(&m_mutex); m_enrollToken = t; }
void FleetStore::setOnlineWindowSec(int s)               { QMutexLocker lk(&m_mutex); m_onlineWindowSec = qMax(30, s); }

bool FleetStore::validateEnrollToken(const QString& token) const
{
    QMutexLocker lk(&m_mutex);
    if (m_enrollToken.isEmpty()) return false;          // no token configured ⇒ refuse all enrollment
    // length-independent compare
    const QByteArray a = token.toUtf8(), b = m_enrollToken.toUtf8();
    if (a.size() != b.size()) return false;
    int diff = 0; for (int i = 0; i < a.size(); ++i) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

QString FleetStore::enroll(const QString& applianceId, const QString& hostname, const QString& version)
{
    const QString key  = randomHex(32);                 // 256-bit appliance key (returned once)
    const QString salt = randomHex(8);
    QMutexLocker lk(&m_mutex);
    Appliance& a = m_appliances[applianceId];
    a.id        = applianceId;
    a.hostname  = hostname;
    a.version   = version;
    a.keySalt   = salt;
    a.keyHash   = hashKey(key, salt);
    if (!a.enrolledAt.isValid()) a.enrolledAt = QDateTime::currentDateTimeUtc();
    a.lastSeen  = QDateTime::currentDateTimeUtc();
    saveLocked();
    return key;
}

bool FleetStore::authenticate(const QString& applianceId, const QString& bearerKey) const
{
    QMutexLocker lk(&m_mutex);
    auto it = m_appliances.constFind(applianceId);
    if (it == m_appliances.constEnd() || it->keyHash.isEmpty()) return false;
    const QString want = it->keyHash;
    const QString got  = hashKey(bearerKey, it->keySalt);
    if (want.size() != got.size()) return false;
    int diff = 0; for (int i = 0; i < want.size(); ++i) diff |= (want[i].unicode() ^ got[i].unicode());
    return diff == 0;
}

void FleetStore::recordHeartbeat(const QString& applianceId, const QVariantMap& status)
{
    QMutexLocker lk(&m_mutex);
    auto it = m_appliances.find(applianceId);
    if (it == m_appliances.end()) return;
    it->lastSeen   = QDateTime::currentDateTimeUtc();
    it->lastStatus = status;
    saveLocked();
}

QVariantMap FleetStore::policyFor(const QString& applianceId) const
{
    QMutexLocker lk(&m_mutex);
    auto it = m_appliances.constFind(applianceId);
    if (it == m_appliances.constEnd() || it->assignedPolicyId.isEmpty()) return {};
    auto pit = m_policies.constFind(it->assignedPolicyId);
    if (pit == m_policies.constEnd()) return {};
    return QVariantMap{ {"policy_id", pit->id}, {"policy", pit->body} };
}

bool FleetStore::isOnline(const Appliance& a) const
{
    return a.lastSeen.isValid() &&
           a.lastSeen.secsTo(QDateTime::currentDateTimeUtc()) <= m_onlineWindowSec;
}

QVariantList FleetStore::appliances() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const Appliance& a : m_appliances) {
        out.append(QVariantMap{
            {"id", a.id}, {"hostname", a.hostname}, {"version", a.version},
            {"online", isOnline(a)},
            {"last_seen", a.lastSeen.isValid() ? a.lastSeen.toString(Qt::ISODate) : QString()},
            {"enrolled_at", a.enrolledAt.isValid() ? a.enrolledAt.toString(Qt::ISODate) : QString()},
            {"policy_id", a.assignedPolicyId},
            // a couple of headline health numbers pulled from the last heartbeat
            {"threats_blocked", a.lastStatus.value("threats_blocked")},
            {"uptime_seconds",  a.lastStatus.value("uptime_seconds")},
        });
    }
    return out;
}

QVariantMap FleetStore::appliance(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    auto it = m_appliances.constFind(id);
    if (it == m_appliances.constEnd()) return {};
    return QVariantMap{
        {"id", it->id}, {"hostname", it->hostname}, {"version", it->version},
        {"online", isOnline(*it)},
        {"last_seen", it->lastSeen.isValid() ? it->lastSeen.toString(Qt::ISODate) : QString()},
        {"enrolled_at", it->enrolledAt.isValid() ? it->enrolledAt.toString(Qt::ISODate) : QString()},
        {"policy_id", it->assignedPolicyId},
        {"status", it->lastStatus},
    };
}

QString FleetStore::upsertPolicy(const QString& name, const QVariantMap& body)
{
    QMutexLocker lk(&m_mutex);
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    Policy p; p.id = id; p.name = name; p.body = body; p.createdAt = QDateTime::currentDateTimeUtc();
    m_policies.insert(id, p);
    saveLocked();
    return id;
}

QVariantList FleetStore::policies() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const Policy& p : m_policies)
        out.append(QVariantMap{ {"id", p.id}, {"name", p.name},
                                {"created_at", p.createdAt.toString(Qt::ISODate)} });
    return out;
}

bool FleetStore::assignPolicy(const QString& applianceIdOrStar, const QString& policyId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_policies.contains(policyId)) return false;
    if (applianceIdOrStar == "*") {
        for (Appliance& a : m_appliances) a.assignedPolicyId = policyId;   // fleet-wide
    } else {
        auto it = m_appliances.find(applianceIdOrStar);
        if (it == m_appliances.end()) return false;
        it->assignedPolicyId = policyId;
    }
    saveLocked();
    return true;
}

QVariantMap FleetStore::health() const
{
    QMutexLocker lk(&m_mutex);
    int online = 0;
    for (const Appliance& a : m_appliances) if (isOnline(a)) ++online;
    return QVariantMap{
        {"appliances_total",  m_appliances.size()},
        {"appliances_online", online},
        {"policies",          m_policies.size()},
    };
}

void FleetStore::saveLocked() const
{
    if (m_persistPath.isEmpty()) return;
    QJsonArray apps;
    for (const Appliance& a : m_appliances) {
        apps.append(QJsonObject{
            {"id", a.id}, {"hostname", a.hostname}, {"version", a.version},
            {"key_hash", a.keyHash}, {"key_salt", a.keySalt},
            {"enrolled_at", a.enrolledAt.toString(Qt::ISODate)},
            {"last_seen", a.lastSeen.toString(Qt::ISODate)},
            {"assigned_policy_id", a.assignedPolicyId},
            {"last_status", QJsonObject::fromVariantMap(a.lastStatus)},
        });
    }
    QJsonArray pols;
    for (const Policy& p : m_policies) {
        pols.append(QJsonObject{
            {"id", p.id}, {"name", p.name},
            {"created_at", p.createdAt.toString(Qt::ISODate)},
            {"body", QJsonObject::fromVariantMap(p.body)},
        });
    }
    const QJsonObject root{ {"appliances", apps}, {"policies", pols} };
    QDir().mkpath(QFileInfo(m_persistPath).absolutePath());
    QFile f(m_persistPath);
    if (f.open(QFile::WriteOnly | QFile::Truncate)) {
        f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
        f.close();
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);   // 0600 — holds key hashes
    }
}

void FleetStore::load()
{
    QString path;
    { QMutexLocker lk(&m_mutex); path = m_persistPath; }
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return;
    const QJsonObject root = QJsonDocument::fromJson(f.readAll()).object();
    f.close();
    QMutexLocker lk(&m_mutex);
    m_appliances.clear();
    m_policies.clear();
    for (const QJsonValue& v : root.value("appliances").toArray()) {
        const QJsonObject o = v.toObject();
        Appliance a;
        a.id = o.value("id").toString();
        a.hostname = o.value("hostname").toString();
        a.version = o.value("version").toString();
        a.keyHash = o.value("key_hash").toString();
        a.keySalt = o.value("key_salt").toString();
        a.enrolledAt = QDateTime::fromString(o.value("enrolled_at").toString(), Qt::ISODate);
        a.lastSeen = QDateTime::fromString(o.value("last_seen").toString(), Qt::ISODate);
        a.assignedPolicyId = o.value("assigned_policy_id").toString();
        a.lastStatus = o.value("last_status").toObject().toVariantMap();
        if (!a.id.isEmpty()) m_appliances.insert(a.id, a);
    }
    for (const QJsonValue& v : root.value("policies").toArray()) {
        const QJsonObject o = v.toObject();
        Policy p;
        p.id = o.value("id").toString();
        p.name = o.value("name").toString();
        p.createdAt = QDateTime::fromString(o.value("created_at").toString(), Qt::ISODate);
        p.body = o.value("body").toObject().toVariantMap();
        if (!p.id.isEmpty()) m_policies.insert(p.id, p);
    }
    emit logMessage("INFO", QString("[Manager] Loaded %1 appliance(s), %2 policy(ies) from %3")
                    .arg(m_appliances.size()).arg(m_policies.size()).arg(path));
}
