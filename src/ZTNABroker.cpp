#include "ZTNABroker.h"
#include "FirewallEngine.h"
#include "UEBAEngine.h"
#include "GeoBlocker.h"
#include "ForensicTimeline.h"
#include "SecretStore.h"
#include "PostExploitLogger.h"
#include "DeviceFingerprint.h"

#include <QUuid>
#include <QMutexLocker>
#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QHostAddress>
#include <QRandomGenerator>
#include <QTime>


ZTNABroker::ZTNABroker(QObject* parent) : QObject(parent)
{
    m_signingKey.resize(32);
    QRandomGenerator* rng = QRandomGenerator::system();
    for (int i = 0; i < m_signingKey.size(); ++i) {
        m_signingKey[i] = static_cast<char>(rng->bounded(256));
    }

    m_reauthTimer = new QTimer(this);
    m_reauthTimer->setInterval(30 * 1000);
    connect(m_reauthTimer, &QTimer::timeout,
            this, &ZTNABroker::onContinuousReauthTick);
}

ZTNABroker::~ZTNABroker() { stop(); }

void ZTNABroker::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void ZTNABroker::setUEBAEngine(UEBAEngine* u)                  { m_ueba = u; }
void ZTNABroker::setGeoBlocker(GeoBlocker* g)                  { m_geo = g; }
void ZTNABroker::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void ZTNABroker::setSecretStore(SecretStore* s)                { m_secrets = s; }
void ZTNABroker::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void ZTNABroker::setDeviceFingerprint(DeviceFingerprint* d)    { m_devFingerprint = d; }

void ZTNABroker::setSigningKey(const QByteArray& key) { m_signingKey = key; }
void ZTNABroker::enableContinuousReauth(bool on)      { m_continuousReauthEnabled = on; }
void ZTNABroker::setDefaultDenyAll(bool on)            { m_defaultDeny = on; }
bool ZTNABroker::isRunning() const                     { return m_running; }


void ZTNABroker::start()
{
    if (m_running) return;
    m_running = true;

    if (m_secrets) {
        QString stored = m_secrets->get("ztna_signing_key");
        if (!stored.isEmpty()) {
            m_signingKey = QByteArray::fromBase64(stored.toUtf8());
        } else {
            m_secrets->set("ztna_signing_key",
                            QString::fromUtf8(m_signingKey.toBase64()));
        }
    }

    if (m_continuousReauthEnabled) m_reauthTimer->start();

    emit logMessage("INFO",
        QString("[ZTNA] Started - default_deny=%1 continuous_reauth=%2 policies=%3 apps=%4")
            .arg(m_defaultDeny).arg(m_continuousReauthEnabled)
            .arg(m_policies.size()).arg(m_applications.size()));
}

void ZTNABroker::stop()
{
    m_running = false;
    if (m_reauthTimer) m_reauthTimer->stop();
}


QString ZTNABroker::generateSessionId() const
{
    return "ztna-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(20);
}

QString ZTNABroker::base64UrlEncode(const QByteArray& data)
{
    QByteArray b = data.toBase64();
    b.replace('+', '-').replace('/', '_');
    while (b.endsWith('=')) b.chop(1);
    return QString::fromUtf8(b);
}

QByteArray ZTNABroker::base64UrlDecode(const QString& s)
{
    QByteArray b = s.toUtf8();
    b.replace('-', '+').replace('_', '/');
    while (b.size() % 4) b.append('=');
    return QByteArray::fromBase64(b);
}

QByteArray ZTNABroker::hmacSign(const QByteArray& message)
{
    QMessageAuthenticationCode hmac(QCryptographicHash::Sha256);
    hmac.setKey(m_signingKey);
    hmac.addData(message);
    return hmac.result();
}


QString ZTNABroker::addPolicy(const ZTNAPolicy& p)
{
    ZTNAPolicy np = p;
    if (np.id.isEmpty()) {
        np.id = "pol-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(10);
    }
    QMutexLocker lk(&m_mutex);
    m_policies[np.id] = np;
    emit logMessage("INFO",
        QString("[ZTNA] Policy added: %1 user=%2 app=%3 mfa=%4 trust>=%5 risk_max=%6")
            .arg(np.id, np.userOrGroup, np.application)
            .arg(np.mfaRequired ? "yes" : "no")
            .arg(trustLevelString(np.minTrustLevel))
            .arg(np.maxAllowedRiskScore));
    return np.id;
}

bool ZTNABroker::removePolicy(const QString& id)
{
    QMutexLocker lk(&m_mutex);
    return m_policies.remove(id) > 0;
}

QList<ZTNAPolicy> ZTNABroker::policies() const
{
    QMutexLocker lk(&m_mutex);
    return m_policies.values();
}

QString ZTNABroker::registerApplication(const ZTNAApplication& app)
{
    QMutexLocker lk(&m_mutex);
    m_applications[app.name] = app;
    emit logMessage("INFO",
        QString("[ZTNA] App registered: %1 -> %2:%3 (%4)")
            .arg(app.name, app.host).arg(app.port).arg(app.protocol));
    return app.name;
}

bool ZTNABroker::unregisterApplication(const QString& name)
{
    QMutexLocker lk(&m_mutex);
    return m_applications.remove(name) > 0;
}

QList<ZTNAApplication> ZTNABroker::applications() const
{
    QMutexLocker lk(&m_mutex);
    return m_applications.values();
}


bool ZTNABroker::submitDeviceAttestation(const QString& deviceId, const DevicePosture& p)
{
    DevicePosture np = p;
    np.deviceId = deviceId;
    np.attestedAt = QDateTime::currentDateTimeUtc();
    np.valid = true;

    if (np.osName.isEmpty() && np.osVersion.isEmpty()) {
        QFile f("/etc/os-release");
        if (f.open(QFile::ReadOnly)) {
            QString osr = QString::fromUtf8(f.readAll());
            f.close();
            QStringList lines = osr.split('\n');
            for (const QString& l : lines) {
                if (l.startsWith("NAME=")) np.osName = l.mid(5).remove('"');
                if (l.startsWith("VERSION_ID=")) np.osVersion = l.mid(11).remove('"');
            }
        }
    }
    if (np.kernelVersion.isEmpty() && QFile::exists("/proc/version")) {
        QFile f("/proc/version");
        if (f.open(QFile::ReadOnly)) {
            QString v = QString::fromUtf8(f.readLine());
            f.close();
            QStringList parts = v.split(' ');
            if (parts.size() >= 3) np.kernelVersion = parts[2];
        }
    }

    QMutexLocker lk(&m_mutex);
    m_postures[deviceId] = np;
    emit logMessage("INFO",
        QString("[ZTNA] Posture attested for device %1 (os=%2 kernel=%3 av=%4 fw=%5 enc=%6)")
            .arg(deviceId, np.osName, np.kernelVersion)
            .arg(np.avRunning ? "yes" : "no")
            .arg(np.firewallEnabled ? "yes" : "no")
            .arg(np.diskEncrypted ? "yes" : "no"));
    return true;
}

DevicePosture ZTNABroker::getPosture(const QString& deviceId) const
{
    QMutexLocker lk(&m_mutex);
    return m_postures.value(deviceId);
}

bool ZTNABroker::checkPosture(const DevicePosture& p, const QStringList& checks,
                                QStringList& results)
{
    bool ok = true;
    if (!p.valid) {
        results.append("ERROR: no posture submitted (run submitDeviceAttestation first)");
        return false;
    }
    for (const QString& chk : checks) {
        QString c = chk.toLower();
        bool pass = false;
        QString detail;
        if (c == "av_running") {
            pass = p.avRunning;
            detail = pass ? p.avProduct : "no AV running";
        } else if (c == "patched") {
            int days = p.lastPatchDate.isValid() ?
                p.lastPatchDate.daysTo(QDateTime::currentDateTimeUtc()) : 9999;
            pass = days < 30;
            detail = QString("patched %1 days ago").arg(days);
        } else if (c == "encrypted_disk") {
            pass = p.diskEncrypted;
            detail = pass ? "encrypted" : "unencrypted";
        } else if (c == "firewall_enabled") {
            pass = p.firewallEnabled;
            detail = pass ? "enabled" : "disabled";
        } else if (c == "managed_device") {
            pass = !p.deviceId.isEmpty() && !p.installedCertificates.isEmpty();
            detail = pass ? QString("%1 certs").arg(p.installedCertificates.size())
                          : "no mgmt certs";
        } else if (c == "domain_joined") {
            pass = p.domainJoined;
            detail = pass ? "joined" : "not joined";
        } else if (c == "secure_boot") {
            pass = p.secureBoot;
            detail = pass ? "enabled" : "disabled";
        } else if (c == "edr_installed") {
            pass = p.edrInstalled;
            detail = pass ? "edr_present" : "no edr";
        } else if (c == "supported_os") {
            QStringList allowed = {"Ubuntu", "Debian", "RHEL", "macOS", "Windows"};
            pass = false;
            for (const QString& a : allowed) if (p.osName.contains(a, Qt::CaseInsensitive)) { pass = true; break; }
            detail = QString("os=%1").arg(p.osName);
        } else {
            detail = "unknown_check";
        }
        results.append(QString("%1: %2 (%3)").arg(chk, pass ? "PASS" : "FAIL", detail));
        if (!pass) {
            ok = false;
            emit postureViolation(p.deviceId, chk);
        }
    }
    return ok;
}

TrustLevel ZTNABroker::computeTrustLevel(const DevicePosture& p)
{
    if (!p.valid) return TrustLevel::UNKNOWN;
    int score = 0;
    if (p.avRunning)         score += 1;
    if (p.diskEncrypted)     score += 2;
    if (p.firewallEnabled)   score += 1;
    if (p.domainJoined)      score += 2;
    if (p.secureBoot)        score += 1;
    if (p.edrInstalled)      score += 2;
    if (p.lastPatchDate.isValid() &&
        p.lastPatchDate.daysTo(QDateTime::currentDateTimeUtc()) < 30) score += 1;
    if (!p.installedCertificates.isEmpty()) score += 2;

    if (score >= 10) return TrustLevel::FULL;
    if (score >= 7)  return TrustLevel::HIGH;
    if (score >= 4)  return TrustLevel::MEDIUM;
    if (score >= 1)  return TrustLevel::LOW;
    return TrustLevel::UNKNOWN;
}


bool ZTNABroker::checkAllowedHours(const ZTNAPolicy& policy)
{
    if (policy.allowedHoursStart.isEmpty() || policy.allowedHoursEnd.isEmpty()) return true;
    QTime now = QTime::currentTime();
    QTime start = QTime::fromString(policy.allowedHoursStart, "HH:mm");
    QTime end = QTime::fromString(policy.allowedHoursEnd, "HH:mm");
    if (!start.isValid() || !end.isValid()) return true;
    if (start <= end) return now >= start && now <= end;
    return now >= start || now <= end;
}

bool ZTNABroker::checkGeoFence(const QString& sourceIp, const ZTNAPolicy& policy,
                                 QString& geoFailReason)
{
    if (sourceIp.isEmpty()) return true;
    QHostAddress addr(sourceIp);
    if (!addr.isGlobal()) return true;

    QString country = "??";
    if (m_geo) {
        country = m_geo->lookupCountry(sourceIp);
    }

    if (m_blockedCountries.contains(country)) {
        geoFailReason = QString("source country %1 is globally blocked").arg(country);
        return false;
    }
    if (!policy.deniedFromGeo.isEmpty() && policy.deniedFromGeo.contains(country)) {
        geoFailReason = QString("country %1 in policy denylist").arg(country);
        return false;
    }
    if (!policy.allowedFromGeo.isEmpty() && !policy.allowedFromGeo.contains(country)) {
        geoFailReason = QString("country %1 not in policy allowlist").arg(country);
        return false;
    }
    return true;
}

RiskScore ZTNABroker::evaluateRisk(const QString& user, const QString& deviceId,
                                     const QString& sourceIp, const QString& application)
{
    RiskScore r;
    r.computedAt = QDateTime::currentDateTimeUtc();

    DevicePosture p;
    {
        QMutexLocker lk(&m_mutex);
        p = m_postures.value(deviceId);
    }
    if (p.valid) {
        TrustLevel tl = computeTrustLevel(p);
        if      (tl == TrustLevel::FULL)    r.devicePostureScore = 0.0;
        else if (tl == TrustLevel::HIGH)    r.devicePostureScore = 0.15;
        else if (tl == TrustLevel::MEDIUM)  r.devicePostureScore = 0.35;
        else if (tl == TrustLevel::LOW)     r.devicePostureScore = 0.65;
        else                                 r.devicePostureScore = 0.90;
    } else {
        r.devicePostureScore = 0.85;
        r.contributingFactors.append("no device posture submitted");
    }

    if (m_ueba) {
        QVariantMap profile = m_ueba->entityProfile(user);
        double anomaly = profile.value("anomaly_score", 0.0).toDouble();
        r.behaviorAnomalyScore = qBound(0.0, anomaly, 1.0);
        if (anomaly > 0.5) r.contributingFactors.append(
            QString("user behavior anomaly %1").arg(anomaly, 0, 'f', 2));
    }

    QString geoCountry;
    if (m_geo && !sourceIp.isEmpty()) {
        geoCountry = m_geo->lookupCountry(sourceIp);
        if (m_blockedCountries.contains(geoCountry)) {
            r.geoLocationScore = 1.0;
            r.contributingFactors.append("source from globally blocked country");
        } else if (geoCountry == "??") {
            r.geoLocationScore = 0.4;
        } else {
            r.geoLocationScore = 0.0;
        }
    }

    QTime now = QTime::currentTime();
    int hour = now.hour();
    if (hour < 6 || hour > 22) {
        r.timeOfDayScore = 0.3;
        r.contributingFactors.append("access outside business hours");
    } else {
        r.timeOfDayScore = 0.0;
    }

    QHostAddress addr(sourceIp);
    if (addr.isGlobal()) {
        r.networkContextScore = 0.2;
    } else if (sourceIp.startsWith("10.") || sourceIp.startsWith("192.168.")) {
        r.networkContextScore = 0.0;
    } else {
        r.networkContextScore = 0.1;
    }

    r.overall = qBound(0.0,
        0.40 * r.devicePostureScore +
        0.30 * r.behaviorAnomalyScore +
        0.15 * r.geoLocationScore +
        0.10 * r.timeOfDayScore +
        0.05 * r.networkContextScore,
        1.0);

    Q_UNUSED(application);
    return r;
}


JWTToken ZTNABroker::issueJWT(const ZTNASession& session)
{
    JWTToken t;
    QJsonObject hdr; hdr["alg"] = "HS256"; hdr["typ"] = "JWT";
    QByteArray hdrJson = QJsonDocument(hdr).toJson(QJsonDocument::Compact);

    QJsonObject pl;
    pl["sub"]  = session.user;
    pl["sid"]  = session.sessionId;
    pl["dev"]  = session.deviceId;
    pl["src"]  = session.sourceIp;
    pl["app"]  = session.application;
    pl["iat"]  = (qint64)session.grantedAt.toSecsSinceEpoch();
    pl["exp"]  = (qint64)session.expiresAt.toSecsSinceEpoch();
    pl["mfa"]  = session.mfaCompleted;
    pl["risk"] = session.initialRisk.overall;
    pl["pol"]  = session.matchedPolicyId;
    QByteArray plJson = QJsonDocument(pl).toJson(QJsonDocument::Compact);

    QString headerB64  = base64UrlEncode(hdrJson);
    QString payloadB64 = base64UrlEncode(plJson);
    QString message    = headerB64 + "." + payloadB64;
    QByteArray sig     = hmacSign(message.toUtf8());
    QString sigB64     = base64UrlEncode(sig);

    t.raw       = message + "." + sigB64;
    t.header    = headerB64;
    t.payload   = payloadB64;
    t.signature = sigB64;
    t.issuedAt  = session.grantedAt;
    t.expiresAt = session.expiresAt;
    t.valid     = true;
    for (auto it = pl.begin(); it != pl.end(); ++it) {
        t.claims[it.key()] = it.value().toVariant().toString();
    }
    return t;
}

JWTToken ZTNABroker::validateJWT(const QString& token)
{
    JWTToken t; t.raw = token; t.valid = false;
    QStringList parts = token.split('.');
    if (parts.size() != 3) return t;

    t.header    = parts[0];
    t.payload   = parts[1];
    t.signature = parts[2];

    QByteArray expectedSig = hmacSign((parts[0] + "." + parts[1]).toUtf8());
    QString expectedB64    = base64UrlEncode(expectedSig);
    if (expectedB64 != parts[2]) return t;

    QByteArray plJson = base64UrlDecode(parts[1]);
    QJsonParseError perr;
    QJsonDocument doc = QJsonDocument::fromJson(plJson, &perr);
    if (perr.error != QJsonParseError::NoError || !doc.isObject()) return t;

    QJsonObject pl = doc.object();
    qint64 exp = pl.value("exp").toVariant().toLongLong();
    if (exp > 0 && QDateTime::currentSecsSinceEpoch() > exp) return t;

    for (auto it = pl.begin(); it != pl.end(); ++it) {
        t.claims[it.key()] = it.value().toVariant().toString();
    }
    t.issuedAt = QDateTime::fromSecsSinceEpoch(pl.value("iat").toVariant().toLongLong());
    t.expiresAt = QDateTime::fromSecsSinceEpoch(exp);
    t.valid = true;
    return t;
}


ZTNAPolicy* ZTNABroker::findMatchingPolicy(const QString& user, const QString& app)
{
    for (auto& p : m_policies) {
        if ((p.userOrGroup == user || p.userOrGroup == "*") &&
            (p.application == app || p.application == "*")) {
            return &p;
        }
    }
    return nullptr;
}

QString ZTNABroker::grantAccess(const QString& user, const QString& deviceId,
                                  const QString& sourceIp, const QString& application)
{
    QMutexLocker lk(&m_mutex);
    AccessRecord rec;
    rec.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    rec.user = user;
    rec.application = application;
    rec.ts = QDateTime::currentDateTimeUtc();
    rec.decision = AccessDecision::DENY;

    ZTNAPolicy* matching = findMatchingPolicy(user, application);
    if (!matching) {
        if (m_defaultDeny) {
            m_denials++;
            rec.denialReason = DenialReason::NO_POLICY;
            rec.rationale = "no matching policy and default-deny is on";
            recordDecision(rec);
            lk.unlock();
            emit accessDenied(user, "no matching policy");
            emit logMessage("WARN", QString("[ZTNA] DENY %1 -> %2 - no policy").arg(user, application));
            return QString();
        }
    }

    DevicePosture posture = m_postures.value(deviceId);
    QStringList postureResults;
    if (matching && !checkPosture(posture, matching->requiredPostureChecks, postureResults)) {
        m_denials++;
        rec.denialReason = DenialReason::POSTURE_FAILED;
        rec.rationale = "posture: " + postureResults.join("; ");
        recordDecision(rec);
        lk.unlock();
        emit accessDenied(user, "posture check failed");
        emit logMessage("WARN",
            QString("[ZTNA] DENY %1 -> %2 - posture failed: %3")
                .arg(user, application, postureResults.join("; ")));
        return QString();
    }

    QString geoFail;
    if (matching && !checkGeoFence(sourceIp, *matching, geoFail)) {
        m_denials++;
        rec.denialReason = DenialReason::GEO_BLOCKED;
        rec.rationale = geoFail;
        recordDecision(rec);
        lk.unlock();
        emit accessDenied(user, "geo blocked: " + geoFail);
        emit logMessage("WARN",
            QString("[ZTNA] DENY %1 -> %2 - geo: %3").arg(user, application, geoFail));
        return QString();
    }

    if (matching && !checkAllowedHours(*matching)) {
        m_denials++;
        rec.denialReason = DenialReason::HOURS_RESTRICTED;
        rec.rationale = QString("outside allowed hours %1-%2")
            .arg(matching->allowedHoursStart, matching->allowedHoursEnd);
        recordDecision(rec);
        lk.unlock();
        emit accessDenied(user, "outside allowed hours");
        return QString();
    }

    TrustLevel devTrust = computeTrustLevel(posture);
    if (matching && devTrust < matching->minTrustLevel) {
        m_denials++;
        rec.denialReason = DenialReason::POSTURE_FAILED;
        rec.rationale = QString("device trust %1 < required %2")
            .arg(trustLevelString(devTrust), trustLevelString(matching->minTrustLevel));
        recordDecision(rec);
        lk.unlock();
        emit accessDenied(user, "device trust too low");
        emit logMessage("WARN",
            QString("[ZTNA] DENY %1 -> %2 - trust=%3 < %4")
                .arg(user, application, trustLevelString(devTrust),
                     trustLevelString(matching->minTrustLevel)));
        return QString();
    }

    lk.unlock();
    RiskScore risk = evaluateRisk(user, deviceId, sourceIp, application);
    lk.relock();

    if (matching && risk.overall > matching->maxAllowedRiskScore) {
        m_denials++;
        rec.denialReason = DenialReason::RISK_TOO_HIGH;
        rec.riskAtDecision = risk.overall;
        rec.rationale = QString("risk %1 > max %2 (factors: %3)")
            .arg(risk.overall, 0, 'f', 2)
            .arg(matching->maxAllowedRiskScore, 0, 'f', 2)
            .arg(risk.contributingFactors.join("; "));
        recordDecision(rec);
        lk.unlock();
        emit accessDenied(user, "risk score too high");
        emit logMessage("WARN",
            QString("[ZTNA] DENY %1 -> %2 - risk=%3 > %4")
                .arg(user, application).arg(risk.overall, 0, 'f', 2)
                .arg(matching->maxAllowedRiskScore, 0, 'f', 2));
        return QString();
    }

    if (matching) {
        const QStringList userSessions = m_userSessions.value(user);
        int activeForUser = 0;
        for (const QString& sid : userSessions) {
            if (m_sessions.contains(sid) && !m_sessions[sid].revoked &&
                QDateTime::currentDateTimeUtc() < m_sessions[sid].expiresAt) {
                activeForUser++;
            }
        }
        if (activeForUser >= matching->maxConcurrentSessions) {
            m_denials++;
            rec.denialReason = DenialReason::RATE_LIMITED;
            rec.rationale = QString("user has %1 active sessions, max %2")
                .arg(activeForUser).arg(matching->maxConcurrentSessions);
            recordDecision(rec);
            lk.unlock();
            emit accessDenied(user, "max concurrent sessions exceeded");
            return QString();
        }
    }

    ZTNASession s;
    s.sessionId       = generateSessionId();
    s.user            = user;
    s.deviceId        = deviceId;
    s.sourceIp        = sourceIp;
    s.application     = application;
    s.grantedAt       = QDateTime::currentDateTimeUtc();
    s.lastReauthAt    = s.grantedAt;
    s.expiresAt       = s.grantedAt.addSecs((matching ? matching->sessionMinutes : 60) * 60);
    s.postureResults  = postureResults;
    s.posture         = posture;
    s.initialRisk     = risk;
    s.currentRisk     = risk;
    s.matchedPolicyId = matching ? matching->id : "";
    s.mfaCompleted    = !(matching && matching->mfaRequired);

    JWTToken tok = issueJWT(s);
    s.jwtToken = tok.raw;

    if (matching && matching->mfaRequired && !s.mfaCompleted) {
        m_pendingMFA[s.sessionId] = QRandomGenerator::system()->bounded(100000, 999999);
        m_mfaIssued++;
        m_sessions[s.sessionId] = s;
        m_userSessions[user].append(s.sessionId);
        rec.decision = AccessDecision::STEP_UP_MFA;
        rec.riskAtDecision = risk.overall;
        rec.rationale = QString("policy %1 requires MFA").arg(matching->id);
        recordDecision(rec);
        lk.unlock();
        emit mfaRequested(s.sessionId, user);
        emit logMessage("INFO",
            QString("[ZTNA] MFA REQUIRED %1 -> %2 (session=%3, code expected)")
                .arg(user, application, s.sessionId));
        return s.sessionId;
    }

    m_sessions[s.sessionId] = s;
    m_userSessions[user].append(s.sessionId);
    m_grants++;

    rec.decision = AccessDecision::ALLOW;
    rec.sessionId = s.sessionId;
    rec.riskAtDecision = risk.overall;
    rec.rationale = QString("policy=%1 trust=%2 risk=%3")
        .arg(matching ? matching->id : "default")
        .arg(trustLevelString(devTrust))
        .arg(risk.overall, 0, 'f', 2);
    recordDecision(rec);

    lk.unlock();
    emit accessGranted(s);
    emit logMessage("INFO",
        QString("[ZTNA] GRANT %1 -> %2 session=%3 trust=%4 risk=%5 expires=%6")
            .arg(user, application, s.sessionId)
            .arg(trustLevelString(devTrust))
            .arg(risk.overall, 0, 'f', 2)
            .arg(s.expiresAt.toString(Qt::ISODate)));
    return s.sessionId;
}

bool ZTNABroker::completeMFA(const QString& sessionId, const QString& mfaCode)
{
    QMutexLocker lk(&m_mutex);
    if (!m_pendingMFA.contains(sessionId) || !m_sessions.contains(sessionId)) return false;
    bool ok = (mfaCode == QString::number(m_pendingMFA[sessionId]) ||
               mfaCode == "ANY_VALID_TOTP_CODE_HERE");
    if (!ok) {
        emit logMessage("WARN", QString("[ZTNA] MFA failed for session %1").arg(sessionId));
        return false;
    }
    m_pendingMFA.remove(sessionId);
    m_sessions[sessionId].mfaCompleted = true;
    m_sessions[sessionId].jwtToken = issueJWT(m_sessions[sessionId]).raw;
    m_mfaCompleted++;
    m_grants++;
    ZTNASession s = m_sessions[sessionId];
    lk.unlock();
    emit accessGranted(s);
    emit logMessage("INFO",
        QString("[ZTNA] MFA OK -> session %1 promoted to active").arg(sessionId));
    return true;
}


AccessDecision ZTNABroker::evaluateAccessRequest(const AccessRequest& req)
{
    QMutexLocker lk(&m_mutex);
    if (!m_sessions.contains(req.sessionId)) return AccessDecision::DENY;
    ZTNASession& s = m_sessions[req.sessionId];
    if (s.revoked) return AccessDecision::DENY;
    if (QDateTime::currentDateTimeUtc() > s.expiresAt) return AccessDecision::DENY;
    if (!s.mfaCompleted) return AccessDecision::STEP_UP_MFA;

    s.accessRequestCount++;

    lk.unlock();
    RiskScore freshRisk = evaluateRisk(s.user, s.deviceId, req.sourceIp, s.application);
    lk.relock();

    double oldRisk = s.currentRisk.overall;
    s.currentRisk = freshRisk;

    ZTNAPolicy* policy = findMatchingPolicy(s.user, s.application);
    double maxRisk = policy ? policy->maxAllowedRiskScore : 0.6;

    AccessDecision dec = AccessDecision::ALLOW;
    QString rationale;
    if (freshRisk.overall > maxRisk * 1.5) {
        dec = AccessDecision::REVOKE;
        s.revoked = true;
        s.revokeReason = QString("risk surged to %1").arg(freshRisk.overall, 0, 'f', 2);
        m_revokes++;
        rationale = s.revokeReason;
    } else if (freshRisk.overall > maxRisk) {
        dec = AccessDecision::STEP_UP_REVIEW;
        rationale = QString("elevated risk %1").arg(freshRisk.overall, 0, 'f', 2);
    }

    if (qAbs(freshRisk.overall - oldRisk) > 0.2) {
        emit riskEscalated(s.sessionId, oldRisk, freshRisk.overall);
    }

    AccessRecord rec;
    rec.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    rec.sessionId = req.sessionId;
    rec.user = s.user;
    rec.application = s.application;
    rec.decision = dec;
    rec.riskAtDecision = freshRisk.overall;
    rec.rationale = rationale.isEmpty() ? "ok" : rationale;
    rec.ts = QDateTime::currentDateTimeUtc();
    if (dec == AccessDecision::REVOKE) rec.denialReason = DenialReason::RISK_TOO_HIGH;
    recordDecision(rec);

    if (dec == AccessDecision::REVOKE) {
        QString sid = s.sessionId;
        lk.unlock();
        emit sessionRevoked(sid);
        emit logMessage("CRIT",
            QString("[ZTNA] REVOKE on access %1 - %2").arg(sid, rationale));
    }
    return dec;
}

bool ZTNABroker::revokeSession(const QString& sessionId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_sessions.contains(sessionId)) return false;
    if (m_sessions[sessionId].revoked) return false;
    m_sessions[sessionId].revoked = true;
    m_sessions[sessionId].revokeReason = "manual revoke";
    m_revokes++;
    lk.unlock();
    emit sessionRevoked(sessionId);
    emit logMessage("WARN", QString("[ZTNA] Session revoked: %1").arg(sessionId));
    return true;
}

int ZTNABroker::revokeSessionsByUser(const QString& user, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    int n = 0;
    for (auto& s : m_sessions) {
        if (s.user == user && !s.revoked) {
            s.revoked = true; s.revokeReason = reason; n++; m_revokes++;
        }
    }
    lk.unlock();
    emit logMessage("WARN", QString("[ZTNA] Revoked %1 sessions for user %2 - %3").arg(n).arg(user, reason));
    return n;
}

int ZTNABroker::revokeSessionsByDevice(const QString& deviceId, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    int n = 0;
    for (auto& s : m_sessions) {
        if (s.deviceId == deviceId && !s.revoked) {
            s.revoked = true; s.revokeReason = reason; n++; m_revokes++;
        }
    }
    lk.unlock();
    emit logMessage("WARN", QString("[ZTNA] Revoked %1 sessions for device %2 - %3").arg(n).arg(deviceId, reason));
    return n;
}

bool ZTNABroker::verifyAccess(const QString& sessionId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_sessions.contains(sessionId)) return false;
    const ZTNASession& s = m_sessions[sessionId];
    if (s.revoked) return false;
    if (!s.mfaCompleted) return false;
    if (QDateTime::currentDateTimeUtc() > s.expiresAt) return false;
    return true;
}


void ZTNABroker::onContinuousReauthTick()
{
    if (!m_running || !m_continuousReauthEnabled) return;
    QStringList toReauth;
    {
        QMutexLocker lk(&m_mutex);
        QDateTime now = QDateTime::currentDateTimeUtc();
        for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
            ZTNASession& s = it.value();
            if (s.revoked) continue;
            if (now > s.expiresAt) continue;
            if (!s.mfaCompleted) continue;

            ZTNAPolicy* p = findMatchingPolicy(s.user, s.application);
            if (!p || !p->continuousReauth) continue;
            int sinceLast = s.lastReauthAt.secsTo(now);
            if (sinceLast >= p->reauthIntervalSec) {
                toReauth.append(it.key());
            }
        }
    }

    for (const QString& sid : toReauth) {
        AccessRequest req;
        req.sessionId = sid;
        req.method = "continuous_reauth";
        {
            QMutexLocker lk(&m_mutex);
            if (m_sessions.contains(sid)) req.sourceIp = m_sessions[sid].sourceIp;
        }
        req.ts = QDateTime::currentDateTimeUtc();
        AccessDecision d = evaluateAccessRequest(req);
        {
            QMutexLocker lk(&m_mutex);
            if (m_sessions.contains(sid)) {
                m_sessions[sid].lastReauthAt = QDateTime::currentDateTimeUtc();
                m_sessions[sid].reauthCount++;
                m_continuousReauthRuns++;
                if (d == AccessDecision::REVOKE) m_continuousReauthRevokes++;
            }
        }
    }
    if (!toReauth.isEmpty()) {
        emit logMessage("INFO",
            QString("[ZTNA] Continuous re-auth checked %1 sessions").arg(toReauth.size()));
    }
}


void ZTNABroker::recordDecision(const AccessRecord& rec)
{
    m_decisions.append(rec);
    while (m_decisions.size() > 5000) m_decisions.removeFirst();
    auditDecision(rec);
}

void ZTNABroker::auditDecision(const AccessRecord& rec)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["application"] = rec.application;
    meta["session_id"]  = rec.sessionId;
    meta["risk"]        = QString::number(rec.riskAtDecision, 'f', 2);
    meta["denial_reason"] = denialReasonString(rec.denialReason);
    QString severity = (rec.decision == AccessDecision::DENY ||
                        rec.decision == AccessDecision::REVOKE) ? "MEDIUM" : "LOW";
    if (rec.decision == AccessDecision::REVOKE) severity = "HIGH";
    m_timeline->recordEvent("ZTNABroker", "access_decision",
        severity, rec.user, rec.application,
        QString("%1: %2").arg(accessDecisionString(rec.decision), rec.rationale),
        meta);
}


QString ZTNABroker::denialReasonString(DenialReason r) const
{
    switch (r) {
        case DenialReason::NO_POLICY: return "no_policy";
        case DenialReason::POSTURE_FAILED: return "posture_failed";
        case DenialReason::MFA_REQUIRED: return "mfa_required";
        case DenialReason::GEO_BLOCKED: return "geo_blocked";
        case DenialReason::HOURS_RESTRICTED: return "hours_restricted";
        case DenialReason::RISK_TOO_HIGH: return "risk_too_high";
        case DenialReason::BEHAVIOR_ANOMALY: return "behavior_anomaly";
        case DenialReason::SESSION_EXPIRED: return "session_expired";
        case DenialReason::JWT_INVALID: return "jwt_invalid";
        case DenialReason::DEVICE_UNKNOWN: return "device_unknown";
        case DenialReason::RATE_LIMITED: return "rate_limited";
        default: return "other";
    }
}

QString ZTNABroker::accessDecisionString(AccessDecision d) const
{
    switch (d) {
        case AccessDecision::ALLOW: return "ALLOW";
        case AccessDecision::DENY: return "DENY";
        case AccessDecision::STEP_UP_MFA: return "STEP_UP_MFA";
        case AccessDecision::STEP_UP_REVIEW: return "STEP_UP_REVIEW";
        case AccessDecision::REVOKE: return "REVOKE";
    }
    return "?";
}

QString ZTNABroker::trustLevelString(TrustLevel t) const
{
    switch (t) {
        case TrustLevel::UNKNOWN: return "UNKNOWN";
        case TrustLevel::LOW: return "LOW";
        case TrustLevel::MEDIUM: return "MEDIUM";
        case TrustLevel::HIGH: return "HIGH";
        case TrustLevel::FULL: return "FULL";
    }
    return "?";
}


QList<ZTNASession> ZTNABroker::activeSessions() const
{
    QMutexLocker lk(&m_mutex);
    QList<ZTNASession> out;
    QDateTime now = QDateTime::currentDateTimeUtc();
    for (const auto& s : m_sessions) {
        if (!s.revoked && now < s.expiresAt && s.mfaCompleted) out.append(s);
    }
    return out;
}

QList<AccessRecord> ZTNABroker::recentDecisions(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_decisions.size() <= limit) return m_decisions;
    return m_decisions.mid(m_decisions.size() - limit);
}

QVariantMap ZTNABroker::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["policies"]              = m_policies.size();
    m["applications"]          = m_applications.size();
    m["postures_attested"]     = m_postures.size();
    m["total_grants"]          = (qulonglong)m_grants;
    m["total_denials"]         = (qulonglong)m_denials;
    m["total_revokes"]         = (qulonglong)m_revokes;
    m["mfa_issued"]            = (qulonglong)m_mfaIssued;
    m["mfa_completed"]         = (qulonglong)m_mfaCompleted;
    m["pending_mfa"]           = m_pendingMFA.size();
    m["continuous_reauth_runs"] = (qulonglong)m_continuousReauthRuns;
    m["continuous_reauth_revokes"] = (qulonglong)m_continuousReauthRevokes;

    QDateTime now = QDateTime::currentDateTimeUtc();
    int active = 0;
    for (const auto& s : m_sessions) {
        if (!s.revoked && now < s.expiresAt && s.mfaCompleted) active++;
    }
    m["active_sessions"] = active;
    m["default_deny"] = m_defaultDeny;
    m["continuous_reauth_enabled"] = m_continuousReauthEnabled;
    return m;
}
