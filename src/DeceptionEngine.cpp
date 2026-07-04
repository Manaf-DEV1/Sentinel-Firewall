// ============================================================================
//  SentinelFirewall v9.13
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DeceptionEngine.h"
#include "FirewallEngine.h"
#include "XDREngine.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"

#include <QFile>
#include <QFileInfo>
#include <QUuid>
#include <QMutexLocker>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QRandomGenerator>


DeceptionEngine::DeceptionEngine(QObject* parent) : QObject(parent)
{
    m_watcher = new QFileSystemWatcher(this);
    connect(m_watcher, &QFileSystemWatcher::fileChanged,
            this, &DeceptionEngine::onFsChange);
    connect(m_watcher, &QFileSystemWatcher::directoryChanged,
            this, &DeceptionEngine::onFsChange);

    m_fsCheckTimer = new QTimer(this);
    connect(m_fsCheckTimer, &QTimer::timeout,
            this, &DeceptionEngine::onFsAccessCheck);

    m_rotationTimer = new QTimer(this);
    connect(m_rotationTimer, &QTimer::timeout,
            this, &DeceptionEngine::onRotationTimer);
}

DeceptionEngine::~DeceptionEngine() { stop(); }

void DeceptionEngine::setFirewallEngine(FirewallEngine* fw)         { m_fw = fw; }
void DeceptionEngine::setXDREngine(XDREngine* x)                     { m_xdr = x; }
void DeceptionEngine::setForensicTimeline(ForensicTimeline* t)       { m_timeline = t; }
void DeceptionEngine::setPostExploitLogger(PostExploitLogger* p)     { m_postExploit = p; }
void DeceptionEngine::setDNSFirewall(DNSFirewall* d)                  { m_dnsFw = d; }

void DeceptionEngine::setPersistencePath(const QString& p)            { m_persistencePath = p; }
void DeceptionEngine::setDecoyRoot(const QString& p)                  { m_decoyRoot = p; }
void DeceptionEngine::setCanaryDomain(const QString& d)               { m_canaryDomain = d; }
void DeceptionEngine::setCanaryWebbugBase(const QString& u)           { m_webbugBase = u; }
void DeceptionEngine::setFsCheckIntervalSec(int sec)                  { m_fsCheckIntervalSec = sec; }
void DeceptionEngine::setRotateInterval(int hours)                    { m_rotateIntervalHours = hours; }

bool DeceptionEngine::isRunning() const { return m_running; }


QString DeceptionEngine::generateId() const
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
}


QString DeceptionEngine::typeToString(HoneytokenType t) const
{
    switch (t) {
        case HoneytokenType::CREDENTIAL:        return "credential";
        case HoneytokenType::API_KEY:           return "api_key";
        case HoneytokenType::SSH_KEY:           return "ssh_key";
        case HoneytokenType::AWS_KEY:           return "aws_key";
        case HoneytokenType::GIT_TOKEN:         return "git_token";
        case HoneytokenType::SLACK_WEBHOOK:     return "slack_webhook";
        case HoneytokenType::JWT:               return "jwt";
        case HoneytokenType::K8S_SA_TOKEN:      return "k8s_sa_token";
        case HoneytokenType::DOCKER_TOKEN:      return "docker_token";
        case HoneytokenType::JIRA_TOKEN:        return "jira_token";
        case HoneytokenType::DATABASE_URL:      return "database_url";
        case HoneytokenType::DNS_CANARY:        return "dns_canary";
        case HoneytokenType::WEB_BUG:           return "web_bug";
        case HoneytokenType::HONEYFILE:         return "honeyfile";
        case HoneytokenType::BREADCRUMB:        return "breadcrumb";
        case HoneytokenType::FAKE_ADMIN_SHARE:  return "admin_share";
        case HoneytokenType::FAKE_DOCUMENT:     return "document";
        default:                                  return "unknown";
    }
}


HoneytokenType DeceptionEngine::stringToType(const QString& s) const
{
    if (s == "credential")      return HoneytokenType::CREDENTIAL;
    if (s == "api_key")         return HoneytokenType::API_KEY;
    if (s == "ssh_key")         return HoneytokenType::SSH_KEY;
    if (s == "aws_key")         return HoneytokenType::AWS_KEY;
    if (s == "git_token")       return HoneytokenType::GIT_TOKEN;
    if (s == "slack_webhook")   return HoneytokenType::SLACK_WEBHOOK;
    if (s == "jwt")             return HoneytokenType::JWT;
    if (s == "k8s_sa_token")    return HoneytokenType::K8S_SA_TOKEN;
    if (s == "docker_token")    return HoneytokenType::DOCKER_TOKEN;
    if (s == "jira_token")      return HoneytokenType::JIRA_TOKEN;
    if (s == "database_url")    return HoneytokenType::DATABASE_URL;
    if (s == "dns_canary")      return HoneytokenType::DNS_CANARY;
    if (s == "web_bug")         return HoneytokenType::WEB_BUG;
    if (s == "honeyfile")       return HoneytokenType::HONEYFILE;
    if (s == "breadcrumb")      return HoneytokenType::BREADCRUMB;
    if (s == "admin_share")     return HoneytokenType::FAKE_ADMIN_SHARE;
    if (s == "document")        return HoneytokenType::FAKE_DOCUMENT;
    return HoneytokenType::UNKNOWN_TYPE;
}


QString DeceptionEngine::severityToString(TripwireSeverity s) const
{
    switch (s) {
        case TripwireSeverity::INFO:     return "INFO";
        case TripwireSeverity::LOW:      return "LOW";
        case TripwireSeverity::MEDIUM:   return "MEDIUM";
        case TripwireSeverity::HIGH:     return "HIGH";
        case TripwireSeverity::CRITICAL: return "CRITICAL";
    }
    return "?";
}


QString DeceptionEngine::writeTokenFile(const QString& path, const QString& content, bool restrictPerms)
{
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) {
        emit logMessage("WARN", QString("[Deception] Cannot write %1").arg(path));
        return QString();
    }
    f.write(content.toUtf8());
    f.close();
    if (restrictPerms) {
        QFile::setPermissions(path,
            QFile::ReadOwner | QFile::WriteOwner |
            QFile::ReadGroup | QFile::ReadOther);
    }
    return path;
}


void DeceptionEngine::sampleAccessTimes(Honeytoken& t)
{
    if (t.location.isEmpty()) return;
    QFileInfo fi(t.location);
    if (!fi.exists()) return;
    t.lastAccessAtimeMs = fi.lastRead().toMSecsSinceEpoch();
    t.lastAccessMtimeMs = fi.lastModified().toMSecsSinceEpoch();
}


QString DeceptionEngine::fakeAWSAccessKey() const
{
    QString chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    QString out = "AKIA";
    for (int i = 0; i < 16; ++i) {
        out.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
    }
    return out;
}


QString DeceptionEngine::fakeAWSSecretKey() const
{
    QString chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    QString out;
    for (int i = 0; i < 40; ++i) {
        out.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
    }
    return out;
}


QString DeceptionEngine::fakeGithubToken() const
{
    QString chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    QString out = "ghp_";
    for (int i = 0; i < 36; ++i) {
        out.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
    }
    return out;
}


QString DeceptionEngine::fakeSlackWebhookValue() const
{
    QString chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    auto seg = [&](int n) {
        QString s;
        for (int i = 0; i < n; ++i) s.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
        return s;
    };
    return QString("https://hooks.slack.com/services/T%1/B%2/%3").arg(seg(10), seg(10), seg(24));
}


QString DeceptionEngine::fakeJWT() const
{
    QJsonObject header; header["alg"] = "HS256"; header["typ"] = "JWT";
    QJsonObject claim;
    claim["sub"] = "admin-trap-" + generateId();
    claim["iss"] = "sentinel-trap";
    claim["iat"] = QDateTime::currentSecsSinceEpoch();
    claim["exp"] = QDateTime::currentSecsSinceEpoch() + 86400 * 365;
    claim["roles"] = QJsonArray({"admin", "superuser"});
    QByteArray h = QJsonDocument(header).toJson(QJsonDocument::Compact).toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    QByteArray c = QJsonDocument(claim).toJson(QJsonDocument::Compact).toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    QByteArray sig = QCryptographicHash::hash(h + "." + c, QCryptographicHash::Sha256)
        .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    return QString::fromUtf8(h + "." + c + "." + sig);
}


QString DeceptionEngine::fakeK8sToken() const
{
    QString chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    QString out;
    for (int i = 0; i < 192; ++i) {
        out.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
    }
    return out;
}


QString DeceptionEngine::plantFakeCredential(const QString& location, const QString& username, const QString& password)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::CREDENTIAL;
    t.typeStr = "credential";
    t.value = QString("%1:%2").arg(username, password);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = QString("Fake DB credential for user '%1'").arg(username);
    QString content = QString(
        "# Production Database Connection\n"
        "# Last updated: %1\n"
        "DB_USER=%2\n"
        "DB_PASS=%3\n"
        "DB_HOST=10.0.0.99\n"
        "DB_PORT=5432\n"
        "DB_NAME=customer_data\n"
    ).arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate), username, password);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    emit logMessage("INFO",
        QString("[Deception] Planted credential at %1 (id=%2)").arg(location, t.id));
    return t.id;
}


QString DeceptionEngine::plantFakeAPIKey(const QString& location, const QString& service)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::API_KEY;
    t.typeStr = "api_key";
    QString prefix;
    if      (service.toLower() == "stripe")   prefix = "sk_live_";
    else if (service.toLower() == "openai")   prefix = "sk-";
    else if (service.toLower() == "twilio")   prefix = "SK";
    else if (service.toLower() == "sendgrid") prefix = "SG.";
    else prefix = service.toUpper() + "_";
    t.value = prefix + generateId() + generateId().left(8);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = QString("Fake %1 API key").arg(service);
    QString content = QString(
        "# %1 API Configuration\n"
        "%1_API_KEY=%2\n"
        "%1_API_VERSION=v2\n"
    ).arg(service.toUpper(), t.value);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    emit logMessage("INFO",
        QString("[Deception] Planted %1 API key at %2 (id=%3)")
            .arg(service, location, t.id));
    return t.id;
}


QString DeceptionEngine::plantFakeSSHKey(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::SSH_KEY;
    t.typeStr = "ssh_key";
    t.value = QString("ssh-rsa-trap-%1").arg(t.id);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = "Fake OpenSSH private key";
    QString fakeKey;
    QString chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+";
    for (int line = 0; line < 24; ++line) {
        QString l;
        for (int c = 0; c < 70; ++c) {
            l.append(chars[QRandomGenerator::global()->bounded(chars.length())]);
        }
        fakeKey += l + "\n";
    }
    QString content =
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n"
        + fakeKey +
        QString("TRAP_TOKEN_%1\n").arg(t.id) +
        "-----END OPENSSH PRIVATE KEY-----\n";
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeAWSKey(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::AWS_KEY;
    t.typeStr = "aws_key";
    t.value = fakeAWSAccessKey();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = "Fake AWS access key";
    QString content = QString(
        "[default]\n"
        "aws_access_key_id = %1\n"
        "aws_secret_access_key = %2\n"
        "region = us-east-1\n"
        "\n"
        "[production]\n"
        "aws_access_key_id = %3\n"
        "aws_secret_access_key = %4\n"
        "region = eu-west-1\n"
    ).arg(t.value, fakeAWSSecretKey(), fakeAWSAccessKey(), fakeAWSSecretKey());
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeGitToken(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::GIT_TOKEN;
    t.typeStr = "git_token";
    t.value = fakeGithubToken();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = "Fake GitHub personal access token";
    QString content = QString("machine github.com\nlogin sentinel-bot\npassword %1\n").arg(t.value);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeSlackWebhook(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::SLACK_WEBHOOK;
    t.typeStr = "slack_webhook";
    t.value = fakeSlackWebhookValue();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Fake Slack incoming webhook";
    writeTokenFile(location, QString("SLACK_WEBHOOK_URL=%1\n").arg(t.value));
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeJWT(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::JWT;
    t.typeStr = "jwt";
    t.value = fakeJWT();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Fake admin JWT (1-year expiry)";
    writeTokenFile(location, QString("# Admin token (do not commit!)\nADMIN_JWT=%1\n").arg(t.value));
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeK8sSAToken(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::K8S_SA_TOKEN;
    t.typeStr = "k8s_sa_token";
    t.value = fakeK8sToken();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = "Fake Kubernetes service account token";
    writeTokenFile(location, t.value);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeDockerToken(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::DOCKER_TOKEN;
    t.typeStr = "docker_token";
    t.value = "dckr_pat_" + generateId() + generateId();
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Fake Docker Hub PAT";
    QString content = QString(
        "{\n  \"auths\": {\n    \"https://index.docker.io/v1/\": {\n"
        "      \"auth\": \"%1\"\n    }\n  }\n}\n").arg(QString::fromUtf8(("sentinel-bot:" + t.value).toUtf8().toBase64()));
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeJiraToken(const QString& location)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::JIRA_TOKEN;
    t.typeStr = "jira_token";
    t.value = "ATATT" + generateId() + generateId().left(6);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Fake Atlassian Jira API token";
    QString content = QString(
        "[jira]\nemail=sentinel.bot@example.com\napi_token=%1\nbase_url=https://example.atlassian.net\n"
    ).arg(t.value);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeDatabaseURL(const QString& location, const QString& dbType)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::DATABASE_URL;
    t.typeStr = "database_url";
    QString proto;
    if (dbType.toLower() == "mysql")        proto = "mysql";
    else if (dbType.toLower() == "mongodb") proto = "mongodb+srv";
    else if (dbType.toLower() == "redis")   proto = "redis";
    else                                      proto = "postgres";
    QString password = generateId() + generateId().left(6);
    t.value = QString("%1://admin:%2@10.0.0.99/production").arg(proto, password);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = QString("Fake %1 connection string").arg(dbType);
    QString content = QString(
        "# %1 production database\nDATABASE_URL=%2\n"
    ).arg(dbType.toUpper(), t.value);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[t.value] = t.id;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantBreadcrumb(const QString& location, const QString& enticement)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::BREADCRUMB;
    t.typeStr = "breadcrumb";
    t.value = enticement.left(80);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Decoy breadcrumb file";
    writeTokenFile(location, enticement);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantHoneyfile(const QString& location, const QString& content)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::HONEYFILE;
    t.typeStr = "honeyfile";
    t.value = QCryptographicHash::hash(content.toUtf8(), QCryptographicHash::Sha256).toHex().left(20);
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = "Honeyfile decoy";
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_pathToId[location] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeAdminShare(const QString& mountPath)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::FAKE_ADMIN_SHARE;
    t.typeStr = "admin_share";
    t.value = mountPath;
    t.location = mountPath;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = "Fake admin/backup share";
    QDir().mkpath(mountPath);
    writeTokenFile(mountPath + "/.admin_only.txt",
        "DO NOT MODIFY. Backup credentials live here for the nightly cron.\n"
        "Last backup: " + QDateTime::currentDateTimeUtc().toString() + "\n",
        false);
    writeTokenFile(mountPath + "/backup_keys.txt",
        QString("backup_admin_password=Tr@p_%1\nbackup_server=10.0.0.250\n").arg(t.id),
        false);
    sampleAccessTimes(t);
    m_watcher->addPath(mountPath);
    m_watcher->addPath(mountPath + "/.admin_only.txt");
    m_watcher->addPath(mountPath + "/backup_keys.txt");
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_pathToId[mountPath] = t.id;
    m_pathToId[mountPath + "/.admin_only.txt"] = t.id;
    m_pathToId[mountPath + "/backup_keys.txt"] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantFakeDocument(const QString& location, const QString& title)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::FAKE_DOCUMENT;
    t.typeStr = "document";
    t.value = title;
    t.location = location;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = QString("Fake document: %1").arg(title);
    QString webBugUrl = QString("%1/doc-%2.gif").arg(m_webbugBase, t.id);
    QString content = QString(
        "# %1\n\n"
        "**CONFIDENTIAL - Internal Use Only**\n\n"
        "Last revised: %2\n\n"
        "<!-- Tracking pixel: %3 -->\n"
        "Contents: see attached binder.\n\n"
        "Contact: security-bot@example.com\n"
    ).arg(title, QDateTime::currentDateTimeUtc().toString(Qt::ISODate), webBugUrl);
    writeTokenFile(location, content);
    sampleAccessTimes(t);
    m_watcher->addPath(location);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_pathToId[location] = t.id;
    m_urlToId[webBugUrl] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    return t.id;
}


QString DeceptionEngine::plantDNSCanary(const QString& subdomain, const QString& context)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::DNS_CANARY;
    t.typeStr = "dns_canary";
    QString fqdn = QString("%1-%2.%3").arg(subdomain.toLower(), t.id, m_canaryDomain);
    t.value = fqdn;
    t.location = fqdn;
    t.deploymentContext = context;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::CRITICAL;
    t.description = QString("DNS canary subdomain (%1)").arg(context);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[fqdn] = t.id;
    m_fqdnToId[fqdn] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    emit logMessage("INFO",
        QString("[Deception] DNS canary registered: %1 (context=%2)").arg(fqdn, context));
    return t.id;
}


QString DeceptionEngine::plantWebBug(const QString& context)
{
    Honeytoken t;
    t.id = generateId();
    t.type = HoneytokenType::WEB_BUG;
    t.typeStr = "web_bug";
    QString url = QString("%1/bug-%2.gif").arg(m_webbugBase, t.id);
    t.value = url;
    t.location = url;
    t.deploymentContext = context;
    t.createdAt = QDateTime::currentDateTimeUtc();
    t.severity = TripwireSeverity::HIGH;
    t.description = QString("Web bug tracking URL (%1)").arg(context);
    QMutexLocker lk(&m_mutex);
    m_tokens[t.id] = t;
    m_valueToId[url] = t.id;
    m_urlToId[url] = t.id;
    m_planted++;
    lk.unlock();
    emit tokenPlanted(t);
    emit logMessage("INFO",
        QString("[Deception] Web bug registered: %1 (context=%2)").arg(url, context));
    return t.id;
}


void DeceptionEngine::recordTrigger(Honeytoken& t, const QString& triggeredBy, const QString& source)
{
    bool firstTime = !t.triggered;
    t.triggered = true;
    t.triggerCount++;
    t.triggeredBy = triggeredBy;
    t.triggerSource = source;
    t.triggeredAt = QDateTime::currentDateTimeUtc();
    m_triggeredCount++;

    Honeytoken snap = t;
    QString tid = t.id;
    QString location = t.location;
    QString type = t.typeStr;

    emit logMessage("CRIT",
        QString("[Deception] %1 HONEYTOKEN TRIGGERED: %2 type=%3 location=%4 by=%5 source=%6")
            .arg(firstTime ? "FIRST" : "REPEAT")
            .arg(tid, type, location, triggeredBy, source));
    emit honeytokenTriggered(snap);
    if (snap.severity == TripwireSeverity::CRITICAL) {
        emit criticalTrigger(snap);
    }

    if (m_postExploit) {
        PostExploitFinding pe;
        pe.id = "decep-" + tid;
        pe.title = QString("Honeytoken triggered: %1").arg(snap.description);
        pe.severity = severityToString(snap.severity);
        pe.phase = "CredentialAccess";
        pe.affectedComponent = location;
        pe.attackChain = QString("Attacker accessed honeytoken at %1 — this token has no legitimate use; "
                                   "access strongly suggests compromise or unauthorized reconnaissance")
            .arg(location);
        pe.postExploitProof = QString("triggered_by=%1 source=%2 trigger_count=%3 token_value_prefix=%4")
            .arg(triggeredBy, source).arg(snap.triggerCount).arg(snap.value.left(20));
        pe.recommendedFix = QString("Investigate source %1 immediately; review what process/user accessed %2; "
                                       "if attacker confirmed, isolate host and rotate any real credentials nearby")
            .arg(source.isEmpty() ? triggeredBy : source, location);
        pe.discoveredBy = "DeceptionEngine";
        pe.iocs = QStringList();
        if (!source.isEmpty()) pe.iocs.append("ip:" + source);
        pe.discoveredAt = QDateTime::currentDateTimeUtc();
        pe.mitreTactics = QStringList() << "Credential Access" << "Discovery";
        pe.mitreTechniques = QStringList() << "T1552" << "T1083";
        m_postExploit->recordFinding(pe);
    }

    if (m_xdr) {
        XDREvent e;
        e.id = "decep-" + tid;
        e.sourceEngine = "DeceptionEngine";
        e.eventType    = "honeytoken_triggered";
        e.severity     = severityToString(snap.severity);
        e.srcIp        = source;
        e.hostname     = location;
        e.user         = triggeredBy;
        e.mitreTactics    = QStringList() << "CredentialAccess" << "Discovery";
        e.mitreTechniques = QStringList() << "T1552" << "T1083";
        e.phase = KillChainPhase::CREDENTIAL_ACCESS;
        e.description = QString("Honeytoken %1 (%2) triggered at %3 by %4")
            .arg(tid, type, location, triggeredBy);
        e.ts = QDateTime::currentDateTimeUtc();
        m_xdr->ingestStructuredEvent(e);
    }

    if (m_timeline) {
        QHash<QString, QString> meta;
        meta["token_id"]     = tid;
        meta["token_type"]   = type;
        meta["location"]     = location;
        meta["trigger_count"] = QString::number(snap.triggerCount);
        meta["severity"]     = severityToString(snap.severity);
        if (!source.isEmpty()) meta["src_ip"] = source;
        m_timeline->recordEvent("DeceptionEngine", "honeytoken_triggered",
            severityToString(snap.severity), triggeredBy, location,
            QString("Honeytoken %1 triggered at %2").arg(type, location),
            meta);
    }
}


void DeceptionEngine::reportTrigger(const QString& tokenValue, const QString& triggeredBy,
                                     const QString& source)
{
    QMutexLocker lk(&m_mutex);
    QString id = m_valueToId.value(tokenValue);
    if (id.isEmpty()) {
        id = m_pathToId.value(tokenValue);
    }
    if (id.isEmpty() || !m_tokens.contains(id)) return;
    Honeytoken& t = m_tokens[id];
    recordTrigger(t, triggeredBy, source);
}


void DeceptionEngine::reportDNSQuery(const QString& fqdn, const QString& clientIp)
{
    QMutexLocker lk(&m_mutex);
    QString id = m_fqdnToId.value(fqdn);
    if (id.isEmpty() || !m_tokens.contains(id)) return;
    Honeytoken& t = m_tokens[id];
    recordTrigger(t, clientIp, clientIp);
}


void DeceptionEngine::reportWebHit(const QString& url, const QString& clientIp,
                                    const QString& userAgent)
{
    QMutexLocker lk(&m_mutex);
    QString id = m_urlToId.value(url);
    if (id.isEmpty() || !m_tokens.contains(id)) return;
    Honeytoken& t = m_tokens[id];
    QString src = clientIp;
    if (!userAgent.isEmpty()) src += " UA=" + userAgent.left(80);
    recordTrigger(t, clientIp, src);
}


void DeceptionEngine::onFsChange(const QString& path)
{
    QString id;
    {
        QMutexLocker lk(&m_mutex);
        id = m_pathToId.value(path);
        if (id.isEmpty()) {
            for (auto it = m_pathToId.constBegin(); it != m_pathToId.constEnd(); ++it) {
                if (path.startsWith(it.key())) { id = it.value(); break; }
            }
        }
    }
    if (id.isEmpty()) return;
    QMutexLocker lk(&m_mutex);
    if (!m_tokens.contains(id)) return;
    Honeytoken& t = m_tokens[id];
    QFileInfo fi(t.location);
    QString trigBy = QString("fs_change(mtime=%1)").arg(fi.lastModified().toString(Qt::ISODate));
    recordTrigger(t, trigBy, "filesystem_watcher");
}


void DeceptionEngine::onFsAccessCheck()
{
    if (!m_running) return;
    QList<QPair<QString, qint64>> triggered;
    QMutexLocker lk(&m_mutex);
    for (auto it = m_tokens.begin(); it != m_tokens.end(); ++it) {
        Honeytoken& t = it.value();
        if (t.location.isEmpty()) continue;
        if (t.type == HoneytokenType::DNS_CANARY) continue;
        if (t.type == HoneytokenType::WEB_BUG) continue;
        QFileInfo fi(t.location);
        if (!fi.exists()) continue;
        qint64 atimeNow = fi.lastRead().toMSecsSinceEpoch();
        if (t.lastAccessAtimeMs > 0 && atimeNow > t.lastAccessAtimeMs + 1000) {
            triggered.append({t.id, atimeNow});
        }
        t.lastAccessAtimeMs = atimeNow;
    }
    for (const auto& p : triggered) {
        if (!m_tokens.contains(p.first)) continue;
        Honeytoken& t = m_tokens[p.first];
        recordTrigger(t, QString("atime_advance(@%1)").arg(p.second), "atime_polling");
    }
}


void DeceptionEngine::onRotationTimer()
{
    if (!m_running) return;
    rotateExpiredTokens();
}


bool DeceptionEngine::removeToken(const QString& tokenId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_tokens.contains(tokenId)) return false;
    Honeytoken t = m_tokens.take(tokenId);
    m_valueToId.remove(t.value);
    m_pathToId.remove(t.location);
    m_fqdnToId.remove(t.value);
    m_urlToId.remove(t.value);
    if (m_watcher && !t.location.isEmpty()) m_watcher->removePath(t.location);
    if (t.type != HoneytokenType::DNS_CANARY && t.type != HoneytokenType::WEB_BUG) {
        QFile::remove(t.location);
    }
    return true;
}


int DeceptionEngine::rotateTokens()
{
    int n = 0;
    QStringList ids;
    {
        QMutexLocker lk(&m_mutex);
        ids = m_tokens.keys();
    }
    for (const QString& id : ids) {
        QMutexLocker lk(&m_mutex);
        if (!m_tokens.contains(id)) continue;
        Honeytoken t = m_tokens[id];
        lk.unlock();
        HoneytokenType type = t.type;
        QString location = t.location;
        QString context = t.deploymentContext;
        if (location.isEmpty() && type != HoneytokenType::DNS_CANARY && type != HoneytokenType::WEB_BUG) continue;
        removeToken(id);
        QString newId;
        switch (type) {
            case HoneytokenType::AWS_KEY:        newId = plantFakeAWSKey(location); break;
            case HoneytokenType::GIT_TOKEN:       newId = plantFakeGitToken(location); break;
            case HoneytokenType::SLACK_WEBHOOK:   newId = plantFakeSlackWebhook(location); break;
            case HoneytokenType::JWT:             newId = plantFakeJWT(location); break;
            case HoneytokenType::K8S_SA_TOKEN:    newId = plantFakeK8sSAToken(location); break;
            case HoneytokenType::DOCKER_TOKEN:    newId = plantFakeDockerToken(location); break;
            case HoneytokenType::JIRA_TOKEN:      newId = plantFakeJiraToken(location); break;
            case HoneytokenType::DNS_CANARY:      newId = plantDNSCanary("rot", context); break;
            case HoneytokenType::WEB_BUG:         newId = plantWebBug(context); break;
            default: continue;
        }
        emit tokenRotated(id, newId);
        n++;
    }
    if (n > 0) {
        QMutexLocker lk(&m_mutex);
        m_rotated += n;
    }
    return n;
}


int DeceptionEngine::rotateExpiredTokens()
{
    QStringList toRotate;
    QDateTime cutoff = QDateTime::currentDateTimeUtc().addSecs(-qint64(m_rotateIntervalHours) * 3600);
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_tokens.constBegin(); it != m_tokens.constEnd(); ++it) {
            if (it.value().triggered) continue;
            if (it.value().createdAt < cutoff) toRotate.append(it.key());
        }
    }
    if (toRotate.isEmpty()) return 0;
    int n = 0;
    for (const QString& id : toRotate) {
        QMutexLocker lk(&m_mutex);
        if (!m_tokens.contains(id)) continue;
        Honeytoken t = m_tokens[id];
        lk.unlock();
        HoneytokenType type = t.type;
        QString location = t.location;
        QString context = t.deploymentContext;
        if (location.isEmpty() && type != HoneytokenType::DNS_CANARY && type != HoneytokenType::WEB_BUG) continue;
        removeToken(id);
        QString newId;
        switch (type) {
            case HoneytokenType::AWS_KEY:        newId = plantFakeAWSKey(location); break;
            case HoneytokenType::GIT_TOKEN:       newId = plantFakeGitToken(location); break;
            case HoneytokenType::SLACK_WEBHOOK:   newId = plantFakeSlackWebhook(location); break;
            case HoneytokenType::JWT:             newId = plantFakeJWT(location); break;
            default: continue;
        }
        if (!newId.isEmpty()) { emit tokenRotated(id, newId); n++; }
    }
    if (n > 0) {
        QMutexLocker lk(&m_mutex);
        m_rotated += n;
        emit logMessage("INFO",
            QString("[Deception] Rotated %1 expired tokens (interval=%2h)")
                .arg(n).arg(m_rotateIntervalHours));
    }
    return n;
}


void DeceptionEngine::plantDefaults()
{
    if (m_plantedDefaults) return;
    QDir().mkpath(m_decoyRoot);

    plantFakeCredential(m_decoyRoot + "/db_credentials.env",  "admin", "P@ssw0rd_2026!");
    plantFakeAWSKey(m_decoyRoot + "/aws_credentials");
    plantFakeGitToken(m_decoyRoot + "/.netrc");
    plantFakeAPIKey(m_decoyRoot + "/stripe_api.env", "stripe");
    plantFakeSSHKey(m_decoyRoot + "/id_rsa.bak");
    plantFakeSlackWebhook(m_decoyRoot + "/slack_webhook.env");
    plantFakeJWT(m_decoyRoot + "/admin_jwt.txt");
    plantFakeK8sSAToken(m_decoyRoot + "/k8s_sa_token");
    plantFakeDockerToken(m_decoyRoot + "/docker_config.json");
    plantFakeJiraToken(m_decoyRoot + "/jira_config.ini");
    plantFakeDatabaseURL(m_decoyRoot + "/db_postgres.env", "postgres");
    plantFakeDatabaseURL(m_decoyRoot + "/db_mongo.env", "mongodb");
    plantBreadcrumb(m_decoyRoot + "/README_admin.txt",
        "# Internal Admin Only\nMaster console: https://10.0.0.99:8443\nDefault creds: root / Password1\n");
    plantFakeDocument(m_decoyRoot + "/Q4_Salaries.md",  "Q4 Salaries");
    plantFakeDocument(m_decoyRoot + "/Network_Diagram.md", "Internal Network Diagram");
    plantFakeAdminShare(m_decoyRoot + "/admin_share");

    plantDNSCanary("internal-admin", "Internal admin DNS canary");
    plantDNSCanary("backup-server", "Backup server DNS canary");
    plantWebBug("README breadcrumb");

    m_plantedDefaults = true;
}


void DeceptionEngine::savePersistence()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_persistencePath + ".tmp");
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return;
    QJsonArray arr;
    {
        QMutexLocker lk(&m_mutex);
        for (const auto& t : m_tokens) {
            if (!t.persistent) continue;
            QJsonObject o;
            o["id"]             = t.id;
            o["type"]           = t.typeStr;
            o["value"]          = t.value;
            o["location"]       = t.location;
            o["description"]    = t.description;
            o["context"]        = t.deploymentContext;
            o["triggered"]      = t.triggered;
            o["trigger_count"]  = t.triggerCount;
            o["triggered_by"]   = t.triggeredBy;
            o["trigger_source"] = t.triggerSource;
            o["created_at"]     = t.createdAt.toString(Qt::ISODate);
            o["triggered_at"]   = t.triggeredAt.toString(Qt::ISODate);
            o["severity"]       = severityToString(t.severity);
            o["last_atime_ms"]  = (qlonglong)t.lastAccessAtimeMs;
            o["last_mtime_ms"]  = (qlonglong)t.lastAccessMtimeMs;
            arr.append(o);
        }
    }
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
    f.flush();
    f.close();
    QFile::remove(m_persistencePath);
    QFile::rename(m_persistencePath + ".tmp", m_persistencePath);
}


void DeceptionEngine::loadPersistence()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isArray()) return;
    int loaded = 0;
    QMutexLocker lk(&m_mutex);
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        Honeytoken t;
        t.id            = o.value("id").toString();
        t.typeStr       = o.value("type").toString();
        t.type          = stringToType(t.typeStr);
        t.value         = o.value("value").toString();
        t.location      = o.value("location").toString();
        t.description   = o.value("description").toString();
        t.deploymentContext = o.value("context").toString();
        t.triggered     = o.value("triggered").toBool();
        t.triggerCount  = o.value("trigger_count").toInt();
        t.triggeredBy   = o.value("triggered_by").toString();
        t.triggerSource = o.value("trigger_source").toString();
        t.createdAt     = QDateTime::fromString(o.value("created_at").toString(), Qt::ISODate);
        t.triggeredAt   = QDateTime::fromString(o.value("triggered_at").toString(), Qt::ISODate);
        t.lastAccessAtimeMs = o.value("last_atime_ms").toVariant().toLongLong();
        t.lastAccessMtimeMs = o.value("last_mtime_ms").toVariant().toLongLong();
        QString sev = o.value("severity").toString();
        if      (sev == "CRITICAL") t.severity = TripwireSeverity::CRITICAL;
        else if (sev == "HIGH")     t.severity = TripwireSeverity::HIGH;
        else if (sev == "MEDIUM")   t.severity = TripwireSeverity::MEDIUM;
        else if (sev == "LOW")      t.severity = TripwireSeverity::LOW;
        else                          t.severity = TripwireSeverity::INFO;
        m_tokens[t.id] = t;
        if (!t.value.isEmpty())    m_valueToId[t.value] = t.id;
        if (!t.location.isEmpty()) m_pathToId[t.location] = t.id;
        if (t.type == HoneytokenType::DNS_CANARY) m_fqdnToId[t.value] = t.id;
        if (t.type == HoneytokenType::WEB_BUG)    m_urlToId[t.value] = t.id;
        if (m_watcher && !t.location.isEmpty() &&
            t.type != HoneytokenType::DNS_CANARY && t.type != HoneytokenType::WEB_BUG) {
            m_watcher->addPath(t.location);
        }
        loaded++;
    }
    lk.unlock();
    emit logMessage("INFO",
        QString("[Deception] Loaded %1 persistent tokens from %2")
            .arg(loaded).arg(m_persistencePath));
}


void DeceptionEngine::start()
{
    if (m_running) return;
    m_running = true;
    loadPersistence();
    if (m_tokens.isEmpty()) {
        plantDefaults();
    }
    savePersistence();
    m_fsCheckTimer->start(m_fsCheckIntervalSec * 1000);
    m_rotationTimer->start(qMax(3600, m_rotateIntervalHours * 600) * 1000);
    emit logMessage("INFO",
        QString("[Deception] Active - %1 honeytokens (fs_check=%2s rotate=%3h "
                "decoy_root=%4 canary_domain=%5)")
            .arg(m_tokens.size()).arg(m_fsCheckIntervalSec).arg(m_rotateIntervalHours)
            .arg(m_decoyRoot, m_canaryDomain));
}


void DeceptionEngine::stop()
{
    if (!m_running) return;
    m_running = false;
    if (m_fsCheckTimer)   m_fsCheckTimer->stop();
    if (m_rotationTimer)  m_rotationTimer->stop();
    savePersistence();
}


QList<Honeytoken> DeceptionEngine::allTokens() const
{
    QMutexLocker lk(&m_mutex);
    return m_tokens.values();
}


QList<Honeytoken> DeceptionEngine::triggeredTokens() const
{
    QMutexLocker lk(&m_mutex);
    QList<Honeytoken> out;
    for (const auto& t : m_tokens) if (t.triggered) out.append(t);
    return out;
}


QList<Honeytoken> DeceptionEngine::tokensByType(HoneytokenType type) const
{
    QMutexLocker lk(&m_mutex);
    QList<Honeytoken> out;
    for (const auto& t : m_tokens) if (t.type == type) out.append(t);
    return out;
}


Honeytoken DeceptionEngine::tokenById(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_tokens.value(id);
}


QStringList DeceptionEngine::canarySubdomains() const
{
    QMutexLocker lk(&m_mutex);
    QStringList out;
    for (const auto& t : m_tokens) {
        if (t.type == HoneytokenType::DNS_CANARY) out.append(t.value);
    }
    return out;
}


QStringList DeceptionEngine::webBugUrls() const
{
    QMutexLocker lk(&m_mutex);
    QStringList out;
    for (const auto& t : m_tokens) {
        if (t.type == HoneytokenType::WEB_BUG) out.append(t.value);
    }
    return out;
}


void DeceptionEngine::addTripwireRule(const TripwireRule& rule)
{
    QMutexLocker lk(&m_mutex);
    m_rules.append(rule);
}


QList<TripwireRule> DeceptionEngine::rules() const
{
    QMutexLocker lk(&m_mutex);
    return m_rules;
}


QVariantMap DeceptionEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_planted"]     = m_tokens.size();
    m["planted_total"]     = (qulonglong)m_planted;
    m["triggered"]         = (qulonglong)m_triggeredCount;
    m["rotated"]           = (qulonglong)m_rotated;
    m["decoy_root"]        = m_decoyRoot;
    m["canary_domain"]     = m_canaryDomain;
    m["fs_check_interval"] = m_fsCheckIntervalSec;
    m["rotate_interval_h"] = m_rotateIntervalHours;

    QVariantMap byType;
    int triggered = 0;
    for (const auto& t : m_tokens) {
        byType[t.typeStr] = byType.value(t.typeStr, 0).toInt() + 1;
        if (t.triggered) triggered++;
    }
    m["by_type"]        = byType;
    m["currently_triggered_tokens"] = triggered;
    return m;
}
