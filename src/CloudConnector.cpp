// ============================================================================
//  SentinelFirewall v9.11
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "CloudConnector.h"
#include "FirewallEngine.h"
#include "XDREngine.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "SecretStore.h"

#include <QMutexLocker>
#include <QDateTime>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QUuid>
#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QUrl>
#include <QUrlQuery>
#include <QHostInfo>
#include <QEventLoop>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>


CloudConnector::CloudConnector(QObject* parent) : QObject(parent)
{
    m_timer = new QTimer(this);
    m_nam = new QNetworkAccessManager(this);
    connect(m_timer, &QTimer::timeout, this, &CloudConnector::onPoll);
}

CloudConnector::~CloudConnector() { stop(); }

void CloudConnector::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void CloudConnector::setXDREngine(XDREngine* x)                    { m_xdr = x; }
void CloudConnector::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void CloudConnector::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void CloudConnector::setSecretStore(SecretStore* s)                { m_secrets = s; }

void CloudConnector::setPollInterval(int s)        { m_pollIntervalSec = s; }
void CloudConnector::setMaxFindingsKept(int n)      { m_maxFindingsKept = n; }
void CloudConnector::setPersistencePath(const QString& p) { m_persistencePath = p; }
void CloudConnector::enableCloudForward(bool aws, bool azure, bool gcp)
{
    m_forwardAWS = aws; m_forwardAzure = azure; m_forwardGCP = gcp;
}
void CloudConnector::setForwardLogGroup(const QString& aws, const QString& az, const QString& gcp)
{
    if (!aws.isEmpty()) m_forwardAwsLogGroup = aws;
    if (!az.isEmpty()) m_forwardAzureWorkspaceId = az;
    if (!gcp.isEmpty()) m_forwardGcpLogName = gcp;
}
bool CloudConnector::isRunning() const { return m_running; }


void CloudConnector::enableAWS(const QString& accessKey, const QString& secretKey,
                                  const QStringList& regions, const QString& sessionToken)
{
    m_awsKey = accessKey;
    m_awsSecret = secretKey;
    m_awsSessionToken = sessionToken;
    m_awsRegions = regions;
    m_awsEnabled = !accessKey.isEmpty() && !secretKey.isEmpty();
    if (m_awsEnabled) {
        emit logMessage("INFO",
            QString("[Cloud-AWS] Enabled - %1 regions, session_token=%2")
                .arg(regions.size()).arg(sessionToken.isEmpty() ? "no" : "yes"));
    }
}


void CloudConnector::enableAzure(const QString& tenantId, const QString& clientId,
                                    const QString& clientSecret, const QString& subscriptionId)
{
    m_azureTenant = tenantId;
    m_azureClient = clientId;
    m_azureSecret = clientSecret;
    m_azureSubscription = subscriptionId;
    m_azureEnabled = !tenantId.isEmpty() && !clientId.isEmpty() && !clientSecret.isEmpty();
    if (m_azureEnabled) {
        emit logMessage("INFO",
            QString("[Cloud-Azure] Enabled - tenant=%1 sub=%2")
                .arg(tenantId.left(8) + "...")
                .arg(subscriptionId.isEmpty() ? "default" : subscriptionId.left(8) + "..."));
    }
}


void CloudConnector::enableGCP(const QString& path)
{
    m_gcpJsonPath = path;
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) {
        m_gcpEnabled = false;
        return;
    }
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isObject()) { m_gcpEnabled = false; return; }
    QJsonObject o = doc.object();
    m_gcpProjectId   = o.value("project_id").toString();
    m_gcpClientEmail = o.value("client_email").toString();
    m_gcpPrivateKey  = o.value("private_key").toString();
    m_gcpEnabled = !m_gcpProjectId.isEmpty() && !m_gcpClientEmail.isEmpty();
    if (m_gcpEnabled) {
        emit logMessage("INFO",
            QString("[Cloud-GCP] Enabled - project=%1 client=%2")
                .arg(m_gcpProjectId, m_gcpClientEmail));
    }
}


QByteArray CloudConnector::hmacSha256(const QByteArray& key, const QByteArray& data) const
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha256);
    mac.setKey(key);
    mac.addData(data);
    return mac.result();
}


QByteArray CloudConnector::sha256Hex(const QByteArray& data) const
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
}


QByteArray CloudConnector::awsSign(const QString& method, const QString& service,
                                      const QString& region, const QString& host,
                                      const QString& path, const QString& query,
                                      const QByteArray& payload,
                                      QHash<QString, QString>& headersInOut)
{
    QDateTime now = QDateTime::currentDateTimeUtc();
    QString amzDate   = now.toString("yyyyMMddTHHmmssZ");
    QString datestamp = now.toString("yyyyMMdd");
    QByteArray payloadHash = sha256Hex(payload);

    headersInOut["host"]            = host;
    headersInOut["x-amz-date"]      = amzDate;
    headersInOut["x-amz-content-sha256"] = payloadHash;
    if (!m_awsSessionToken.isEmpty()) {
        headersInOut["x-amz-security-token"] = m_awsSessionToken;
    }

    QStringList sortedHeaderKeys = headersInOut.keys();
    std::sort(sortedHeaderKeys.begin(), sortedHeaderKeys.end());
    QString canonicalHeaders;
    QString signedHeaders;
    for (const QString& k : sortedHeaderKeys) {
        canonicalHeaders += k + ":" + headersInOut[k].trimmed() + "\n";
        if (!signedHeaders.isEmpty()) signedHeaders += ";";
        signedHeaders += k;
    }

    QString canonicalRequest = method + "\n"
                                + (path.isEmpty() ? "/" : path) + "\n"
                                + query + "\n"
                                + canonicalHeaders + "\n"
                                + signedHeaders + "\n"
                                + QString::fromUtf8(payloadHash);

    QString credentialScope = QString("%1/%2/%3/aws4_request").arg(datestamp, region, service);
    QString stringToSign = "AWS4-HMAC-SHA256\n"
                            + amzDate + "\n"
                            + credentialScope + "\n"
                            + QString::fromUtf8(sha256Hex(canonicalRequest.toUtf8()));

    QByteArray kDate     = hmacSha256(("AWS4" + m_awsSecret).toUtf8(), datestamp.toUtf8());
    QByteArray kRegion   = hmacSha256(kDate, region.toUtf8());
    QByteArray kService  = hmacSha256(kRegion, service.toUtf8());
    QByteArray kSigning  = hmacSha256(kService, QByteArray("aws4_request"));
    QByteArray signature = hmacSha256(kSigning, stringToSign.toUtf8()).toHex();

    QString authHeader = QString("AWS4-HMAC-SHA256 Credential=%1/%2, SignedHeaders=%3, Signature=%4")
        .arg(m_awsKey, credentialScope, signedHeaders, QString::fromUtf8(signature));
    headersInOut["Authorization"] = authHeader;
    return signature;
}


void CloudConnector::start()
{
    if (m_running) return;
    m_running = true;
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    loadPersistence();
    m_timer->start(m_pollIntervalSec * 1000);
    emit logMessage("INFO",
        QString("[Cloud] Connector started - poll=%1s aws=%2 azure=%3 gcp=%4 "
                "fwd=[aws:%5 azure:%6 gcp:%7] findings_loaded=%8")
            .arg(m_pollIntervalSec)
            .arg(m_awsEnabled ? "yes" : "no")
            .arg(m_azureEnabled ? "yes" : "no")
            .arg(m_gcpEnabled ? "yes" : "no")
            .arg(m_forwardAWS).arg(m_forwardAzure).arg(m_forwardGCP)
            .arg(m_findings.size()));
    QTimer::singleShot(30000, this, &CloudConnector::onPoll);
}


void CloudConnector::stop()
{
    m_running = false;
    if (m_timer) m_timer->stop();
    savePersistence();
}


void CloudConnector::pollNow() { onPoll(); }


void CloudConnector::onPoll()
{
    if (m_awsEnabled)   pollAWS();
    if (m_azureEnabled) pollAzure();
    if (m_gcpEnabled)   pollGCP();
    QMutexLocker lk(&m_mutex);
    m_pollsCompleted++;
}


void CloudConnector::pollAWS()
{
    for (const QString& region : m_awsRegions) {
        pollAWSGuardDuty(region);
        pollAWSSecurityHub(region);
    }
}


void CloudConnector::pollAWSGuardDuty(const QString& region)
{
    QString host = QString("guardduty.%1.amazonaws.com").arg(region);
    QString path = "/detector";
    QHash<QString, QString> headers;
    awsSign("GET", "guardduty", region, host, path, "", QByteArray(), headers);
    QNetworkRequest req{QUrl(QString("https://%1%2").arg(host, path))};
    for (auto it = headers.constBegin(); it != headers.constEnd(); ++it) {
        req.setRawHeader(it.key().toUtf8(), it.value().toUtf8());
    }
    QNetworkReply* reply = m_nam->get(req);
    QString reg = region;
    connect(reply, &QNetworkReply::finished, this, [this, reply, reg]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            emit logMessage("WARN",
                QString("[Cloud-AWS] GuardDuty %1: %2").arg(reg, reply->errorString()));
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray detectors = doc.object().value("DetectorIds").toArray();
        reply->deleteLater();

        if (detectors.isEmpty()) return;

        for (const QJsonValue& dv : detectors) {
            QString detectorId = dv.toString();
            if (detectorId.isEmpty()) continue;
            QString host2 = QString("guardduty.%1.amazonaws.com").arg(reg);
            QString path2 = QString("/detector/%1/findings").arg(detectorId);
            QJsonObject body;
            body["MaxResults"] = 50;
            QJsonObject findingCriteria;
            findingCriteria["Criterion"] = QJsonObject();
            body["FindingCriteria"] = findingCriteria;
            QByteArray bodyBytes = QJsonDocument(body).toJson(QJsonDocument::Compact);
            QHash<QString, QString> h2;
            h2["content-type"] = "application/json";
            awsSign("POST", "guardduty", reg, host2, path2, "", bodyBytes, h2);
            QNetworkRequest req2{QUrl(QString("https://%1%2").arg(host2, path2))};
            for (auto it = h2.constBegin(); it != h2.constEnd(); ++it) {
                req2.setRawHeader(it.key().toUtf8(), it.value().toUtf8());
            }
            QNetworkReply* r2 = m_nam->post(req2, bodyBytes);
            connect(r2, &QNetworkReply::finished, this, [this, r2, reg, detectorId]() {
                if (r2->error() == QNetworkReply::NoError) {
                    QJsonDocument d = QJsonDocument::fromJson(r2->readAll());
                    QJsonArray findingIds = d.object().value("FindingIds").toArray();
                    for (const QJsonValue& fv : findingIds) {
                        CloudFinding f;
                        f.id = "aws-gd-" + fv.toString().left(20);
                        f.provider = CloudProvider::AWS;
                        f.cloud = "AWS";
                        f.type = CloudFindingType::AWS_GUARDDUTY;
                        f.typeStr = "GuardDuty";
                        f.region = reg;
                        f.resource = "detector:" + detectorId;
                        f.title = "GuardDuty finding " + fv.toString();
                        f.severity = "MEDIUM";
                        f.severityScore = 40;
                        f.detectedAt = QDateTime::currentDateTimeUtc();
                        f.ingestedAt = QDateTime::currentDateTimeUtc();
                        recordFinding(f);
                    }
                    if (!findingIds.isEmpty()) {
                        emit logMessage("INFO",
                            QString("[Cloud-AWS] GuardDuty %1: %2 findings ingested")
                                .arg(reg).arg(findingIds.size()));
                    }
                }
                r2->deleteLater();
            });
        }
    });
}


void CloudConnector::pollAWSSecurityHub(const QString& region)
{
    QString host = QString("securityhub.%1.amazonaws.com").arg(region);
    QString path = "/findings";
    QJsonObject body;
    QJsonObject filters;
    QJsonArray sev;
    QJsonObject sevFilter; sevFilter["Comparison"] = "GREATER_THAN_EQUAL"; sevFilter["Value"] = 40.0;
    sev.append(sevFilter);
    QJsonObject normalizedSev; normalizedSev["NormalizedSeverity"] = sev;
    filters["SeverityNormalized"] = normalizedSev["NormalizedSeverity"];
    body["Filters"] = filters;
    body["MaxResults"] = 50;
    QByteArray bodyBytes = QJsonDocument(body).toJson(QJsonDocument::Compact);
    QHash<QString, QString> headers;
    headers["content-type"] = "application/json";
    awsSign("POST", "securityhub", region, host, path, "", bodyBytes, headers);
    QNetworkRequest req{QUrl(QString("https://%1%2").arg(host, path))};
    for (auto it = headers.constBegin(); it != headers.constEnd(); ++it) {
        req.setRawHeader(it.key().toUtf8(), it.value().toUtf8());
    }
    QNetworkReply* reply = m_nam->post(req, bodyBytes);
    QString reg = region;
    connect(reply, &QNetworkReply::finished, this, [this, reply, reg]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray findings = doc.object().value("Findings").toArray();
        for (const QJsonValue& v : findings) {
            QJsonObject obj = v.toObject();
            CloudFinding f;
            f.id = "aws-sh-" + obj.value("Id").toString().right(20);
            f.provider = CloudProvider::AWS;
            f.cloud = "AWS";
            f.type = CloudFindingType::AWS_SECURITY_HUB;
            f.typeStr = "SecurityHub";
            f.region = reg;
            f.account = obj.value("AwsAccountId").toString();
            f.title = obj.value("Title").toString();
            f.description = obj.value("Description").toString();
            QJsonObject sevObj = obj.value("Severity").toObject();
            int normScore = sevObj.value("Normalized").toInt(0);
            f.severityScore = normScore;
            int dummyScore;
            f.severity = normalizeSeverity(QString::number(normScore), CloudProvider::AWS, dummyScore);
            f.recommendation = obj.value("Remediation").toObject().value("Recommendation")
                                .toObject().value("Text").toString();
            QJsonArray resources = obj.value("Resources").toArray();
            if (!resources.isEmpty()) {
                f.resource = resources[0].toObject().value("Id").toString();
                f.resourceType = resources[0].toObject().value("Type").toString();
            }
            f.detectedAt = QDateTime::fromString(
                obj.value("FirstObservedAt").toString(), Qt::ISODate);
            if (!f.detectedAt.isValid()) f.detectedAt = QDateTime::currentDateTimeUtc();
            f.ingestedAt = QDateTime::currentDateTimeUtc();
            recordFinding(f);
        }
        if (!findings.isEmpty()) {
            emit logMessage("INFO",
                QString("[Cloud-AWS] SecurityHub %1: %2 findings ingested")
                    .arg(reg).arg(findings.size()));
        }
        reply->deleteLater();
    });
}


bool CloudConnector::ensureAzureToken()
{
    if (!m_azureToken.isEmpty() &&
        QDateTime::currentDateTimeUtc().secsTo(m_azureTokenExpires) > 60) {
        return true;
    }
    QNetworkRequest req{QUrl(QString("https://login.microsoftonline.com/%1/oauth2/v2.0/token")
        .arg(m_azureTenant))};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");
    QUrlQuery body;
    body.addQueryItem("grant_type", "client_credentials");
    body.addQueryItem("client_id", m_azureClient);
    body.addQueryItem("client_secret", m_azureSecret);
    body.addQueryItem("scope", "https://management.azure.com/.default");

    QNetworkReply* reply = m_nam->post(req, body.toString(QUrl::FullyEncoded).toUtf8());
    QEventLoop loop;
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    if (reply->error() != QNetworkReply::NoError) {
        emit logMessage("WARN",
            QString("[Cloud-Azure] OAuth failed: %1").arg(reply->errorString()));
        reply->deleteLater();
        return false;
    }
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();
    m_azureToken = obj.value("access_token").toString();
    int expSecs = obj.value("expires_in").toInt(3600);
    m_azureTokenExpires = QDateTime::currentDateTimeUtc().addSecs(expSecs);
    reply->deleteLater();
    return !m_azureToken.isEmpty();
}


void CloudConnector::pollAzure()
{
    if (!ensureAzureToken()) return;
    QString sub = m_azureSubscription;
    if (sub.isEmpty()) {
        emit logMessage("WARN", "[Cloud-Azure] No subscription ID configured");
        return;
    }
    QString url = QString("https://management.azure.com/subscriptions/%1/providers/"
                            "Microsoft.Security/alerts?api-version=2022-01-01").arg(sub);
    QNetworkRequest req{QUrl(url)};
    req.setRawHeader("Authorization", ("Bearer " + m_azureToken).toUtf8());
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            emit logMessage("WARN",
                QString("[Cloud-Azure] Defender: %1").arg(reply->errorString()));
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray alerts = doc.object().value("value").toArray();
        for (const QJsonValue& v : alerts) {
            QJsonObject a = v.toObject();
            QJsonObject props = a.value("properties").toObject();
            CloudFinding f;
            f.id = "azure-def-" + a.value("name").toString().right(20);
            f.provider = CloudProvider::AZURE;
            f.cloud = "Azure";
            f.type = CloudFindingType::AZURE_DEFENDER;
            f.typeStr = "Defender";
            f.resource = a.value("name").toString();
            QString cloudSev = props.value("severity").toString();
            int score;
            f.severity = normalizeSeverity(cloudSev, CloudProvider::AZURE, score);
            f.severityScore = score;
            f.title = props.value("alertDisplayName").toString();
            f.description = props.value("description").toString();
            f.recommendation = props.value("remediationSteps").toArray().isEmpty() ? "" :
                props.value("remediationSteps").toArray()[0].toString();
            QJsonArray tactics = props.value("intent").toString().split(',').isEmpty() ?
                QJsonArray() : QJsonArray::fromStringList(QStringList(props.value("intent").toString().split(',')));
            for (const QJsonValue& t : tactics) f.mitreTactics.append(t.toString().trimmed());
            f.detectedAt = QDateTime::fromString(
                props.value("startTimeUtc").toString(), Qt::ISODate);
            if (!f.detectedAt.isValid()) f.detectedAt = QDateTime::currentDateTimeUtc();
            f.ingestedAt = QDateTime::currentDateTimeUtc();
            recordFinding(f);
        }
        if (!alerts.isEmpty()) {
            emit logMessage("INFO",
                QString("[Cloud-Azure] %1 Defender alerts ingested").arg(alerts.size()));
        }
        reply->deleteLater();
    });
}


QString CloudConnector::gcpJwt() const
{
    if (m_gcpClientEmail.isEmpty() || m_gcpPrivateKey.isEmpty()) return QString();

    QJsonObject header;
    header["alg"] = "RS256";
    header["typ"] = "JWT";
    QByteArray hdrB64 = QJsonDocument(header).toJson(QJsonDocument::Compact).toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);

    qint64 now = QDateTime::currentSecsSinceEpoch();
    QJsonObject claim;
    claim["iss"]   = m_gcpClientEmail;
    claim["scope"] = "https://www.googleapis.com/auth/cloud-platform";
    claim["aud"]   = "https://oauth2.googleapis.com/token";
    claim["iat"]   = (qint64)now;
    claim["exp"]   = (qint64)(now + 3600);
    QByteArray claimB64 = QJsonDocument(claim).toJson(QJsonDocument::Compact).toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);

    QByteArray header_claim = hdrB64 + "." + claimB64;

    QByteArray keyPem = m_gcpPrivateKey.toUtf8();
    BIO* bio = BIO_new_mem_buf(keyPem.constData(), keyPem.size());
    if (!bio) return QString();
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return QString();

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) { EVP_PKEY_free(pkey); return QString(); }

    if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) != 1) {
        EVP_MD_CTX_free(ctx); EVP_PKEY_free(pkey); return QString();
    }
    if (EVP_DigestSignUpdate(ctx, header_claim.constData(), header_claim.size()) != 1) {
        EVP_MD_CTX_free(ctx); EVP_PKEY_free(pkey); return QString();
    }
    size_t sigLen = 0;
    if (EVP_DigestSignFinal(ctx, nullptr, &sigLen) != 1 || sigLen == 0) {
        EVP_MD_CTX_free(ctx); EVP_PKEY_free(pkey); return QString();
    }
    QByteArray sig(sigLen, 0);
    if (EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(sig.data()), &sigLen) != 1) {
        EVP_MD_CTX_free(ctx); EVP_PKEY_free(pkey); return QString();
    }
    sig.resize(sigLen);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    QByteArray sigB64 = sig.toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    return QString::fromUtf8(header_claim) + "." + QString::fromUtf8(sigB64);
}


bool CloudConnector::ensureGCPToken()
{
    if (!m_gcpToken.isEmpty() &&
        QDateTime::currentDateTimeUtc().secsTo(m_gcpTokenExpires) > 60) {
        return true;
    }
    QString jwt = gcpJwt();
    if (jwt.isEmpty()) {
        emit logMessage("WARN",
            "[Cloud-GCP] JWT signing failed (check service account PEM private key validity)");
        return false;
    }

    QNetworkRequest req{QUrl("https://oauth2.googleapis.com/token")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/x-www-form-urlencoded");
    QUrlQuery body;
    body.addQueryItem("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");
    body.addQueryItem("assertion", jwt);

    QNetworkReply* reply = m_nam->post(req, body.toString(QUrl::FullyEncoded).toUtf8());
    QEventLoop loop;
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    if (reply->error() != QNetworkReply::NoError) {
        emit logMessage("WARN",
            QString("[Cloud-GCP] OAuth exchange failed: %1").arg(reply->errorString()));
        reply->deleteLater();
        return false;
    }
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QJsonObject obj = doc.object();
    m_gcpToken = obj.value("access_token").toString();
    int expSecs = obj.value("expires_in").toInt(3600);
    m_gcpTokenExpires = QDateTime::currentDateTimeUtc().addSecs(expSecs);
    reply->deleteLater();
    if (m_gcpToken.isEmpty()) return false;
    emit logMessage("INFO",
        QString("[Cloud-GCP] OAuth token obtained (expires in %1s)").arg(expSecs));
    return true;
}


void CloudConnector::pollGCP()
{
    if (m_gcpProjectId.isEmpty()) {
        emit logMessage("WARN", "[Cloud-GCP] No project_id from service account");
        return;
    }
    if (!ensureGCPToken()) {
        return;
    }
    QString url = QString("https://securitycenter.googleapis.com/v1/projects/%1/sources/-/findings"
                            "?filter=state%3D%22ACTIVE%22").arg(m_gcpProjectId);
    QNetworkRequest req{QUrl(url)};
    req.setRawHeader("Authorization", ("Bearer " + m_gcpToken).toUtf8());
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            emit logMessage("WARN",
                QString("[Cloud-GCP] SCC: %1").arg(reply->errorString()));
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray findings = doc.object().value("listFindingsResults").toArray();
        for (const QJsonValue& v : findings) {
            QJsonObject obj = v.toObject().value("finding").toObject();
            CloudFinding f;
            f.id = "gcp-scc-" + obj.value("name").toString().right(20);
            f.provider = CloudProvider::GCP;
            f.cloud = "GCP";
            f.type = CloudFindingType::GCP_SCC;
            f.typeStr = "SecurityCommandCenter";
            f.resource = obj.value("resourceName").toString();
            f.title = obj.value("category").toString();
            f.description = obj.value("description").toString();
            QString gcpSev = obj.value("severity").toString();
            int score;
            f.severity = normalizeSeverity(gcpSev, CloudProvider::GCP, score);
            f.severityScore = score;
            f.detectedAt = QDateTime::fromString(
                obj.value("eventTime").toString(), Qt::ISODate);
            if (!f.detectedAt.isValid()) f.detectedAt = QDateTime::currentDateTimeUtc();
            f.ingestedAt = QDateTime::currentDateTimeUtc();
            recordFinding(f);
        }
        reply->deleteLater();
    });
}


QString CloudConnector::normalizeSeverity(const QString& s, CloudProvider p, int& scoreOut) const
{
    QString u = s.toUpper();
    if (p == CloudProvider::AWS) {
        bool ok;
        int n = u.toInt(&ok);
        if (ok) {
            scoreOut = n;
            if (n >= 90) return "CRITICAL";
            if (n >= 70) return "HIGH";
            if (n >= 40) return "MEDIUM";
            if (n >= 20) return "LOW";
            return "INFO";
        }
    }
    if (u == "CRITICAL") { scoreOut = 95; return "CRITICAL"; }
    if (u == "HIGH")     { scoreOut = 75; return "HIGH"; }
    if (u == "MEDIUM")   { scoreOut = 50; return "MEDIUM"; }
    if (u == "LOW")      { scoreOut = 25; return "LOW"; }
    if (u == "INFORMATIONAL" || u == "INFO") { scoreOut = 10; return "INFO"; }
    if (u == "SEVERITY_UNSPECIFIED") { scoreOut = 0; return "INFO"; }
    scoreOut = 30;
    return "MEDIUM";
}


void CloudConnector::recordFinding(CloudFinding f)
{
    if (f.id.isEmpty()) f.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    {
        QMutexLocker lk(&m_mutex);
        if (m_seenFindingIds.contains(f.id)) return;
        m_seenFindingIds.insert(f.id);
        if (m_seenFindingIds.size() > 100000) m_seenFindingIds.clear();
        m_findings.append(f);
        while (m_findings.size() > m_maxFindingsKept) m_findings.removeFirst();
        m_totalFindings++;
    }
    emit newFinding(f);
    if (f.severity == "CRITICAL" || f.severity == "HIGH") {
        emit criticalCloudFinding(f);
    }
    emit logMessage("INFO",
        QString("[Cloud-%1] %2 [%3] %4 (resource=%5)")
            .arg(f.cloud, f.typeStr, f.severity, f.title, f.resource));
    forwardToXDR(f);
    recordToTimeline(f);
    if (f.severity == "CRITICAL") reportToPostExploit(f);
}


void CloudConnector::forwardToXDR(const CloudFinding& f)
{
    if (!m_xdr) return;
    XDREvent e;
    e.id = f.id;
    e.sourceEngine = "CloudConnector";
    e.eventType    = "cloud_finding";
    e.severity     = f.severity;
    e.hostname     = f.resource;
    e.mitreTactics    = f.mitreTactics;
    e.mitreTechniques = f.mitreTechniques;
    e.phase = KillChainPhase::DISCOVERY;
    e.description = QString("[%1/%2] %3 - %4").arg(f.cloud, f.typeStr, f.title, f.description);
    e.ts = f.detectedAt.isValid() ? f.detectedAt : QDateTime::currentDateTimeUtc();
    m_xdr->ingestStructuredEvent(e);
}


void CloudConnector::recordToTimeline(const CloudFinding& f)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["cloud"]          = f.cloud;
    meta["finding_type"]   = f.typeStr;
    meta["region"]         = f.region;
    meta["account"]        = f.account;
    meta["resource_type"]  = f.resourceType;
    meta["severity_score"] = QString::number(f.severityScore);
    meta["recommendation"] = f.recommendation.left(200);
    QString sev = f.severity;
    m_timeline->recordEvent("CloudConnector", "cloud_finding",
        sev, f.resource, f.cloud,
        QString("[%1] %2 - %3").arg(f.typeStr, f.title, f.description.left(200)),
        meta);
}


void CloudConnector::reportToPostExploit(const CloudFinding& f)
{
    if (!m_postExploit) return;
    PostExploitFinding pe;
    pe.id = f.id;
    pe.title = QString("Cloud (%1) - %2").arg(f.cloud, f.title);
    pe.severity = "CRITICAL";
    pe.phase = "CloudDetection";
    pe.affectedComponent = QString("cloud=%1 region=%2 resource=%3 type=%4")
        .arg(f.cloud, f.region, f.resource, f.resourceType);
    pe.attackChain = f.description;
    pe.postExploitProof = QString("severity_score=%1 detected=%2 MITRE=%3")
        .arg(f.severityScore).arg(f.detectedAt.toString(Qt::ISODate))
        .arg(f.mitreTechniques.join(","));
    pe.recommendedFix = f.recommendation.isEmpty() ?
        "Review in cloud console; remediate per CSP guidance" : f.recommendation;
    pe.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(pe);
}


bool CloudConnector::forwardSentinelEvent(const QString& severity, const QString& title,
                                            const QString& description,
                                            const QHash<QString, QString>& metadata)
{
    bool sentAny = false;
    QJsonObject payload;
    payload["severity"] = severity;
    payload["title"]    = title;
    payload["description"] = description;
    payload["timestamp"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    payload["source"]   = "SentinelFirewall";
    QJsonObject meta;
    for (auto it = metadata.constBegin(); it != metadata.constEnd(); ++it) {
        meta[it.key()] = it.value();
    }
    payload["metadata"] = meta;
    QByteArray body = QJsonDocument(payload).toJson(QJsonDocument::Compact);

    if (m_forwardAWS && m_awsEnabled && !m_awsRegions.isEmpty()) {
        QString region = m_awsRegions.first();
        QString host = QString("logs.%1.amazonaws.com").arg(region);
        QString path = "/";
        QHash<QString, QString> h;
        h["content-type"] = "application/x-amz-json-1.1";
        h["x-amz-target"] = "Logs_20140328.PutLogEvents";
        QJsonObject awsPayload;
        awsPayload["logGroupName"]  = m_forwardAwsLogGroup;
        awsPayload["logStreamName"] = QHostInfo::localHostName();
        QJsonArray events;
        QJsonObject ev;
        ev["timestamp"] = QDateTime::currentMSecsSinceEpoch();
        ev["message"]   = QString::fromUtf8(body);
        events.append(ev);
        awsPayload["logEvents"] = events;
        QByteArray awsBody = QJsonDocument(awsPayload).toJson(QJsonDocument::Compact);
        awsSign("POST", "logs", region, host, path, "", awsBody, h);
        QNetworkRequest req{QUrl(QString("https://%1/").arg(host))};
        for (auto it = h.constBegin(); it != h.constEnd(); ++it) {
            req.setRawHeader(it.key().toUtf8(), it.value().toUtf8());
        }
        QNetworkReply* r = m_nam->post(req, awsBody);
        connect(r, &QNetworkReply::finished, this, [this, r]() {
            if (r->error() == QNetworkReply::NoError) {
                emit cloudForwardSucceeded("AWS", "sentinel_event");
                QMutexLocker lk(&m_mutex);
                m_forwardsSent++;
            } else {
                emit cloudForwardFailed("AWS", r->errorString());
            }
            r->deleteLater();
        });
        sentAny = true;
    }
    if (m_forwardAzure && m_azureEnabled && !m_forwardAzureWorkspaceId.isEmpty() &&
        ensureAzureToken()) {
        QString url = QString("https://%1.ods.opinsights.azure.com/api/logs?api-version=2016-04-01")
            .arg(m_forwardAzureWorkspaceId);
        QNetworkRequest req{QUrl(url)};
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
        req.setRawHeader("Log-Type", "SentinelFirewall");
        req.setRawHeader("Authorization", ("Bearer " + m_azureToken).toUtf8());
        QJsonArray azBody;
        azBody.append(payload);
        QNetworkReply* r = m_nam->post(req, QJsonDocument(azBody).toJson(QJsonDocument::Compact));
        connect(r, &QNetworkReply::finished, this, [this, r]() {
            if (r->error() == QNetworkReply::NoError) {
                emit cloudForwardSucceeded("Azure", "sentinel_event");
                QMutexLocker lk(&m_mutex);
                m_forwardsSent++;
            } else {
                emit cloudForwardFailed("Azure", r->errorString());
            }
            r->deleteLater();
        });
        sentAny = true;
    }
    if (m_forwardGCP && m_gcpEnabled && ensureGCPToken()) {
        QString url = "https://logging.googleapis.com/v2/entries:write";
        QNetworkRequest req{QUrl(url)};
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
        req.setRawHeader("Authorization", ("Bearer " + m_gcpToken).toUtf8());
        QJsonObject entry;
        entry["logName"] = m_forwardGcpLogName;
        QJsonObject resource;
        resource["type"] = "global";
        entry["resource"] = resource;
        entry["jsonPayload"] = payload;
        entry["severity"] = severity.toUpper();
        QJsonObject reqBody;
        QJsonArray entries; entries.append(entry);
        reqBody["entries"] = entries;
        QNetworkReply* r = m_nam->post(req,
            QJsonDocument(reqBody).toJson(QJsonDocument::Compact));
        connect(r, &QNetworkReply::finished, this, [this, r]() {
            if (r->error() == QNetworkReply::NoError) {
                emit cloudForwardSucceeded("GCP", "sentinel_event");
                QMutexLocker lk(&m_mutex);
                m_forwardsSent++;
            } else {
                emit cloudForwardFailed("GCP", r->errorString());
            }
            r->deleteLater();
        });
        sentAny = true;
    }
    return sentAny;
}


bool CloudConnector::savePersistence()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_persistencePath);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    QMutexLocker lk(&m_mutex);
    for (const CloudFinding& cf : m_findings) {
        QJsonObject o;
        o["id"]            = cf.id;
        o["cloud"]         = cf.cloud;
        o["type"]          = cf.typeStr;
        o["account"]       = cf.account;
        o["region"]        = cf.region;
        o["resource"]      = cf.resource;
        o["resource_type"] = cf.resourceType;
        o["severity"]      = cf.severity;
        o["severity_score"] = cf.severityScore;
        o["title"]         = cf.title;
        o["description"]   = cf.description;
        o["recommendation"] = cf.recommendation;
        o["mitre_tactics"]    = QJsonArray::fromStringList(cf.mitreTactics);
        o["mitre_techniques"] = QJsonArray::fromStringList(cf.mitreTechniques);
        o["iocs"]          = QJsonArray::fromStringList(cf.iocs);
        o["detected_at"]   = cf.detectedAt.toString(Qt::ISODate);
        o["ingested_at"]   = cf.ingestedAt.toString(Qt::ISODate);
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
        f.write("\n");
    }
    f.close();
    return true;
}


bool CloudConnector::loadPersistence()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return false;
    int loaded = 0;
    QMutexLocker lk(&m_mutex);
    while (!f.atEnd()) {
        QByteArray line = f.readLine().trimmed();
        if (line.isEmpty()) continue;
        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QJsonObject o = doc.object();
        CloudFinding cf;
        cf.id           = o.value("id").toString();
        cf.cloud        = o.value("cloud").toString();
        cf.typeStr      = o.value("type").toString();
        cf.account      = o.value("account").toString();
        cf.region       = o.value("region").toString();
        cf.resource     = o.value("resource").toString();
        cf.resourceType = o.value("resource_type").toString();
        cf.severity     = o.value("severity").toString();
        cf.severityScore = o.value("severity_score").toInt();
        cf.title        = o.value("title").toString();
        cf.description  = o.value("description").toString();
        cf.recommendation = o.value("recommendation").toString();
        for (const QJsonValue& v : o.value("mitre_tactics").toArray())    cf.mitreTactics.append(v.toString());
        for (const QJsonValue& v : o.value("mitre_techniques").toArray()) cf.mitreTechniques.append(v.toString());
        for (const QJsonValue& v : o.value("iocs").toArray())              cf.iocs.append(v.toString());
        cf.detectedAt = QDateTime::fromString(o.value("detected_at").toString(), Qt::ISODate);
        cf.ingestedAt = QDateTime::fromString(o.value("ingested_at").toString(), Qt::ISODate);
        if (cf.cloud == "AWS")      cf.provider = CloudProvider::AWS;
        else if (cf.cloud == "Azure") cf.provider = CloudProvider::AZURE;
        else if (cf.cloud == "GCP")  cf.provider = CloudProvider::GCP;
        m_findings.append(cf);
        m_seenFindingIds.insert(cf.id);
        loaded++;
    }
    f.close();
    return loaded > 0;
}


QString CloudConnector::providerToString(CloudProvider p) const
{
    switch (p) {
        case CloudProvider::AWS:   return "AWS";
        case CloudProvider::AZURE: return "Azure";
        case CloudProvider::GCP:   return "GCP";
        default:                    return "Unknown";
    }
}


QList<CloudFinding> CloudConnector::recentFindings(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_findings.size() <= limit) return m_findings;
    return m_findings.mid(m_findings.size() - limit);
}


QList<CloudFinding> CloudConnector::findingsByProvider(CloudProvider p, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<CloudFinding> out;
    for (int i = m_findings.size() - 1; i >= 0 && out.size() < limit; --i) {
        if (m_findings[i].provider == p) out.prepend(m_findings[i]);
    }
    return out;
}


QList<CloudFinding> CloudConnector::findingsBySeverity(const QString& severity, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<CloudFinding> out;
    for (int i = m_findings.size() - 1; i >= 0 && out.size() < limit; --i) {
        if (m_findings[i].severity == severity) out.prepend(m_findings[i]);
    }
    return out;
}


int CloudConnector::findingCount() const
{
    QMutexLocker lk(&m_mutex);
    return m_findings.size();
}


QStringList CloudConnector::enabledProviders() const
{
    QStringList p;
    if (m_awsEnabled)   p.append("AWS");
    if (m_azureEnabled) p.append("Azure");
    if (m_gcpEnabled)   p.append("GCP");
    return p;
}


QVariantMap CloudConnector::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["aws_enabled"]      = m_awsEnabled;
    m["azure_enabled"]    = m_azureEnabled;
    m["gcp_enabled"]      = m_gcpEnabled;
    m["aws_regions"]      = m_awsRegions.size();
    m["forward_aws"]      = m_forwardAWS;
    m["forward_azure"]    = m_forwardAzure;
    m["forward_gcp"]      = m_forwardGCP;
    m["total_findings"]   = (qulonglong)m_totalFindings;
    m["polls_completed"]  = (qulonglong)m_pollsCompleted;
    m["forwards_sent"]    = (qulonglong)m_forwardsSent;
    m["api_errors"]       = (qulonglong)m_apiErrors;
    m["history_size"]     = m_findings.size();
    m["poll_interval"]    = m_pollIntervalSec;
    m["max_findings_kept"] = m_maxFindingsKept;

    int aws = 0, az = 0, gcp = 0;
    int crit = 0, high = 0, med = 0, low = 0, info = 0;
    for (const CloudFinding& f : m_findings) {
        if (f.provider == CloudProvider::AWS)   aws++;
        if (f.provider == CloudProvider::AZURE) az++;
        if (f.provider == CloudProvider::GCP)   gcp++;
        if      (f.severity == "CRITICAL") crit++;
        else if (f.severity == "HIGH")     high++;
        else if (f.severity == "MEDIUM")   med++;
        else if (f.severity == "LOW")      low++;
        else                                info++;
    }
    m["findings_aws"]    = aws;
    m["findings_azure"]  = az;
    m["findings_gcp"]    = gcp;
    m["findings_critical"] = crit;
    m["findings_high"]   = high;
    m["findings_medium"] = med;
    m["findings_low"]    = low;
    m["findings_info"]   = info;
    m["azure_token_valid"] = !m_azureToken.isEmpty() &&
                              QDateTime::currentDateTimeUtc().secsTo(m_azureTokenExpires) > 0;
    return m;
}


QString CloudConnector::findingTypeToString(CloudFindingType t) const
{
    switch (t) {
        case CloudFindingType::AWS_GUARDDUTY:         return "GuardDuty";
        case CloudFindingType::AWS_SECURITY_HUB:      return "SecurityHub";
        case CloudFindingType::AWS_CLOUDTRAIL:        return "CloudTrail";
        case CloudFindingType::AWS_S3_PUBLIC:         return "S3-Public";
        case CloudFindingType::AWS_IAM_ANOMALY:       return "IAM-Anomaly";
        case CloudFindingType::AZURE_DEFENDER:        return "Defender";
        case CloudFindingType::AZURE_SENTINEL_INCIDENT: return "Sentinel-Incident";
        case CloudFindingType::AZURE_AAD_RISK:        return "AAD-Risk";
        case CloudFindingType::AZURE_RESOURCE_POLICY: return "Resource-Policy";
        case CloudFindingType::GCP_SCC:               return "SCC";
        case CloudFindingType::GCP_EVENT_THREAT:      return "EventThreat";
        case CloudFindingType::GCP_IAM_RECOMMENDER:   return "IAM-Recommender";
        case CloudFindingType::GCP_VPC_FLOW_ALERT:    return "VPC-FlowAlert";
        default:                                       return "Unknown";
    }
}


QString CloudConnector::getJsonStringValue(const QJsonObject& obj, const QString& path,
                                             const QString& defaultValue) const
{
    QStringList parts = path.split('.');
    QJsonValue cur(obj);
    for (const QString& p : parts) {
        if (!cur.isObject()) return defaultValue;
        cur = cur.toObject().value(p);
    }
    return cur.isString() ? cur.toString() : defaultValue;
}
