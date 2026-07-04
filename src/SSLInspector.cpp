// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "SSLInspector.h"
#include <QFile>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslSocket>
#include <QSslCipher>
#include <QSslError>
#include <QTcpSocket>
#include <QTcpServer>
#include <QHostAddress>
#include <QCryptographicHash>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QDateTime>
#include <atomic>
#include <memory>
#include <QThread>
#include <QMutexLocker>
#include <QJsonDocument>
#include <QJsonObject>

SSLInspector::SSLInspector(QObject* parent) : QObject(parent)
{
    m_statsTimer = new QTimer(this);
    connect(m_statsTimer, &QTimer::timeout, this,
            [this]{ emit statsUpdated(statistics()); });
    m_statsTimer->start(5000);

    loadTrustedCertificates();
    initMaliciousPatterns();
    initWeakCiphers();
}

SSLInspector::~SSLInspector()
{
    stopMITMProxy();
    m_statsTimer->stop();
}

void SSLInspector::initMaliciousPatterns()
{
    
    auto add = [&](const char* rx, const char* cat) {
        m_phishingPatterns.append({
            QRegularExpression(rx, QRegularExpression::CaseInsensitiveOption), cat
        });
    };
    add(R"(payp[a4@]l[\.\-])",           "PayPal phishing");
    add(R"(g[o0][o0]gle[\.\-]secure)",   "Google phishing");
    add(R"(micros[o0]ft[\.\-]secure)",   "Microsoft phishing");
    add(R"(app1e[\.\-])",                "Apple phishing (1→l)");
    add(R"(amaz[o0]n[\.\-]verify)",      "Amazon phishing");
    add(R"(netf1ix[\.\-])",              "Netflix phishing (1→l)");
    add(R"(faceb[o0][o0]k[\.\-])",       "Facebook phishing");
    add(R"(twitter[\.\-]secure)",        "Twitter phishing");
    add(R"(1inkedin[\.\-])",             "LinkedIn phishing");
    
    add(R"(\w+-secure-\w+\.com$)",       "Brand-secure phishing");
    add(R"(\w+-login-\w+\.com$)",        "Brand-login phishing");
    add(R"(\w+-verify-\w+\.net$)",       "Brand-verify phishing");
    add(R"(\w+-update-\w+\.com$)",       "Brand-update phishing");
    add(R"(account-\w+-verify)",         "Account-verify phishing");
    add(R"(signin-\w+\.click$)",         "Signin-redirect phishing");
    
    add(R"([a-z]{14,22}\.(top|xyz|click|online|space)$)", "Possible DGA C2");
    add(R"(avsvmcloud\.com$)",           "SolarWinds SUNBURST C2");
    add(R"(freesslcertificate\.com$)",   "Known phishing infra");
    
    add(R"(\.onion\.to$)",               "Tor gateway domain");
    add(R"(iplogger\.(org|com|ru)$)",    "IP logger / tracker");

    emit logMessage("INFO", QString("[SSL] %1 phishing patterns loaded").arg(m_phishingPatterns.size()));
}

void SSLInspector::initWeakCiphers()
{
    m_weakCiphers = {"RC4","DES","3DES","NULL","EXPORT","anon","ADH","AECDH","MD5","SSLv3","RC2","SEED","IDEA"};
}

void SSLInspector::setEnabled(bool e)
{
    QMutexLocker lk(&m_mutex);
    m_enabled = e;
}

void SSLInspector::setMITMEnabled(bool e)
{
    QMutexLocker lk(&m_mutex);
    bool changed = (m_mitmEnabled != e);
    m_mitmEnabled = e;
    lk.unlock();
    if (changed) {
        if (e) startMITMProxy();
        else   stopMITMProxy();
    }
}

void SSLInspector::setCaCertificate(const QString& certPath, const QString& keyPath)
{
    QMutexLocker lk(&m_mutex);
    QFile cf(certPath);
    if (cf.open(QFile::ReadOnly)) { m_caCertificate = QSslCertificate(&cf, QSsl::Pem); cf.close(); }
    QFile kf(keyPath);
    if (kf.open(QFile::ReadOnly)) { m_caPrivateKey  = QSslKey(&kf, QSsl::Rsa, QSsl::Pem); kf.close(); }
    if (!m_caCertificate.isNull() && !m_caPrivateKey.isNull())
        emit logMessage("INFO", "[SSL] CA cert/key loaded for MITM proxy");
    else {
        emit logMessage("WARN", "[SSL] CA cert/key load failed — MITM disabled");
        m_mitmEnabled = false;
    }
}

void SSLInspector::addInspectionDomain(const QString& d)  { QMutexLocker lk(&m_mutex); m_inspectionDomains.insert(d.toLower()); }
void SSLInspector::removeInspectionDomain(const QString& d){ QMutexLocker lk(&m_mutex); m_inspectionDomains.remove(d.toLower()); }
void SSLInspector::addExcludedDomain(const QString& d)    { QMutexLocker lk(&m_mutex); m_excludedDomains.insert(d.toLower()); }
void SSLInspector::removeExcludedDomain(const QString& d)  { QMutexLocker lk(&m_mutex); m_excludedDomains.remove(d.toLower()); }
QStringList SSLInspector::inspectionDomains() const { QMutexLocker lk(&m_mutex); return m_inspectionDomains.values(); }
QStringList SSLInspector::excludedDomains()   const { QMutexLocker lk(&m_mutex); return m_excludedDomains.values(); }

QString SSLInspector::computeFingerprint(const QSslCertificate& cert) const
{
    return "sha256:" + cert.digest(QCryptographicHash::Sha256).toHex();
}

void SSLInspector::loadTrustedCertificates()
{
    const auto certs = QSslCertificate::fromPath("/etc/ssl/certs/ca-certificates.crt");
    for (const auto& c : certs) m_trustedCerts.insert(computeFingerprint(c));
    emit logMessage("INFO", QString("[SSL] %1 system CA certs loaded").arg(m_trustedCerts.size()));
}

bool SSLInspector::isCertificateTrusted(const QString& fp) const { QMutexLocker lk(&m_mutex); return m_trustedCerts.contains(fp); }
void SSLInspector::trustCertificate(const QString& fp)            { QMutexLocker lk(&m_mutex); m_trustedCerts.insert(fp); }
void SSLInspector::blockCertificate(const QString& fp, const QString& r){ QMutexLocker lk(&m_mutex); m_blockedCerts[fp]=r; }

bool SSLInspector::validateCertificateChain(const QList<QSslCertificate>& chain,
                                            const QString& hostName)
{
    if (chain.isEmpty()) return false;
    QDateTime now = QDateTime::currentDateTime();
    for (const auto& cert : chain) {
        if (cert.isNull()) return false;
        if (cert.effectiveDate() > now || cert.expiryDate() < now) return false;
        if (m_blockedCerts.contains(computeFingerprint(cert)))      return false;
    }
    // SECURITY (was a CRITICAL MITM bypass): do NOT trust a chain merely because
    // its LAST element is a known root — an attacker can append any public root to
    // an attacker-issued leaf and sail through. Use Qt's real chain builder, which
    // verifies issuer→signature linkage up to the system trust store AND, when a
    // host is supplied, that the leaf identity actually matches it. Empty error
    // list ⇒ cryptographically valid chain for this host.
    const QList<QSslError> errs = QSslCertificate::verify(chain, hostName);
    for (const QSslError& e : errs)
        if (e.error() != QSslError::NoError) return false;
    return true;
}

bool SSLInspector::checkCertificateBlacklist(const QSslCertificate& cert)
{
    QString fp = computeFingerprint(cert);
    if (m_blockedCerts.contains(fp)) { emit maliciousCertificateDetected(fp, m_blockedCerts[fp]); return true; }
    QString cn = cert.subjectInfo(QSslCertificate::CommonName).join("").toLower();
    for (const auto& e : m_phishingPatterns) {
        if (e.pattern.match(cn).hasMatch()) { emit maliciousCertificateDetected(fp, e.category); return true; }
    }
    return false;
}

bool SSLInspector::isCipherWeak(const QString& name) const
{
    for (const QString& w : m_weakCiphers) if (name.contains(w, Qt::CaseInsensitive)) return true;
    return false;
}

QVariantMap SSLInspector::analyzeCertificate(const QString& pem) const
{
    QVariantMap r;
    QSslCertificate cert(pem.toUtf8(), QSsl::Pem);
    if (cert.isNull()) { r["valid"]=false; r["error"]="Bad PEM"; return r; }
    QString fp = computeFingerprint(cert);
    r["valid"]              = true;
    r["subject"]            = cert.subjectInfo(QSslCertificate::CommonName).join(", ");
    r["issuer"]             = cert.issuerInfo(QSslCertificate::Organization).join(", ");
    r["fingerprint_sha256"] = fp;
    r["fingerprint_sha1"]   = cert.digest(QCryptographicHash::Sha1).toHex();
    r["serial_number"]      = cert.serialNumber();
    r["valid_from"]         = cert.effectiveDate().toString(Qt::ISODate);
    r["expiry_date"]        = cert.expiryDate().toString(Qt::ISODate);
    r["expired"]            = cert.expiryDate() < QDateTime::currentDateTime();
    r["self_signed"]        = (cert.issuerInfo(QSslCertificate::CommonName)
                                  == cert.subjectInfo(QSslCertificate::CommonName));
    r["blacklisted"]        = m_blockedCerts.contains(fp);
    if (r["blacklisted"].toBool()) r["blacklist_reason"] = m_blockedCerts[fp];
    r["trusted"]            = m_trustedCerts.contains(fp);
    r["days_until_expiry"]  = QDateTime::currentDateTime().daysTo(cert.expiryDate());
    r["expiry_warning"]     = r["days_until_expiry"].toLongLong() < 30;
    return r;
}

void SSLInspector::startMITMProxy()
{
    if (m_caCertificate.isNull() || m_caPrivateKey.isNull()) {
        emit logMessage("WARN", "[SSL-MITM] No CA cert — generate with: openssl req -new -x509 -days 3650 -keyout ca.key -out ca.crt -nodes -subj '/CN=SentinelCA'");
        return;
    }
    if (!m_mitmServer) {
        m_mitmServer = new QTcpServer(this);
        connect(m_mitmServer, &QTcpServer::newConnection, this, &SSLInspector::onMITMNewConnection);
    }
    if (!m_mitmServer->isListening()) {
        if (!m_mitmServer->listen(QHostAddress::LocalHost, m_mitmPort)) {
            emit logMessage("WARN", QString("[SSL-MITM] Bind failed on port %1: %2")
                            .arg(m_mitmPort).arg(m_mitmServer->errorString()));
            return;
        }
        emit logMessage("INFO", QString("[SSL-MITM] MITM proxy active on 127.0.0.1:%1").arg(m_mitmPort));
    }
}

void SSLInspector::stopMITMProxy()
{
    if (m_mitmServer) m_mitmServer->close();
    emit logMessage("INFO", "[SSL-MITM] Proxy stopped");
}

void SSLInspector::onMITMNewConnection()
{
    while (m_mitmServer && m_mitmServer->hasPendingConnections()) {
        QTcpSocket* client = m_mitmServer->nextPendingConnection();
        if (!client) continue;
        QThread* t = QThread::create([this, client]{ handleMITMSession(client); });
        connect(t, &QThread::finished, t, &QThread::deleteLater);
        connect(t, &QThread::finished, client, &QTcpSocket::deleteLater);
        t->start();
    }
}

void SSLInspector::handleMITMSession(QTcpSocket* rawClient)
{
    if (!rawClient->waitForReadyRead(5000)) { rawClient->close(); return; }
    QByteArray peek = rawClient->peek(2048);
    QString targetHost;
    quint16 targetPort = 443;

    if (peek.startsWith("CONNECT ")) {
        
        QByteArray firstLine = rawClient->readLine().trimmed();
        QList<QByteArray> parts = firstLine.split(' ');
        if (parts.size() >= 2) {
            QByteArray hostPort = parts[1];
            targetHost = QString::fromLatin1(hostPort.split(':').value(0));
            targetPort = hostPort.split(':').value(1).toUShort();
            if (targetPort == 0) targetPort = 443;
        }
        while (rawClient->canReadLine()) rawClient->readLine();  
        rawClient->write("HTTP/1.1 200 Connection Established\r\n\r\n");
        rawClient->waitForBytesWritten(2000);
    } else {
        targetHost = extractSNI(peek);
        if (targetHost.isEmpty()) { rawClient->close(); return; }
    }
    if (targetHost.isEmpty()) { rawClient->close(); return; }

    QMutexLocker lk(&m_mutex);
    m_totalInspections++;
    bool excluded = m_excludedDomains.contains(targetHost.toLower());
    bool mitmActive = m_mitmEnabled;
    lk.unlock();

    if (excluded || !mitmActive) { connectPassthrough(rawClient, targetHost, targetPort); return; }

    QSslSocket upstream;
    upstream.setPeerVerifyMode(QSslSocket::VerifyPeer);
    upstream.connectToHostEncrypted(targetHost, targetPort);
    if (!upstream.waitForEncrypted(10000)) {
        emit logMessage("WARN", "[SSL-MITM] Upstream failed: " + targetHost);
        rawClient->close(); return;
    }

    QList<QSslCertificate> chain = upstream.peerCertificateChain();
    bool chainOk    = validateCertificateChain(chain, targetHost);
    bool isMalicious = !chain.isEmpty() && checkCertificateBlacklist(chain.first());
    QString cipherName = upstream.sessionCipher().name();
    bool weakCipher = isCipherWeak(cipherName);

    if (isMalicious || !chainOk) {
        QString reason = isMalicious ? "Malicious cert" : "Untrusted chain";
        { QMutexLocker lk2(&m_mutex); m_blockedConnections++; m_maliciousCerts++; }
        logInspectionResult(rawClient->peerAddress().toString(), targetHost, targetPort, "BLOCKED", reason);
        emit inspectionCompleted(targetHost, false, reason);
        rawClient->close(); upstream.disconnectFromHost(); return;
    }
    if (weakCipher)
        emit logMessage("WARN", QString("[SSL-MITM] Weak cipher %1 on %2").arg(cipherName, targetHost));

    QSslCertificate forged = forgeServerCertificate(chain.isEmpty() ? QSslCertificate() : chain.first(), targetHost);

    QSslSocket clientSsl;
    if (!clientSsl.setSocketDescriptor(rawClient->socketDescriptor())) {
        rawClient->close(); upstream.disconnectFromHost(); return;
    }
    QSslConfiguration conf = QSslConfiguration::defaultConfiguration();
    conf.setLocalCertificate(forged);
    conf.setPrivateKey(m_caPrivateKey);
    clientSsl.setSslConfiguration(conf);
    clientSsl.startServerEncryption();

    if (!clientSsl.waitForEncrypted(8000)) {
        emit logMessage("WARN", "[SSL-MITM] Client TLS handshake failed: " + targetHost);
        upstream.disconnectFromHost(); return;
    }

    { QMutexLocker lk3(&m_mutex); m_mitmConnections++; m_allowedConnections++; }
    emit mitmConnectionStarted(rawClient->peerAddress().toString(), targetHost);

    pipeMITMTraffic(&clientSsl, &upstream, targetHost);

    logInspectionResult(clientSsl.peerAddress().toString(), targetHost, targetPort,
                        "INSPECTED", "cipher=" + cipherName);
    emit inspectionCompleted(targetHost, true, "OK — inspected");
    clientSsl.disconnectFromHost();
    upstream.disconnectFromHost();
}

void SSLInspector::pipeMITMTraffic(QSslSocket* clientSsl, QSslSocket* upstream,
                                    const QString& targetHost)
{
    
    // UAF FIX (was CRITICAL): the old code did t1->wait(60000) then RETURNED — so
    // when an attacker kept the connection open past 60s, the parent destroyed the
    // stack-allocated sockets while these threads were STILL dereferencing them.
    // Now: (a) a shared stop flag + a hard session deadline guarantee both threads
    // terminate, and (b) we JOIN both with NO timeout before returning, so the
    // sockets always outlive every reference to them.
    auto stop = std::make_shared<std::atomic<bool>>(false);
    const qint64 deadline = QDateTime::currentMSecsSinceEpoch() + 300000;  // 5-min hard cap

    QThread* t1 = QThread::create([=] {
        while (!stop->load() &&
               (clientSsl->state() == QAbstractSocket::ConnectedState ||
                clientSsl->bytesAvailable() > 0)) {
            if (QDateTime::currentMSecsSinceEpoch() > deadline) break;
            if (!clientSsl->waitForReadyRead(300)) continue;
            QByteArray data = clientSsl->readAll();
            if (data.isEmpty()) continue;
            inspectPayload(data, targetHost);
            upstream->write(data);
            upstream->waitForBytesWritten(2000);
        }
        stop->store(true);   // tell the peer direction to wind down too
    });

    QThread* t2 = QThread::create([=] {
        while (!stop->load() &&
               (upstream->state() == QAbstractSocket::ConnectedState ||
                upstream->bytesAvailable() > 0)) {
            if (QDateTime::currentMSecsSinceEpoch() > deadline) break;
            if (!upstream->waitForReadyRead(300)) continue;
            QByteArray data = upstream->readAll();
            if (data.isEmpty()) continue;
            inspectPayload(data, targetHost);
            clientSsl->write(data);
            clientSsl->waitForBytesWritten(2000);
        }
        stop->store(true);
    });
    t1->start(); t2->start();
    t1->wait(); t2->wait();             // full join — sockets cannot die while in use
    delete t1; delete t2;
}

void SSLInspector::inspectPayload(const QByteArray& data, const QString& host)
{
    static const QList<QPair<QByteArray,QString>> sigs = {
        {QByteArray("\x4d\x5a\x90\x00"),      "PE executable in TLS stream"},
        {QByteArray("eval(base64"),             "Obfuscated JS payload"},
        {QByteArray("${jndi:"),                 "Log4Shell in TLS traffic"},
        {QByteArray("sekurlsa"),                "Mimikatz in TLS stream"},
        {QByteArray("X-C2-Beacon:"),            "C2 beacon header"},
        {QByteArray("beacon.dll"),              "Cobalt Strike beacon"},
        {QByteArray("WNcry@2ol7"),              "WannaCry ransomware"},
        {QByteArray("vssadmin delete shadows"), "Ransomware shadow delete"},
        {QByteArray("powershell -enc "),        "Encoded PS command"},
        {QByteArray("IEX(New-Object"),          "PowerShell cradle"},
    };
    for (const auto& sig : sigs) {
        if (data.contains(sig.first)) {
            emit logMessage("CRIT",
                QString("[SSL-MITM] THREAT in TLS stream to %1: %2").arg(host, sig.second));
            QMutexLocker lk(&m_mutex);
            m_maliciousCerts++;
        }
    }
}

QSslCertificate SSLInspector::forgeServerCertificate(const QSslCertificate& ,
                                                       const QString& )
{

    return m_caCertificate;
}

void SSLInspector::connectPassthrough(QTcpSocket* client, const QString& host, quint16 port)
{
    QTcpSocket up;
    up.connectToHost(host, port);
    if (!up.waitForConnected(5000)) { client->close(); return; }
    while (client->state() == QAbstractSocket::ConnectedState &&
           up.state()     == QAbstractSocket::ConnectedState) {
        if (client->waitForReadyRead(100)) { up.write(client->readAll()); up.waitForBytesWritten(1000); }
        if (up.waitForReadyRead(100))      { client->write(up.readAll()); client->waitForBytesWritten(1000); }
    }
    client->close();
}

void SSLInspector::logInspectionResult(const QString& cip, const QString& domain,
                                        quint16 port, const QString& action,
                                        const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    m_inspectionLog.prepend(QVariantMap{
        {"timestamp", QDateTime::currentDateTime().toString(Qt::ISODate)},
        {"client_ip", cip}, {"domain", domain}, {"port",(int)port},
        {"action", action}, {"reason", reason}
    });
    while (m_inspectionLog.size() > MAX_LOG_SIZE) m_inspectionLog.removeLast();
}

QString SSLInspector::extractSNI(const QByteArray& ch) const
{
    if (ch.size() < 5 || (unsigned char)ch[0] != 0x16) return {};
    int pos = 5;
    if (pos + 4 > ch.size() || (unsigned char)ch[pos] != 0x01) return {};
    pos += 4;
    if (pos + 34 > ch.size()) return {};
    pos += 34;
    if (pos >= ch.size()) return {};
    pos += 1 + (unsigned char)ch[pos];
    if (pos + 2 > ch.size()) return {};
    pos += 2 + (((unsigned char)ch[pos] << 8) | (unsigned char)ch[pos+1]);
    if (pos >= ch.size()) return {};
    pos += 1 + (unsigned char)ch[pos];
    if (pos + 2 > ch.size()) return {};
    int extEnd = pos + 2 + (((unsigned char)ch[pos] << 8) | (unsigned char)ch[pos+1]);
    pos += 2;
    while (pos + 4 <= extEnd && pos + 4 <= ch.size()) {
        int eType = ((unsigned char)ch[pos]<<8)|(unsigned char)ch[pos+1];
        int eLen  = ((unsigned char)ch[pos+2]<<8)|(unsigned char)ch[pos+3];
        pos += 4;
        if (eType == 0x0000 && eLen > 5 && pos + eLen <= ch.size()) {
            int nLen = ((unsigned char)ch[pos+3]<<8)|(unsigned char)ch[pos+4];
            if (pos + 5 + nLen <= ch.size())
                return QString::fromLatin1(ch.mid(pos+5, nLen));
        }
        pos += eLen;
    }
    return {};
}

void SSLInspector::processConnection(const QString& cip, const QString& domain, quint16 port)
{
    QMutexLocker lk(&m_mutex);
    m_totalInspections++;
    if (m_excludedDomains.contains(domain.toLower())) {
        m_allowedConnections++;
        lk.unlock();
        logInspectionResult(cip, domain, port, "ALLOWED", "Excluded");
        emit inspectionCompleted(domain, true, "Excluded domain");
        return;
    }
    for (const auto& e : m_phishingPatterns) {
        if (e.pattern.match(domain.toLower()).hasMatch()) {
            m_blockedConnections++;
            lk.unlock();
            logInspectionResult(cip, domain, port, "BLOCKED", e.category);
            emit inspectionCompleted(domain, false, e.category);
            return;
        }
    }
    m_allowedConnections++;
    lk.unlock();
    logInspectionResult(cip, domain, port, "ALLOWED", "Clean");
    emit inspectionCompleted(domain, true, "Clean");
}

void SSLInspector::parseCertificateChain(const QList<QSslCertificate>& chain)
{
    for (const auto& cert : chain) {
        if (checkCertificateBlacklist(cert)) {
            QMutexLocker lk(&m_mutex); m_maliciousCerts++;
        }
    }
}

QVariantMap SSLInspector::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_inspections", m_totalInspections},
        {"allowed",           m_allowedConnections},
        {"blocked",           m_blockedConnections},
        {"malicious_certs",   m_maliciousCerts},
        {"mitm_connections",  m_mitmConnections},
        {"trusted_certs",     (int)m_trustedCerts.size()},
        {"blocked_certs",     (int)m_blockedCerts.size()},
        {"mitm_enabled",      m_mitmEnabled},
        {"proxy_port",        (int)m_mitmPort},
        {"phishing_patterns", (int)m_phishingPatterns.size()},
    };
}

QVariantList SSLInspector::recentInspections(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_inspectionLog.mid(0, max);
}
