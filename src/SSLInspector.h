// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once
#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QSslCertificate>
#include <QSslKey>
#include <QSet>
#include <QMap>
#include <QRegularExpression>
#include <QTcpServer>
#include <QSslSocket>
#include <QVariantList>
#include <QVariantMap>

struct PhishingEntry { QRegularExpression pattern; QString category; };

class SSLInspector : public QObject {
    Q_OBJECT
public:
    explicit SSLInspector(QObject* parent = nullptr);
    ~SSLInspector();
    void setEnabled(bool);
    void setMITMEnabled(bool);
    void setCaCertificate(const QString& certPath, const QString& keyPath);
    void addInspectionDomain(const QString&);
    void removeInspectionDomain(const QString&);
    void addExcludedDomain(const QString&);
    void removeExcludedDomain(const QString&);
    QStringList inspectionDomains() const;
    QStringList excludedDomains()   const;
    void processConnection(const QString& clientIp, const QString& domain, quint16 port);
    void parseCertificateChain(const QList<QSslCertificate>&);
    QVariantMap analyzeCertificate(const QString& certPem) const;
    bool isCertificateTrusted(const QString& fingerprint) const;
    void trustCertificate(const QString& fingerprint);
    void blockCertificate(const QString& fingerprint, const QString& reason);
    bool validateCertificateChain(const QList<QSslCertificate>&, const QString& hostName = QString());
    QVariantMap statistics() const;
    QVariantList recentInspections(int max = 50) const;
    QString extractSNI(const QByteArray& clientHello) const;

signals:
    void inspectionCompleted(const QString& domain, bool allowed, const QString& reason);
    void maliciousCertificateDetected(const QString& fp, const QString& reason);
    void mitmConnectionStarted(const QString& clientIp, const QString& targetDomain);
    void statsUpdated(const QVariantMap&);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onMITMNewConnection();

private:
    void initMaliciousPatterns();
    void initWeakCiphers();
    void loadTrustedCertificates();
    void startMITMProxy();
    void stopMITMProxy();
    void handleMITMSession(QTcpSocket* rawClient);
    void pipeMITMTraffic(QSslSocket* client, QSslSocket* upstream, const QString& host);
    void inspectPayload(const QByteArray& data, const QString& host);
    void connectPassthrough(QTcpSocket* client, const QString& host, quint16 port);
    bool checkCertificateBlacklist(const QSslCertificate&);
    bool isCipherWeak(const QString& cipherName) const;
    QSslCertificate forgeServerCertificate(const QSslCertificate& orig, const QString& hostname);
    QString computeFingerprint(const QSslCertificate&) const;
    void logInspectionResult(const QString& cip, const QString& domain,
                              quint16 port, const QString& action, const QString& reason);

    mutable QMutex m_mutex;
    bool   m_enabled     = true;
    bool   m_mitmEnabled = false;
    quint16 m_mitmPort   = 8443;
    QSslCertificate m_caCertificate;
    QSslKey         m_caPrivateKey;
    QSet<QString>           m_trustedCerts;
    QMap<QString,QString>   m_blockedCerts;
    QSet<QString>           m_inspectionDomains;
    QSet<QString>           m_excludedDomains;
    QList<PhishingEntry>    m_phishingPatterns;
    QStringList             m_weakCiphers;
    QVariantList            m_inspectionLog;
    QTcpServer*             m_mitmServer  = nullptr;
    QTimer*                 m_statsTimer  = nullptr;

    qint64 m_totalInspections   = 0;
    qint64 m_allowedConnections = 0;
    qint64 m_blockedConnections = 0;
    qint64 m_maliciousCerts     = 0;
    qint64 m_mitmConnections    = 0;
    static constexpr int MAX_LOG_SIZE = 2000;
};
