// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QMutex>
#include <QTimer>
#include <QSet>
#include <QMap>
#include <QVariantMap>
#include <QVariantList>
#include <QNetworkAccessManager>
#include <QSqlDatabase>

struct JA4Identification {
    QString application;
    QString library;
    QString device;
    QString os;
    QString userAgent;
    bool    verified = false;
    bool    found    = false;
};

struct JA4Result {
    QString ja4;        
    QString ja4s;       
    QString ja4h;       
    QString ja4l;       
    QString srcIP;
    QString dstIP;
    quint16 dstPort;
    bool    isMalicious = false;
    QString maliciousFamily;
    double  confidence  = 0.0;
    QString timestamp;
};

class JA4Fingerprinter : public QObject {
    Q_OBJECT
public:
    explicit JA4Fingerprinter(QObject* parent = nullptr);

    JA4Result fingerprint(const QByteArray& clientHello,
                          const QString& srcIP, const QString& dstIP,
                          quint16 dstPort);

    QString computeJA4S(const QByteArray& serverHello);

    bool isMaliciousJA4(const QString& ja4, QString& familyOut) const;

    void updateDatabase();

    bool openIdentificationDB(const QString& path);
    JA4Identification identifyJA4(const QString& ja4,
                                   const QString& ja4h = QString(),
                                   const QString& ja4t = QString()) const;

    void addMaliciousJA4(const QString& ja4, const QString& family);

    QVariantList recentFingerprints(int max = 200) const;
    QVariantMap  statistics() const;

signals:
    void maliciousJA4Detected(const JA4Result& result);
    void databaseUpdated(int totalEntries);
    void logMessage(const QString& level, const QString& msg);

private:
    QString computeJA4(const QByteArray& clientHello);
    QString computeJA4L(const QByteArray& clientHello);
    QString sha256Truncate(const QString& input, int chars = 12) const;
    quint16 parseUint16(const QByteArray& data, int offset) const;

    struct ClientHelloParsed {
        quint16             tlsVersion       = 0;
        QList<quint16>      cipherSuites;
        quint8              compressionCount = 0;
        QList<quint16>      extensions;
        QList<quint16>      supportedGroups;
        QList<quint8>       pointFormats;
        QList<quint16>      sigAlgorithms;
        QString             sni;
        bool                hasSNI           = false;
        bool                hasALPN          = false;
        QStringList         alpnProtocols;
    };
    ClientHelloParsed parseClientHello(const QByteArray& data);

    mutable QMutex       m_mutex;
    
    QMap<QString,QString> m_maliciousDB;
    QList<JA4Result>     m_history;
    QNetworkAccessManager* m_nam = nullptr;
    QTimer*              m_updateTimer = nullptr;

    qint64  m_totalFingerprinted = 0;
    qint64  m_totalMalicious     = 0;
    static constexpr int MAX_HISTORY = 5000;

    mutable QSqlDatabase m_identDB;
    bool                 m_identDBOpen = false;
    qint64               m_totalIdentified = 0;

    void loadBuiltinDatabase();
};
