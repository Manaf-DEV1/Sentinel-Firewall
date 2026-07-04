// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QSet>
#include <QMap>
#include <QVariantMap>
#include <QVariantList>
#include <QNetworkAccessManager>
#include <QHostAddress>

enum class AnonType {
    TOR_EXIT,
    TOR_RELAY,
    VPN_PROVIDER,
    DATACENTER,
    OPEN_PROXY,
    RESIDENTIAL_PROXY,
    HOSTING_PROVIDER,
    UNKNOWN
};

struct AnonResult {
    bool        isAnonymous   = false;
    AnonType    type          = AnonType::UNKNOWN;
    QString     provider;          
    QString     country;
    QString     asn;
    int         confidence    = 0; 
    QStringList detectionMethods;  
};

class VPNTorDetector : public QObject {
    Q_OBJECT
public:
    explicit VPNTorDetector(QObject* parent = nullptr);
    ~VPNTorDetector();

    AnonResult  detect(const QString& ip) const;
    QVariantMap detectAsMap(const QString& ip) const;

    void        detectAsync(const QStringList& ips);

    void        updateTorExitList();

    void        updateVPNRanges();

    void        addKnownTorExit(const QString& ip);
    void        addKnownVPNRange(const QString& cidr, const QString& provider);
    void        addKnownDatacenterRange(const QString& cidr, const QString& asn);

    bool        hasOpenProxyPorts(const QString& ip);

    QVariantList recentDetections(int max = 200) const;
    QVariantMap  statistics() const;

    void setAutoUpdateEnabled(bool on);

signals:
    void anonymousIPDetected(const QString& ip, const AnonResult& result);
    void torExitDetected(const QString& ip);
    void vpnDetected(const QString& ip, const QString& provider);
    void updateComplete(int torExits, int vpnRanges);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onTorListReady();
    void onVPNFeedReady();
    void scheduledUpdate();

private:
    bool ipInCIDR(const QString& ip, const QString& cidr) const;
    bool isDatacenterIP(const QString& ip) const;
    bool isTorExit(const QString& ip) const;
    bool isVPNRange(const QString& ip, QString& providerOut) const;
    bool hasCommonVPNPort(const QString& ip) const;
    bool reverseDNSLooksLikeVPN(const QString& ip) const;
    QString  resolveReverseDNS(const QString& ip) const;
    void     recordDetection(const QString& ip, const AnonResult& r);

    mutable QMutex m_mutex;
    QSet<QString>                   m_torExits;
    QMap<QString,QString>           m_vpnRanges;      
    QMap<QString,QString>           m_datacenterRanges; 
    QVariantList                    m_detectionLog;
    QNetworkAccessManager*          m_nam = nullptr;
    QTimer*                         m_updateTimer = nullptr;
    bool                            m_autoUpdate = true;

    qint64 m_totalChecked  = 0;
    qint64 m_totalAnon     = 0;
    qint64 m_totalTor      = 0;
    qint64 m_totalVPN      = 0;

    static const QList<int> VPN_PORTS;

    void loadBuiltinRanges();
};
