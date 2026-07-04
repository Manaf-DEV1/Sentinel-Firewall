// ============================================================================
//  SentinelFirewall v9.7
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QStringList>
#include <QVariantMap>
#include <QList>

class FirewallEngine;
class DeviceScanner;
class ForensicTimeline;
class XDREngine;
class JA4Fingerprinter;
class PostExploitLogger;

enum class DeviceClass {
    UNKNOWN,
    WORKSTATION,
    SERVER,
    LAPTOP,
    MOBILE,
    PRINTER,
    CAMERA,
    NAS,
    ROUTER_SWITCH,
    FIREWALL_APPLIANCE,
    IOT_GENERIC,
    SMART_HOME_HUB,
    PLC_SCADA,
    HMI,
    HISTORIAN,
    VIRTUAL_MACHINE,
    CONTAINER,
    MEDICAL_DEVICE,
    POS_TERMINAL,
    SMART_TV,
    GAMING_CONSOLE
};

enum class OSFamily {
    UNKNOWN_OS,
    WINDOWS,
    LINUX,
    MACOS,
    IOS,
    ANDROID,
    BSD,
    EMBEDDED_RTOS,
    CISCO_IOS,
    JUNOS,
    VXWORKS,
    QNX
};

struct TCPSignature {
    int initialTTL = 64;
    int windowSize = 0;
    int mss = 0;
    QString options;
    bool df = false;
};

struct DeviceProfile {
    QString ip;
    QString mac;
    QString vendor;
    QString hostname;
    DeviceClass deviceClass = DeviceClass::UNKNOWN;
    QString deviceClassStr;
    OSFamily osFamily = OSFamily::UNKNOWN_OS;
    QString osFamilyStr;
    QString osVersion;
    QString model;
    QString manufacturer;
    QString firmware;
    QStringList services;
    QStringList openPorts;
    QStringList ja4Fingerprints;
    QStringList userAgents;
    QStringList mdnsServices;
    QString snmpSysDescr;
    QString snmpSysObjectID;
    QString dhcpVendorClass;
    QString dhcpHostName;
    QStringList signals_collected;
    double  confidence = 0.0;
    int     riskScore = 0;
    QStringList riskFactors;
    bool    isIoT = false;
    bool    isOT = false;
    bool    isPrinter = false;
    bool    isCamera = false;
    bool    isSCADA = false;
    bool    isVM = false;
    bool    isMobile = false;
    bool    isManaged = false;
    bool    isAnomalous = false;
    QString anomalyReason;
    QDateTime firstSeen;
    QDateTime lastSeen;
};

class DeviceFingerprint : public QObject {
    Q_OBJECT
public:
    explicit DeviceFingerprint(QObject* parent = nullptr);
    ~DeviceFingerprint();

    void setFirewallEngine(FirewallEngine* fw);
    void setDeviceScanner(DeviceScanner* d);
    void setForensicTimeline(ForensicTimeline* t);
    void setXDREngine(XDREngine* x);
    void setJA4Fingerprinter(JA4Fingerprinter* j);
    void setPostExploitLogger(PostExploitLogger* p);

    void start();
    void stop();
    bool isRunning() const;

    void identifyByMAC(const QString& ip, const QString& mac);
    void identifyByBanner(const QString& ip, const QString& port, const QString& banner);
    void identifyByDHCP(const QString& ip, const QString& mac, const QString& vendorClass,
                          const QString& hostName = QString());
    void identifyByJA4T(const QString& ip, const QString& ja4t);
    void identifyByJA4(const QString& ip, const QString& ja4);
    void identifyByHTTPUserAgent(const QString& ip, const QString& userAgent);
    void identifyByTCPSignature(const QString& ip, const TCPSignature& sig);
    void identifyBySNMP(const QString& ip, const QString& sysDescr,
                         const QString& sysObjectID = QString());
    void identifyByMDNS(const QString& ip, const QString& serviceType,
                         const QString& txtRecord = QString());
    void identifyByHostname(const QString& ip, const QString& hostname);
    void identifyByOpenPorts(const QString& ip, const QStringList& openPorts);

    void recomputeProfile(const QString& ip);

    DeviceProfile profile(const QString& ip) const;
    QList<DeviceProfile> allProfiles() const;
    QList<DeviceProfile> profilesByClass(DeviceClass cls) const;
    QList<DeviceProfile> profilesByClass(const QString& deviceClassStr) const;
    QList<DeviceProfile> anomalousDevices() const;
    int riskScoreForDevice(const QString& ip) const;

    bool exportAsJSON(const QString& path) const;
    bool exportAsCSV(const QString& path) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newDeviceIdentified(const DeviceProfile& profile);
    void deviceProfileUpdated(const DeviceProfile& profile);
    void anomalousDeviceDetected(const DeviceProfile& profile);
    void otScadaDeviceDetected(const DeviceProfile& profile);

private slots:
    void onRecomputeTimer();

private:
    void   initOUIDatabase();
    void   initTCPSignatureDB();
    void   initJA4DB();
    void   initMDNSServiceMap();
    QString lookupMACVendor(const QString& mac) const;
    // Bounded accessor for m_profiles — caller MUST already hold m_mutex. Caps the
    // map and evicts the stalest profile so a spoofed-source flood can't OOM us.
    DeviceProfile& profileRefLocked(const QString& ip);
    void   classifyByVendor(DeviceProfile& p);
    void   classifyByBanner(DeviceProfile& p, const QString& banner);
    void   classifyByTCPSig(DeviceProfile& p, const TCPSignature& s);
    void   classifyByUserAgent(DeviceProfile& p, const QString& ua);
    void   classifyByMDNS(DeviceProfile& p, const QString& serviceType);
    void   classifyByJA4(DeviceProfile& p, const QString& ja4);
    void   classifyBySNMP(DeviceProfile& p, const QString& sysDescr);
    void   classifyByPorts(DeviceProfile& p);
    void   classifyByHostname(DeviceProfile& p, const QString& hostname);
    void   computeRiskScore(DeviceProfile& p);
    void   detectAnomalies(DeviceProfile& p);
    QString deviceClassToString(DeviceClass c) const;
    QString osFamilyToString(OSFamily o) const;
    void   forwardToXDR(const DeviceProfile& p, const QString& reason);
    void   recordToTimeline(const DeviceProfile& p, const QString& kind);

    bool m_running = false;
    QTimer* m_recomputeTimer = nullptr;

    FirewallEngine*    m_fw = nullptr;
    DeviceScanner*     m_scanner = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    XDREngine*         m_xdr = nullptr;
    JA4Fingerprinter*  m_ja4Engine = nullptr;
    PostExploitLogger* m_postExploit = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, DeviceProfile> m_profiles;
    QHash<QString, QString>       m_macVendorCache;
    QHash<QString, QString>       m_ja4UserAgentMap;
    QHash<QString, QString>       m_mdnsServiceMap;
    qint64 m_devicesIdentified = 0;
    qint64 m_anomaliesDetected = 0;
    qint64 m_otDevicesDetected = 0;
    qint64 m_recomputesDone = 0;
};
