// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QNetworkAccessManager>
#include <QProcess>
#include <QSet>
#include <QQueue>

enum class DeviceThreatLevel { CLEAN=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4 };

struct PortInfo {
    int         port;
    QString     protocol;     
    QString     service;      
    QString     state;        
    QString     version;      
    bool        isThreat;     
    QString     threatReason;
};

struct ConnectionInfo {
    QString     localIP;
    int         localPort;
    QString     remoteIP;
    int         remotePort;
    QString     protocol;
    QString     state;        
    QString     processName;
    int         pid;
    bool        isExternal;
    bool        isMalicious;  
    QString     maliciousReason;
    QString     geoCountry;
    QString     geoOrg;
    bool        isTorVPN;
};

struct ProcessInfo {
    int         pid;
    QString     name;
    QString     executablePath;
    QString     cmdline;
    QString     user;
    double      cpuPercent;
    qint64      memBytes;
    bool        isSuspicious;
    QString     suspiciousReason;
    QString     sha256;       
    bool        hashKnownMalicious;
    QStringList openFiles;
    QList<ConnectionInfo> connections;
};

struct DeviceScanResult {
    QString     deviceIP;
    QString     hostname;
    QString     macAddress;
    QString     osType;       
    QString     osVersion;
    bool        reachable;
    QDateTime   scanTime;
    qint64      scanDurationMs;

    DeviceThreatLevel   threatLevel;
    QStringList         threats;          
    QStringList         iocs;             
    QStringList         mitreTechniques;  

    QList<PortInfo>       openPorts;
    QList<PortInfo>       dangerousPorts; 

    QList<ConnectionInfo> connections;
    QList<ConnectionInfo> externalConnections;
    QList<ConnectionInfo> maliciousConnections;

    QList<ProcessInfo>    processes;
    QList<ProcessInfo>    suspiciousProcesses;

    bool    malwareDetected    = false;
    bool    ransomwareDetected = false;
    bool    rootkitSuspected   = false;
    bool    cryptominerFound   = false;
    bool    c2BeaconFound      = false;
    bool    lateralMovement    = false;

    QStringList exposedCVEs;  

    QStringList recommendations;
};

class DeviceScanner : public QObject {
    Q_OBJECT
public:
    explicit DeviceScanner(QObject* parent = nullptr);
    ~DeviceScanner();

    void scanDevice(const QString& ip, bool deepScan = false);

    void scanSubnet(const QString& cidr, bool deepScan = false);

    void scanDeviceList(const QStringList& ips, bool deepScan = false);

    DeviceScanResult lastResult(const QString& ip) const;
    QVariantMap      lastResultAsMap(const QString& ip) const;

    QList<DeviceScanResult> allResults() const;

    bool isScanning() const { return m_scanning; }
    int  pendingCount() const;

    void addMaliciousIP(const QString& ip, const QString& reason);
    void addMaliciousHash(const QString& hash, const QString& malwareName);
    void addKnownVulnerablePort(int port, const QString& reason);
    void updateThreatIntel(const QVariantList& feeds);

    QVariantMap statistics() const;

signals:
    void scanStarted(const QString& ip);
    void scanCompleted(const DeviceScanResult& result);
    void threatFound(const QString& ip, DeviceThreatLevel level, const QString& description);
    void malwareDetected(const QString& ip, const QString& malwareName, const QString& details);
    void ransomwareDetected(const QString& ip, const QString& details);
    void criticalPortOpen(const QString& ip, int port, const QString& service);
    void maliciousConnectionFound(const QString& localIP, const QString& remoteIP, const QString& reason);
    void subnetScanComplete(const QString& cidr, int devicesFound, int threatsFound);
    void logMessage(const QString& level, const QString& msg);
    void progressUpdate(int completed, int total);

private:
    void performScan(const QString& ip, bool deepScan);
    QList<PortInfo>  portScan(const QString& ip);
    QList<ConnectionInfo> getConnections(const QString& ip);
    QList<ProcessInfo> getProcesses(const QString& ip);
    QString          grabBanner(const QString& ip, int port, const QString& proto);
    QString          detectOS(const QString& ip);
    bool             checkIP(const QString& ip, QString& reason) const;
    bool             checkHash(const QString& hash, QString& malwareName) const;
    QString          serviceNameForPort(int port);
    DeviceThreatLevel assessThreat(DeviceScanResult& result);
    QString          resolveHostname(const QString& ip) const;
    QString          getMacAddress(const QString& ip) const;
    bool             isRansomwareProcess(const QString& name, const QString& cmd) const;
    bool             isCryptoMiner(const QString& name, const QString& cmd) const;
    bool             isC2Beacon(const ConnectionInfo& conn) const;
    QString          lookupGeo(const QString& ip) const;
    void             correlateWithCVEs(DeviceScanResult& result);

    mutable QMutex              m_mutex;
    QMap<QString, DeviceScanResult> m_results;
    QSet<QString>               m_maliciousIPs;
    QMap<QString, QString>      m_maliciousHashes;  
    QMap<int, QString>          m_dangerousPorts;   
    QNetworkAccessManager*      m_nam = nullptr;
    bool                        m_scanning = false;
    int                         m_totalScanned = 0;
    int                         m_threatsFound = 0;
    QQueue<QPair<QString,bool>> m_scanQueue;   

    static const QMap<int,QString> DANGEROUS_PORTS;
    
    static const QStringList RANSOMWARE_PROCESSES;
    
    static const QStringList MINER_STRINGS;
};
