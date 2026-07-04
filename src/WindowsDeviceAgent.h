// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <functional>
#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QNetworkAccessManager>
#include <QProcess>

struct WindowsTelemetry {
    QString  deviceIP;
    QString  hostname;
    QString  domain;
    QString  osVersion;         
    QString  architecture;      
    QString  lastBootTime;
    QString  currentUser;
    bool     isJoinedToDomain  = false;
    bool     isDomainController= false;

    QVariantList processes;     
    QStringList  suspiciousProcesses;

    QVariantList services;      
    QStringList  suspiciousServices;

    QVariantList persistenceKeys; 

    QVariantList connections;   
    QStringList  externalConnections;
    QStringList  maliciousConnections;

    QVariantList installedSoftware; 
    QStringList  vulnerableSoftware;  

    QVariantList eventLogAnomalies;  

    QVariantList scheduledTasks;     
    QStringList  suspiciousTasks;

    QVariantList loadedDrivers;      
    QStringList  unsignedDrivers;    

    int          threatLevel         = 0;  
    QStringList  threats;
    QStringList  mitreTechniques;
    QStringList  recommendations;
    bool         malwareDetected     = false;
    bool         ransomwareDetected  = false;
    bool         c2Detected          = false;
    bool         lateralMovement     = false;
    bool         privilegeEscalation = false;
    bool         credentialDump      = false;

    QDateTime    scanTime;
    qint64       scanDurationMs      = 0;
};

class WindowsDeviceAgent : public QObject {
    Q_OBJECT
public:
    explicit WindowsDeviceAgent(QObject* parent = nullptr);
    ~WindowsDeviceAgent();

    void scanDevice(const QString& ip, const QString& username = "",
                    const QString& password = "", const QString& domain = "");

    void scanDeviceList(const QStringList& ips,
                        const QString& domainUser = "",
                        const QString& domainPass = "");

    void setDomainCredentials(const QString& user, const QString& password, const QString& domain);

    WindowsTelemetry lastResult(const QString& ip) const;
    QVariantMap      lastResultAsMap(const QString& ip) const;
    QVariantList     allResultsAsMaps() const;

    void setCVEChecker(std::function<QStringList(const QString&, const QString&)> checker);

    QVariantMap statistics() const;

signals:
    void scanStarted(const QString& ip);
    void scanCompleted(const WindowsTelemetry& result);
    void threatFound(const QString& ip, int level, const QString& description);
    void malwareDetected(const QString& ip, const QString& details);
    void credentialDumpDetected(const QString& ip);
    void ransomwareDetected(const QString& ip, const QString& details);
    void vulnerableSoftwareFound(const QString& ip, const QString& software,
                                  const QString& cveId);
    void logMessage(const QString& level, const QString& msg);

private:
    void performScan(const QString& ip, const QString& user,
                     const QString& pass, const QString& domain);

    QVariantList collectProcesses(const QString& ip, const QString& user,
                                   const QString& pass);
    QVariantList collectServices(const QString& ip, const QString& user,
                                  const QString& pass);
    QVariantList collectConnections(const QString& ip, const QString& user,
                                     const QString& pass);
    QVariantList collectInstalledSoftware(const QString& ip, const QString& user,
                                           const QString& pass);
    QVariantList collectPersistenceKeys(const QString& ip, const QString& user,
                                         const QString& pass);
    QVariantList collectScheduledTasks(const QString& ip, const QString& user,
                                        const QString& pass);
    QVariantList collectDrivers(const QString& ip, const QString& user,
                                 const QString& pass);
    QVariantList collectEventLogAnomalies(const QString& ip, const QString& user,
                                           const QString& pass);
    QString      collectOSInfo(const QString& ip, const QString& user,
                                const QString& pass);

    QStringList  runWMIQuery(const QString& ip, const QString& user,
                              const QString& pass, const QString& wql);

    void analyzeThreats(WindowsTelemetry& t);
    bool isSuspiciousProcess(const QString& name, const QString& cmd, const QString& path);
    bool isRansomwareProcess(const QString& name, const QString& cmd);
    bool isCredentialDumper(const QString& name, const QString& cmd);
    bool isC2Communication(const QString& remoteIP, int remotePort);
    bool isPersistenceKey(const QString& keyPath, const QString& value);
    void matchCVEs(WindowsTelemetry& t);

    mutable QMutex                          m_mutex;
    QMap<QString, WindowsTelemetry>         m_results;
    QString                                 m_domainUser;
    QString                                 m_domainPass;
    QString                                 m_domainName;
    std::function<QStringList(const QString&, const QString&)> m_cveChecker;
    QNetworkAccessManager*                  m_nam = nullptr;
    int                                     m_totalScanned = 0;
    int                                     m_threatsFound = 0;

    static const QStringList CREDENTIAL_DUMPERS;
    static const QStringList RANSOMWARE_PROCESSES;
    static const QStringList C2_FRAMEWORKS;
    static const QList<int>  C2_PORTS;
    static const QStringList SUSPICIOUS_PERSISTENCE_PATHS;
};
