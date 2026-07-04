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
#include <QSet>
#include <QProcess>
#include <QDateTime>

struct EDRProcess {
    int     pid;
    QString name;
    QString exe;
    QString cmdline;
    QString user;
    quint64 memBytes   = 0;
    double  cpuPercent = 0.0;
    int     ppid       = 0;
    bool    isSuspicious = false;
    QString suspiciousReason;
    QString sha256;
};

struct EDREvent {
    enum Type { ProcessCreate, ProcessTerminate, FileWrite, FileDelete,
                NetworkConnect, ModuleLoad, PrivilegeEsc };
    Type    type;
    int     pid;
    QString process;
    QString detail;
    int     severity  = 0;
    QString mitre;
    QDateTime timestamp;
};

class EDREngine : public QObject {
    Q_OBJECT
public:
    explicit EDREngine(QObject* parent = nullptr);
    ~EDREngine();

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    QVariantList runningProcesses() const;
    QVariantList recentEvents(int max = 200) const;
    QVariantMap  statistics() const;

    void setProcessWhitelist(const QStringList& procs);
    void addMaliciousHash(const QString& sha256, const QString& name);

signals:
    void threatProcessDetected(const EDRProcess& proc);
    void edrEvent(const EDREvent& evt);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void scanProcesses();
    void scanNetworkConnections();

private:
    void   parseProc();
    bool   isSuspicious(const EDRProcess& proc) const;
    QString hashExecutable(const QString& path) const;
    QMap<int, EDRProcess> readAllProcesses() const;
    void   detectNewProcesses(const QMap<int, EDRProcess>& current);
    void   emitEvent(EDREvent::Type type, int pid, const QString& proc,
                     const QString& detail, int severity, const QString& mitre = "");

    mutable QMutex          m_mutex;
    bool                    m_running  = false;
    QMap<int, EDRProcess>   m_processes;  
    QList<EDREvent>         m_events;
    QSet<QString>           m_whitelist;
    QMap<QString,QString>   m_malHashes;  
    QTimer*                 m_procTimer  = nullptr;
    QTimer*                 m_netTimer   = nullptr;

    qint64  m_eventsTotal   = 0;
    qint64  m_threatsFound  = 0;
    static constexpr int MAX_EVENTS = 10000;

    static const QStringList MALICIOUS_PROC_NAMES;
};
