#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

struct MemForensicProcess {
    int pid = 0;
    int ppid = 0;
    QString name;
    QString cmdline;
    QString offset;
    bool   isHidden = false;
    bool   isInjected = false;
    bool   hasUnusualParent = false;
    QStringList suspiciousIndicators;
};

struct MemForensicConnection {
    QString protocol;
    QString localAddr;
    quint16 localPort = 0;
    QString remoteAddr;
    quint16 remotePort = 0;
    QString state;
    int     pid = 0;
    QString processName;
};

struct MemForensicReport {
    QString id;
    QString dumpPath;
    QString hostOS;
    qint64  dumpSizeMB = 0;
    QList<MemForensicProcess>     processes;
    QList<MemForensicConnection>  connections;
    QStringList malfindHits;
    QStringList yaraHits;
    QStringList rootkitIndicators;
    QStringList apihookHits;
    QStringList persistenceHits;
    QStringList suspiciousModules;
    QStringList timeline;
    QString  verdict;
    int      maliciousIndicators = 0;
    qint64   analysisTimeMs = 0;
    QDateTime analyzedAt;
};

class MemoryForensics : public QObject {
    Q_OBJECT
public:
    explicit MemoryForensics(QObject* parent = nullptr);
    ~MemoryForensics();

    void start();
    void stop();
    bool isRunning() const;

    bool isVolatilityAvailable() const;
    bool isAVMLAvailable() const;

    QString captureLiveMemory(const QString& outputPath);
    MemForensicReport analyzeDump(const QString& dumpPath, const QString& osHint = "linux");
    MemForensicReport analyzeLiveSystem();

    QList<MemForensicReport> recentReports(int limit = 20) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void analysisComplete(const MemForensicReport& r);
    void rootkitDetected(const QString& dumpPath, const QStringList& indicators);

private:
    bool   probeVolatility();
    bool   probeAVML();
    QString volatilityCmd() const;
    QStringList runVolatilityPlugin(const QString& dump, const QString& plugin, const QString& osHint) const;
    void   parseProcesses(const QStringList& output, MemForensicReport& r) const;
    void   parseConnections(const QStringList& output, MemForensicReport& r) const;
    void   parseMalfind(const QStringList& output, MemForensicReport& r) const;

    bool m_running = false;
    bool m_volatilityOk = false;
    bool m_avmlOk = false;
    QString m_volatilityPath;
    mutable QMutex m_mutex;
    QList<MemForensicReport> m_reports;
    qint64 m_total = 0;
    qint64 m_malicious = 0;
};
