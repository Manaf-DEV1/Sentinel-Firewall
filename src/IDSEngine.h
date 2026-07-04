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
#include <QList>
#include <QProcess>
#include <QDateTime>
#include <QVariantMap>
#include <QVariantList>

enum class AlertSeverity { LOW = 0, MEDIUM = 1, HIGH = 2, CRITICAL = 3 };

struct IDSSignature {
    QString       sid;
    QString       name;
    QByteArray    pattern;
    AlertSeverity severity;
    QString       mitreTechnique;
    QString       category;
    bool          enabled = true;
};

struct IDSAlert {
    QString       ruleId;
    QString       message;
    QString       srcIP;
    QString       dstIP;
    int           srcPort = 0;
    int           dstPort = 0;
    QString       protocol;
    AlertSeverity severity = AlertSeverity::MEDIUM;
    QString       mitreTechnique;
    QString       category;
    QDateTime     timestamp;
};

struct PortScanTracker {
    qint64      windowStart = 0;
    QSet<int>   portsAttempted;
};

class IDSEngine : public QObject {
    Q_OBJECT
public:
    enum class Mode { PASSIVE_IDS, INLINE_IPS };
    explicit IDSEngine(QObject* parent = nullptr);
    ~IDSEngine();

    void    start(const QString& interface = "eth0");
    void    stop();
    bool    isRunning() const { return m_running; }

    void    setMode(Mode);
    void    setHomeNetwork(const QString& cidr);
    void    reloadRules();
    void    updateSuricataRules();
    void    writeCustomRule(const QString& rule);

    void    inspectPacket(const QString& srcIP, const QString& dstIP,
                          int srcPort, int dstPort, const QString& proto,
                          const QByteArray& payload);

    QVariantList recentAlerts(int max = 100) const;
    QVariantMap  statistics() const;

signals:
    void alertGenerated(const IDSAlert& alert);
    void criticalThreatDetected(const QString& srcIP, const QString& description);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void tailEveLog();
    void parseSuricataStats();
    void onSuricataOutput();
    void detectBeaconPatterns();

private:
    void loadBuiltinSignatures();
    void startSuricata(const QString& interface);
    void startBuiltinEngine(const QString& interface);
    QString generateSuricataConfig(const QString& interface) const;
    void processSuricataAlert(const QJsonObject& alert);
    void inspectHTTP(const QString& srcIP, const QString& dstIP,
                     int dstPort, const QByteArray& payload);
    void detectPortScan(const QString& srcIP, int dstPort);   
    void detectDNSTunnel(const QString& srcIP, const QByteArray& dnsPayload);
    void trackConnection(const QString& srcIP, const QString& dstIP, int dstPort);
    void addSignature(const QString& sid, const QString& name,
                      const QByteArray& pattern, AlertSeverity severity,
                      const QString& mitre = "", const QString& category = "");
    void emitAlert(const IDSSignature& sig, const QString& srcIP, const QString& dstIP,
                   int srcPort, int dstPort, const QString& proto);
    void emitAlertDirect(IDSAlert& alert);

    mutable QMutex              m_mutex;
    bool                        m_running       = false;
    bool                        m_hasSuricata   = false;
    QString                     m_suricataVersion;
    Mode                        m_mode          = Mode::PASSIVE_IDS;
    QString                     m_homeNetwork;

    QList<IDSSignature>         m_signatures;
    QList<IDSAlert>             m_alerts;
    QMap<QString,PortScanTracker> m_portScanTrackers;
    QMap<QString,QList<qint64>> m_connectionTimes;  

    QProcess*                   m_suricataProcess = nullptr;
    QTimer*                     m_eveTailTimer    = nullptr;
    QTimer*                     m_statsTimer      = nullptr;
    QTimer*                     m_beaconTimer     = nullptr;
    qint64                      m_eveFilePos      = 0;

    qint64  m_totalAlerts   = 0;
    qint64  m_criticalCount = 0;
    static constexpr int MAX_ALERTS = 5000;
};
