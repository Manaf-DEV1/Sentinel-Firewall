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
#include <QDateTime>

enum class FindingSeverity { INFO=0, LOW=1, MEDIUM=2, HIGH=3, CRITICAL=4 };

struct RedTeamFinding {
    QString         id;
    FindingSeverity severity;
    QString         title;
    QString         affectedComponent;
    QString         description;         
    QString         scenario;            
    QString         remediation;         
    QVariantMap     remediationAction;   
    QStringList     cveIds;
    bool            autoRemediated  = false;
    QDateTime       foundAt;
    QDateTime       remediatedAt;
    bool            verified        = false;  
};

class RedTeamHunter : public QObject {
    Q_OBJECT
public:
    explicit RedTeamHunter(QObject* parent = nullptr);
    ~RedTeamHunter();

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    void triggerScan();

    void setAutoRemediate(bool on) { m_autoRemediate = on; }

    void setOllamaBridge(class OllamaBridge* o) { m_ollama = o; }
    void setScanIntervalSec(int sec) { m_scanIntervalSec = sec; }

    QVariantList allFindings(int max = 200) const;
    QVariantList criticalFindings() const;
    QVariantMap  statistics() const;

    bool verifyFinding(const QString& findingId);

signals:
    void findingDetected(const RedTeamFinding& finding);
    void criticalFindingDetected(const RedTeamFinding& finding);
    void remediationApplied(const QString& findingId, const QString& action);
    void scanStarted();
    void scanCompleted(int totalFindings, int critical);
    void logMessage(const QString& level, const QString& msg);

    void requestAddRule(const QVariantMap& rule);
    void requestBlockIP(const QString& ip, const QString& reason);
    void requestConfigPatch(const QString& key, const QVariantMap& value);
    void requestAIAnalysis(const QVariantMap& finding);

private slots:
    void scheduledScan();
    void onAIResponse(const QString& taskId, const QVariantMap& response);

private:
    
    QList<RedTeamFinding> auditTLSConfiguration();
    QList<RedTeamFinding> auditFirewallRules();
    QList<RedTeamFinding> auditAPIServer();
    QList<RedTeamFinding> auditXDPConfiguration();
    QList<RedTeamFinding> auditIDSSignatures();
    QList<RedTeamFinding> auditUEBABaseline();
    QList<RedTeamFinding> auditSecretStore();
    QList<RedTeamFinding> auditBinaryHardening();
    QList<RedTeamFinding> auditSuricataConfig();
    QList<RedTeamFinding> auditKernelSettings();
    QList<RedTeamFinding> correlateWithActiveCVEs();
    QList<RedTeamFinding> auditCertificateExpiry();
    QList<RedTeamFinding> auditNetworkExposure();   

    bool testTLSConnectivity(const QString& host, quint16 port, QString& weakCipher);
    bool testRateLimiting();       
    bool testAPIAuth();            
    bool testXDPBlocking();        
    bool checkSuricataStatus();
    bool checkClamAVStatus();

    void processFindings(const QList<RedTeamFinding>& findings);
    void autoRemediate(const RedTeamFinding& finding);
    QString generateFindingId() const;
    void callClaudeForAnalysis(const QList<RedTeamFinding>& findings);

    mutable QMutex      m_mutex;
    bool                m_running        = false;
    bool                m_autoRemediate  = false;  
    int                 m_scanIntervalSec = 3600;
    class OllamaBridge* m_ollama         = nullptr;
    QList<RedTeamFinding> m_findings;
    QTimer*             m_scanTimer      = nullptr;
    QNetworkAccessManager* m_nam         = nullptr;

    qint64  m_totalScans    = 0;
    qint64  m_totalFindings = 0;
    qint64  m_criticalFound = 0;
    qint64  m_autoFixed     = 0;
    QDateTime m_lastScan;
    static constexpr int MAX_FINDINGS = 2000;
};
