#pragma once
#include <QObject>
#include <QTimer>
#include <QNetworkAccessManager>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QStringList>

class PostExploitLogger;
class FirewallEngine;
class OllamaBridge;

class CommanderAutoFix : public QObject {
    Q_OBJECT
public:
    explicit CommanderAutoFix(QObject* parent = nullptr);
    ~CommanderAutoFix();

    void setAnthropicKey(const QString& key);
    void setModel(const QString& model);
    void setPostExploitLogger(PostExploitLogger* logger);
    void setFirewallEngine(FirewallEngine* engine);
    void setOllamaBridge(OllamaBridge* o);
    void setCheckIntervalSec(int seconds);

    // SAFETY: when false (the default), the AUTONOMOUS 60s loop only *proposes*
    // host-modifying fixes (logs them + records them in remediationReport) and
    // does NOT apply them. An operator opts in to unattended auto-apply via the
    // API/GUI toggle or the SENTINEL_AUTOFIX_APPLY=1 env var. The operator-driven
    // remediateAndHarden() path is unaffected — clicking it IS the consent.
    Q_INVOKABLE void setAutoApplyEnabled(bool on);   // Q_INVOKABLE: toggled cross-thread from the API
    bool autoApplyEnabled() const;

    void start();
    void stop();
    bool isRunning() const;

    int  fixesApplied() const;
    int  fixesFailed() const;

    // Operator-triggered "fix all vulnerabilities + harden the host" pass (from the
    // GUI Vulnerabilities tab). Applies a deterministic CIS-aligned kernel/network
    // hardening baseline, reviews the active CVE feed and surfaces each mitigation,
    // then (if a Claude key is set) asks Claude for a tailored, safety-vetted
    // hardening plan against those specific CVEs and applies only the safe commands.
    QVariantMap remediationReport() const;

public slots:
    void remediateAndHarden();   // slot so the API thread can invoke it on this thread

signals:
    void logMessage(const QString& level, const QString& msg);
    void fixApplied(const QString& findingId, const QString& fixDescription);
    void fixFailed(const QString& findingId, const QString& reason);

private slots:
    void onCheckTimer();

private:
    void   processNextUnfixed();
    void   queryClaudeForFixPlan(const QString& findingId, const QString& vulnJson);
    void   applyFixPlan(const QString& findingId, const QString& fixPlanJson);
    int    applyBaselineHardening();                          // CIS-aligned, lockout-safe
    void   queryClaudeForHardeningPlan(const QString& cveSummary);
    bool   runShellCommand(const QString& cmd, QString& outputOut);
    bool   isCommandSafe(const QString& cmd) const;

    QString m_apiKey;
    QString m_model = "claude-opus-4-8";
    int     m_checkIntervalSec = 60;
    bool    m_running = false;
    bool    m_autoApplyEnabled = false;   // default: autonomous loop proposes, never auto-applies
    int     m_fixesApplied = 0;
    int     m_fixesFailed = 0;

    QTimer*               m_timer = nullptr;
    QNetworkAccessManager* m_nam  = nullptr;
    PostExploitLogger*    m_logger = nullptr;
    FirewallEngine*       m_engine = nullptr;
    OllamaBridge*         m_ollama = nullptr;

    QVariantMap    m_lastReport;   // last remediateAndHarden() summary (for the GUI)
    mutable QMutex m_mutex;
};
