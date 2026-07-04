#pragma once
// ============================================================================
//  AttackTechniqueEngine — MITRE ATT&CK behavioural detection over endpoint
//  telemetry.
//
//  This is the "brain" that knows the attack METHODS. Its built-in ruleset is
//  mapped 1:1 to MITRE ATT&CK Enterprise techniques — the same 291-technique
//  catalogue covered by the Anthropic Cybersecurity Skills (process injection,
//  OS credential dumping, persistence, LOLBins / signed-binary proxy execution,
//  lateral movement, C2 / beaconing, exfiltration, and ransomware/impact).
//
//  It consumes the per-device snapshots the endpoint agents POST to
//  /api/v1/devices/telemetry (process name + command line + image path +
//  parent + user + network endpoints, plus optional kernel event stream) and,
//  for every process/event, evaluates the ruleset. A match produces an
//  AttackDetection carrying the ATT&CK technique id, a confidence score, and a
//  recommended response (log / alert / kill / isolate). FirewallEngine wires
//  those into the existing response fabric: SIEM alert, Claude triage,
//  DeviceController isolation, and an agent kill/quarantine command.
//
//  Detection philosophy: CONSERVATIVE. Rules require specific command-line
//  combinations or known-tool signatures so a clean endpoint stays silent —
//  the same low-false-positive stance as CapabilityRules. Scores accumulate
//  per device and per ATT&CK tactic, so a multi-stage intrusion (e.g.
//  discovery → credential access → lateral movement) escalates even when each
//  individual step is moderate.
// ============================================================================
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>
#include <QList>
#include <QHash>
#include <QSet>

// One behavioural rule, mapped to a MITRE ATT&CK technique.
struct AttackRule {
    QString id;            // stable rule id, e.g. "cred_lsass_procdump"
    QString technique;     // ATT&CK id, e.g. "T1003.001"
    QString tactic;        // e.g. "Credential Access"
    QString name;          // human-readable technique/behaviour name
    double  score = 0.6;   // 0..1 severity/confidence contribution
    QString response;      // "log" | "alert" | "kill" | "isolate"

    // Matchers. An empty list means "don't constrain on this field".
    QStringList procAny;   // image/process name contains ANY of these
    QStringList pathAny;   // image path contains ANY of these
    QStringList cmdAll;    // command line contains ALL of these
    QStringList cmdAny;    // command line contains ANY of these
    QStringList parentAny; // parent process contains ANY of these
    QStringList notAny;    // if cmd/path contains ANY of these → suppress (FP guard)
    QList<int>  ports;     // remote endpoint port is ANY of these
};

// A fired detection for one process/event on one device.
struct AttackDetection {
    QString deviceIp;
    int     pid = 0;
    QString process;
    QString cmdline;
    QString technique;     // T-code
    QString tactic;
    QString name;
    QString ruleId;
    double  score = 0.0;
    QString recommendedResponse;  // log|alert|kill|isolate
    QString evidence;             // what matched
    qint64  tsMs = 0;
};
Q_DECLARE_METATYPE(AttackDetection)   // crosses a queued signal/slot (API thread → engine)

class AttackTechniqueEngine : public QObject {
    Q_OBJECT
public:
    explicit AttackTechniqueEngine(QObject* parent = nullptr);

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    // Analyze a full device telemetry snapshot (the raw agent JSON as a map).
    // Returns every detection found; also emits techniqueDetected() for each.
    QList<AttackDetection> analyzeTelemetry(const QString& ip, const QVariantMap& telemetry);

    // Analyze one process record. `endpoints` are "ip:port" strings.
    QList<AttackDetection> analyzeProcess(const QString& ip, int pid,
                                          const QString& name, const QString& cmdline,
                                          const QString& path, const QString& parent,
                                          const QStringList& endpoints);

    int         ruleCount() const { return m_rules.size(); }
    void        setMinScore(double s) { m_minScore = qBound(0.0, s, 1.0); }
    QVariantMap statistics() const;
    // Per-device accumulated tactic coverage + score (for risk fusion).
    QVariantMap deviceProfile(const QString& ip) const;

signals:
    void techniqueDetected(const AttackDetection& d);
    // Raised once a device crosses the kill-chain escalation threshold.
    void deviceUnderAttack(const QString& ip, double score, const QStringList& tactics,
                           const QVariantMap& detail);
    void logMessage(const QString& level, const QString& msg);

private:
    void loadRules();                       // build the built-in ATT&CK ruleset
    bool ruleMatches(const AttackRule& r, const QString& name, const QString& cmd,
                     const QString& path, const QString& parent,
                     const QList<int>& ports, QString* evidence) const;
    void accumulate(const AttackDetection& d, const QString& ip);

    struct DeviceState {
        double            score = 0.0;       // decaying accumulated severity
        QSet<QString>     tactics;           // distinct tactics seen
        QSet<QString>     techniques;        // distinct techniques seen
        qint64            lastMs = 0;
        bool              escalated = false;
    };

    bool                       m_running = false;
    double                     m_minScore = 0.5;
    double                     m_escalateScore = 1.6;   // kill-chain escalation
    QList<AttackRule>          m_rules;
    QHash<QString, DeviceState> m_devices;              // ip → state

    // counters
    quint64 m_processesSeen = 0;
    quint64 m_detections    = 0;
    quint64 m_escalations   = 0;
    QHash<QString, quint64> m_byTactic;                 // tactic → count
    QHash<QString, quint64> m_byTechnique;              // T-code → count
};
