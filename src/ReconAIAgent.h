// ============================================================================
//  SentinelFirewall
//  ReconAIAgent — "catch the attacker before the attack starts."
//
//  A Claude-backed PRE-ATTACK analyst that sits on top of ReconDetectionEngine.
//  The recon engine scores each source's "attack imminence" from raw signals
//  (port sweeps, vuln probes, scanner fingerprints, enumeration, brute attempts)
//  and fires reconAlert / attackImminent when a source crosses a tier. This agent
//  takes that profile and asks Claude to reason about it through the Lockheed
//  Martin Cyber Kill Chain + MITRE ATT&CK:
//
//     • Which kill-chain phase is this source in (Recon → Delivery)?
//     • Is it a REAL targeted attacker, or a benign scanner/search engine?
//     • What is their most-likely NEXT move (the predicted attack)?
//     • How imminent, and which Course of Action interrupts the chain earliest?
//
//  Tiered, guarded response (operator-chosen):
//     RECON_CONFIRMED  → AI analysis → high-priority ALERT (predicted attack)
//     ATTACK_IMMINENT  → AI analysis → if Claude confirms a real imminent attacker
//                        with high confidence, request a GUARDED pre-emptive block
//
//  It only AUGMENTS: with no Anthropic key it stays dormant and the recon engine's
//  own deterministic thresholds still drive the base reactive defence. Blocks are
//  emitted as a request the engine routes through its guarded path (kill-switch +
//  rate-limit + audit) — this agent never touches nftables directly.
// ============================================================================
#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QNetworkAccessManager>
#include <QMetaType>

class FirewallEngine;
class OllamaBridge;

// Claude's structured pre-attack assessment of one source.
struct ReconAssessment {
    QString srcIP;
    bool    isRealAttacker = false;
    double  confidence     = 0.0;     // 0..1
    QString killChainPhase;           // Reconnaissance | Weaponization | Delivery | …
    QString attackerProfile;          // e.g. "automated scanner", "targeted human operator"
    QString predictedNextMove;        // the predicted attack
    QString predictedTarget;          // which service/component
    QStringList likelyTechniques;     // MITRE technique IDs
    QString imminence;                // LOW | MEDIUM | HIGH | CRITICAL
    QString recommendedCOA;           // DETECT | DENY | DISRUPT | DECEIVE
    QString recommendedAction;        // monitor | tarpit | block | deceive
    QString reasoning;
    QDateTime at;
};
Q_DECLARE_METATYPE(ReconAssessment)   // so it can cross a queued signal/slot safely

class ReconAIAgent : public QObject {
    Q_OBJECT
public:
    explicit ReconAIAgent(QObject* parent = nullptr);
    ~ReconAIAgent();

    void setAnthropicKey(const QString& key);
    void setModel(const QString& model)            { m_model = model; }
    void setFirewallEngine(FirewallEngine* e)      { m_engine = e; }
    void setOllamaBridge(OllamaBridge* o)          { m_ollama = o; }
    // Block on ATTACK_IMMINENT only when Claude agrees it's a real attacker with
    // confidence >= this (default 0.80). Higher = more conservative.
    void setBlockConfidence(double c)              { m_blockConfidence = c; }
    // Minimum seconds between AI analyses of the SAME source (anti-429 / cost).
    void setReanalyzeCooldownSec(int s)            { m_cooldownSec = s; }

    void start();
    void stop();
    bool isRunning() const { return m_running; }

    QVariantList recentAssessments(int max = 100) const;
    QVariantMap  statistics() const;

public slots:
    // Wire these to ReconDetectionEngine::reconAlert / ::attackImminent.
    void onReconAlert(const QString& srcIP, double imminence,
                      const QString& tier, const QVariantMap& detail);
    void onAttackImminent(const QString& srcIP, const QVariantMap& detail);

signals:
    void logMessage(const QString& level, const QString& msg);
    // A finished pre-attack prediction (always emitted) — for SIEM/GUI/alerting.
    void attackPrediction(const ReconAssessment& a);
    // Request a GUARDED pre-emptive block (engine routes it through guardAction /
    // onAIBlockIP). Only fired for a confirmed imminent real attacker.
    void requestPreemptiveBlock(const QString& srcIP, const QString& reason);

private:
    void analyzeSource(const QString& srcIP, const QString& tier,
                       double imminence, const QVariantMap& detail, bool imminent);
    bool onCooldown(const QString& srcIP);                       // dedup gate
    QString buildSystemPrompt() const;
    QString buildUserPrompt(const QString& tier, double imminence,
                            const QVariantMap& detail) const;
    void    queryClaude(const QString& srcIP, const QString& tier, bool imminent,
                        const QString& systemPrompt, const QString& userPrompt);
    ReconAssessment parseAssessment(const QString& srcIP, const QString& json) const;
    void    handleAssessment(const ReconAssessment& a, const QString& tier, bool imminent);

    QString m_apiKey;
    QString m_model = "claude-sonnet-4-6";   // frequent + cost-aware; arbiter-tier
    bool    m_running = false;
    double  m_blockConfidence = 0.80;
    int     m_cooldownSec     = 120;

    FirewallEngine*        m_engine = nullptr;
    OllamaBridge*          m_ollama = nullptr;
    QNetworkAccessManager* m_nam    = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, qint64> m_lastAnalysisMs;   // per-IP cooldown
    QVariantList m_recent;                      // ring for API/GUI
    static constexpr int MAX_RECENT = 300;

    qint64 m_totalAnalyzed   = 0;
    qint64 m_totalPredicted  = 0;   // real-attacker predictions
    qint64 m_totalBlocks     = 0;   // pre-emptive blocks requested
};
