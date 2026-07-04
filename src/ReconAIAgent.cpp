// ============================================================================
//  SentinelFirewall — ReconAIAgent implementation
// ============================================================================
#include "ReconAIAgent.h"
#include "OllamaBridge.h"

#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUrl>
#include <QMutexLocker>

ReconAIAgent::ReconAIAgent(QObject* parent) : QObject(parent)
{
    qRegisterMetaType<ReconAssessment>("ReconAssessment");
    m_nam = new QNetworkAccessManager(this);
}

ReconAIAgent::~ReconAIAgent() { stop(); }

void ReconAIAgent::setAnthropicKey(const QString& key)
{
    QMutexLocker lk(&m_mutex);
    m_apiKey = key.trimmed();
}

void ReconAIAgent::start()
{
    if (m_running) return;
    m_running = true;
    QString keyState;
    { QMutexLocker lk(&m_mutex); keyState = m_apiKey.isEmpty() ? "DORMANT (no Anthropic key — base recon defence still active)" : "ACTIVE"; }
    emit logMessage("INFO", "[ReconAI] Pre-attack analyst started — " + keyState);
}

void ReconAIAgent::stop() { m_running = false; }

bool ReconAIAgent::onCooldown(const QString& srcIP)
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QMutexLocker lk(&m_mutex);
    const qint64 last = m_lastAnalysisMs.value(srcIP, 0);
    if (now - last < qint64(m_cooldownSec) * 1000) return true;   // too soon
    m_lastAnalysisMs.insert(srcIP, now);
    return false;
}

void ReconAIAgent::onReconAlert(const QString& srcIP, double imminence,
                                const QString& tier, const QVariantMap& detail)
{
    if (!m_running) return;
    // Only spend a Claude call once a source is at least RECON_CONFIRMED — below
    // that the engine just observes. IMMINENT is the one we may pre-emptively block.
    if (tier != "RECON_CONFIRMED" && tier != "ATTACK_IMMINENT") return;
    if (onCooldown(srcIP)) return;
    analyzeSource(srcIP, tier, imminence, detail, tier == "ATTACK_IMMINENT");
}

void ReconAIAgent::onAttackImminent(const QString& srcIP, const QVariantMap& detail)
{
    if (!m_running) return;
    // reconAlert(ATTACK_IMMINENT) usually fires alongside this; the cooldown gate
    // dedups so we issue at most one Claude analysis per source per window.
    if (onCooldown(srcIP)) return;
    analyzeSource(srcIP, "ATTACK_IMMINENT", detail.value("imminence", 0.9).toDouble(), detail, true);
}

void ReconAIAgent::analyzeSource(const QString& srcIP, const QString& tier,
                                 double imminence, const QVariantMap& detail, bool imminent)
{
    QString key;
    { QMutexLocker lk(&m_mutex); key = m_apiKey; }
    if (key.isEmpty()) {
        // Augmentation only — no fail-closed. The recon engine's deterministic
        // ATTACK_IMMINENT → blockScanner path still protects without the AI.
        emit logMessage("INFO", QString("[ReconAI] %1 reached %2 but AI is dormant (no key) — "
            "deterministic recon defence handles it").arg(srcIP, tier));
        return;
    }
    { QMutexLocker lk(&m_mutex); m_totalAnalyzed++; }
    queryClaude(srcIP, tier, imminent, buildSystemPrompt(), buildUserPrompt(tier, imminence, detail));
}

QString ReconAIAgent::buildSystemPrompt() const
{
    // Grounded in the Lockheed Martin Cyber Kill Chain + its Courses-of-Action
    // matrix (Detect/Deny/Disrupt/Degrade/Deceive) and MITRE PRE-ATT&CK.
    return QStringLiteral(
        "You are ReconSentinel — a Claude-backed PRE-ATTACK analyst for SentinelFirewall. "
        "Your single job is to catch an attacker DURING reconnaissance (Cyber Kill Chain Phase 1) "
        "and predict their attack BEFORE it lands. You are given a per-source reconnaissance profile "
        "the firewall built passively: distinct ports probed, TCP scan shapes, vuln-probe paths, "
        "directory/API/user enumeration, host-discovery sweeps, auth attempts, the MITRE PRE-ATT&CK "
        "techniques observed, and timing/velocity.\n\n"
        "REASON THROUGH THE KILL CHAIN:\n"
        "  1. Which kill-chain phase is this source in NOW — Reconnaissance, or already moving toward "
        "Delivery/Exploitation? Recon that is broad+slow differs from recon that is targeted+accelerating.\n"
        "  2. Is this a REAL targeted attacker, or BENIGN — a search-engine crawler, uptime monitor, "
        "CDN health check, or the org's own authorised vulnerability scanner? Benign scanners hit common "
        "paths predictably and identify themselves; attackers probe sensitive ports/CVE paths, vary payloads, "
        "and accelerate. Blocking a benign source breaks legitimate traffic — be precise.\n"
        "  3. Predict their MOST LIKELY NEXT MOVE: which service/component they will hit, which exploit "
        "class or technique (give MITRE technique IDs), and how soon.\n"
        "  4. Recommend the earliest-link COURSE OF ACTION to break the chain: DETECT (watch+log), "
        "DENY (block/deny access), DISRUPT (rate-limit/tar-pit), or DECEIVE (route to honeypot).\n\n"
        "Recommend 'block' ONLY for a real, targeted, accelerating attacker — never for a benign or "
        "ambiguous source (prefer monitor/tarpit/deceive there).\n\n"
        "OUTPUT — strict JSON only, no markdown fences:\n"
        "{\n"
        "  \"is_real_attacker\": true|false,\n"
        "  \"confidence\": 0.0-1.0,\n"
        "  \"kill_chain_phase\": \"Reconnaissance|Weaponization|Delivery|Exploitation\",\n"
        "  \"attacker_profile\": \"short description (e.g. automated mass-scanner / targeted human operator / benign crawler)\",\n"
        "  \"predicted_next_move\": \"the predicted attack in one sentence\",\n"
        "  \"predicted_target\": \"service or component they will hit\",\n"
        "  \"likely_techniques\": [\"T1190\", \"T1110\", ...],\n"
        "  \"imminence\": \"LOW|MEDIUM|HIGH|CRITICAL\",\n"
        "  \"recommended_coa\": \"DETECT|DENY|DISRUPT|DECEIVE\",\n"
        "  \"recommended_action\": \"monitor|tarpit|block|deceive\",\n"
        "  \"reasoning\": \"2-3 sentences tying the profile to the prediction\"\n"
        "}\n");
}

QString ReconAIAgent::buildUserPrompt(const QString& tier, double imminence,
                                      const QVariantMap& detail) const
{
    const QString profileJson = QString::fromUtf8(
        QJsonDocument(QJsonObject::fromVariantMap(detail)).toJson(QJsonDocument::Indented));
    return QString(
        "A source has crossed into tier %1 (engine imminence score %2). Assess whether it is a real "
        "attacker, predict its next move, and recommend the earliest course of action.\n\n"
        "RECONNAISSANCE PROFILE (passively observed):\n%3")
        .arg(tier).arg(QString::number(imminence, 'f', 2), profileJson);
}

void ReconAIAgent::queryClaude(const QString& srcIP, const QString& tier, bool imminent,
                               const QString& systemPrompt, const QString& userPrompt)
{
    QString key;
    { QMutexLocker lk(&m_mutex); key = m_apiKey; }

    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key", key.toUtf8());
    req.setRawHeader("anthropic-version", "2023-06-01");

    QJsonObject body;
    body["model"]      = m_model;
    body["max_tokens"] = 1024;
    body["system"]     = systemPrompt;
    QJsonArray msgs;
    msgs.append(QJsonObject{{"role", "user"}, {"content", userPrompt}});
    body["messages"] = msgs;

    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [this, reply, srcIP, tier, imminent]() {
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", QString("[ReconAI] analysis of %1 failed: %2")
                .arg(srcIP, reply->errorString()));
            reply->deleteLater();
            return;
        }
        const QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        const QString text = doc["content"][0]["text"].toString();
        reply->deleteLater();
        const ReconAssessment a = parseAssessment(srcIP, text);
        handleAssessment(a, tier, imminent);
    });
}

ReconAssessment ReconAIAgent::parseAssessment(const QString& srcIP, const QString& jsonText) const
{
    ReconAssessment a;
    a.srcIP = srcIP;
    a.at    = QDateTime::currentDateTime();

    // Tolerate the model wrapping JSON in prose: extract the outermost {...}.
    int s = jsonText.indexOf('{');
    int e = jsonText.lastIndexOf('}');
    if (s < 0 || e <= s) { a.reasoning = "unparseable AI response"; return a; }
    const QJsonObject o = QJsonDocument::fromJson(jsonText.mid(s, e - s + 1).toUtf8()).object();

    a.isRealAttacker   = o.value("is_real_attacker").toBool();
    a.confidence       = o.value("confidence").toDouble();
    a.killChainPhase   = o.value("kill_chain_phase").toString();
    a.attackerProfile  = o.value("attacker_profile").toString();
    a.predictedNextMove= o.value("predicted_next_move").toString();
    a.predictedTarget  = o.value("predicted_target").toString();
    for (const QJsonValue& v : o.value("likely_techniques").toArray())
        a.likelyTechniques << v.toString();
    a.imminence        = o.value("imminence").toString();
    a.recommendedCOA   = o.value("recommended_coa").toString();
    a.recommendedAction= o.value("recommended_action").toString().toLower();
    a.reasoning        = o.value("reasoning").toString();
    return a;
}

void ReconAIAgent::handleAssessment(const ReconAssessment& a, const QString& tier, bool imminent)
{
    // Always emit the prediction (alert / SIEM / GUI) and keep it in the ring.
    emit attackPrediction(a);
    {
        QMutexLocker lk(&m_mutex);
        QVariantMap m{
            {"src_ip", a.srcIP}, {"is_real_attacker", a.isRealAttacker},
            {"confidence", a.confidence}, {"kill_chain_phase", a.killChainPhase},
            {"attacker_profile", a.attackerProfile}, {"predicted_next_move", a.predictedNextMove},
            {"predicted_target", a.predictedTarget}, {"likely_techniques", a.likelyTechniques},
            {"imminence", a.imminence}, {"recommended_coa", a.recommendedCOA},
            {"recommended_action", a.recommendedAction}, {"reasoning", a.reasoning},
            {"tier", tier}, {"at", a.at.toString(Qt::ISODate)}
        };
        m_recent.prepend(m);
        while (m_recent.size() > MAX_RECENT) m_recent.removeLast();
        if (a.isRealAttacker) m_totalPredicted++;
    }

    const QString level = (a.isRealAttacker && (a.imminence == "HIGH" || a.imminence == "CRITICAL"))
                              ? "CRIT" : "WARN";
    emit logMessage(level, QString("[ReconAI] %1 — %2 | phase=%3 next=\"%4\" target=%5 conf=%6 COA=%7")
        .arg(a.srcIP, a.isRealAttacker ? "REAL ATTACKER" : "benign/ambiguous",
             a.killChainPhase, a.predictedNextMove, a.predictedTarget,
             QString::number(a.confidence, 'f', 2), a.recommendedCOA));

    // Tiered guarded response: pre-emptively block ONLY a confirmed, imminent, real
    // attacker that the AI says to block. The engine routes this through its guarded
    // path (kill-switch + rate-limit + audit) — we never touch nftables here.
    const bool wantsBlock = a.recommendedAction.contains("block");
    if (imminent && a.isRealAttacker && a.confidence >= m_blockConfidence && wantsBlock) {
        { QMutexLocker lk(&m_mutex); m_totalBlocks++; }
        const QString reason = QString("ReconAI pre-attack block: %1 (phase=%2, predicts \"%3\", conf %4)")
            .arg(a.attackerProfile, a.killChainPhase, a.predictedNextMove,
                 QString::number(a.confidence, 'f', 2));
        emit logMessage("CRIT", QString("[ReconAI] PRE-EMPTIVE BLOCK requested for %1 — %2")
            .arg(a.srcIP, reason));
        emit requestPreemptiveBlock(a.srcIP, reason);
    }
}

QVariantList ReconAIAgent::recentAssessments(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_recent.mid(0, qMax(0, max));
}

QVariantMap ReconAIAgent::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"running", m_running},
        {"ai_active", !m_apiKey.isEmpty()},
        {"model", m_model},
        {"sources_analyzed", m_totalAnalyzed},
        {"real_attacker_predictions", m_totalPredicted},
        {"preemptive_blocks_requested", m_totalBlocks},
        {"block_confidence", m_blockConfidence},
        {"cooldown_sec", m_cooldownSec},
    };
}
