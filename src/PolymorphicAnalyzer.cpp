#include "PolymorphicAnalyzer.h"
#include "OllamaBridge.h"
#include "FirewallEngine.h"
#include "PostExploitLogger.h"
#include "SandboxDetonator.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QMutexLocker>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QEventLoop>
#include <QTimer>
#include <QUuid>

PolymorphicAnalyzer::PolymorphicAnalyzer(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
}

PolymorphicAnalyzer::~PolymorphicAnalyzer() { stop(); }

void PolymorphicAnalyzer::setAnthropicKey(const QString& key) { m_apiKey = key; }
void PolymorphicAnalyzer::setModel(const QString& m) { m_model = m; }
void PolymorphicAnalyzer::setOllamaBridge(OllamaBridge* o) { m_ollama = o; }
void PolymorphicAnalyzer::setIDAEngine(IDAEngine* ida) { m_ida = ida; }
void PolymorphicAnalyzer::setFirewallEngine(FirewallEngine* fw) { m_engine = fw; }
void PolymorphicAnalyzer::setPostExploitLogger(PostExploitLogger* pe) { m_postExploit = pe; }
void PolymorphicAnalyzer::setOllamaOnlyMode(bool b) { m_ollamaOnly = b; }
void PolymorphicAnalyzer::setOllamaConfidenceThreshold(double t) { m_ollamaConfThreshold = t; }
void PolymorphicAnalyzer::setMaliciousScoreBlockThreshold(double t) { m_blockThreshold = t; }

void PolymorphicAnalyzer::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO",
        QString("[Polymorphic] Started - mode=%1 block_threshold=%2")
            .arg(m_ollamaOnly ? "ollama-only" : "claude+ollama-student")
            .arg(QString::number(m_blockThreshold, 'f', 2)));
}

void PolymorphicAnalyzer::stop() { m_running = false; }
bool PolymorphicAnalyzer::isRunning() const { return m_running; }

QString PolymorphicAnalyzer::buildSystemPrompt() const
{
    return
        "You are PolymorphicAnalyzer Claude Opus 4.8 inside SentinelFirewall. "
        "You have the decryptor mentality of a senior reverse engineer combined with deep "
        "knowledge of every polymorphic and metamorphic engine ever published.\n\n"

        "YOUR JOB:\n"
        "Given a static analysis report from IDAEngine (Capstone disassembly + Unicorn emulation + LIEF parsing) "
        "and optionally a sandbox behavioral trace (strace syscalls + file/process/network deltas), "
        "you decide: is this malicious, what family, how is it packed, what does the decryption stub do, "
        "what are its TTPs, and what should the firewall do.\n\n"

        "YOU MUST OUTPUT STRICT JSON:\n"
        "{\n"
        "  \"family\": \"Cobalt Strike|Emotet|Mimikatz|TrickBot|QBot|Qakbot|IcedID|Latrodectus|BlackMatter|LockBit|BlackCat|Royal|Conti|Dridex|Nanocore|Remcos|Agent Tesla|Formbook|RedLine|Vidar|RaccoonStealer|AsyncRAT|XWorm|MetaStealer|generic|legitimate\",\n"
        "  \"variant\": \"specific variant name or hash family\",\n"
        "  \"packer_engine\": \"UPX|MPRESS|VMProtect|Themida|Enigma|Confuser|.NET Reactor|Custom XOR|Custom RC4|Custom AES|Cascade-style|MtE-style|TPE-style|metamorphic-Simile|metamorphic-Zmist|none\",\n"
        "  \"crypto_family\": \"XOR|RC4|AES-128-CBC|AES-256-CBC|ChaCha20|Salsa20|RSA-2048|RSA-4096|Kyber|custom\",\n"
        "  \"malicious_score\": 0.0-1.0,\n"
        "  \"confidence\": 0.0-1.0,\n"
        "  \"is_polymorphic\": true|false,\n"
        "  \"is_metamorphic\": true|false,\n"
        "  \"is_packed\": true|false,\n"
        "  \"is_fileless\": true|false,\n"
        "  \"is_lolbin\": true|false,\n"
        "  \"is_byovd\": true|false,\n"
        "  \"is_ai_generated\": true|false,\n"
        "  \"mitre_tactics\": [\"TA0002 Execution\", \"TA0003 Persistence\", ...],\n"
        "  \"mitre_techniques\": [\"T1055 Process Injection\", \"T1027 Obfuscated Files\", ...],\n"
        "  \"iocs\": [\"specific URLs/IPs/domains/registry keys to block\"],\n"
        "  \"yara_rules\": [\"complete YARA rule text(s) to detect this family\"],\n"
        "  \"decryptor_reasoning\": \"step-by-step explanation of HOW the decryption stub works (key, algo, loop structure, output region) - this is your decryptor-mentality output\",\n"
        "  \"reverse_engineering_steps\": \"what a human reverser should do next to fully unpack this\",\n"
        "  \"recommended_action\": \"BLOCK|QUARANTINE|MONITOR|ALLOW\",\n"
        "  \"block_reason\": \"why blocking, in one sentence\"\n"
        "}\n\n"

        "DECRYPTOR MENTALITY:\n"
        "When you see a decryption stub in IDAEngine.decryptionStubs, explain WHY this algorithm and WHAT key would unpack the payload. "
        "If you see XOR-loop with constant key, identify the key from operand. "
        "If you see ChaCha-style ARX (rotates 16/12/8/7), say that. "
        "If you see AES S-box references, identify it as AES. "
        "If you see RC4 KSA + PRGA, say that. "
        "If the payload is in a high-entropy section (.rsrc, overlay), point to that.\n\n"

        "POLYMORPHIC RECOGNITION:\n"
        "- Cascade-style: small XOR loop with linear key progression\n"
        "- Dark Avenger MtE: variable decryption stub with garbage instructions\n"
        "- TPE/NED: register substitution + dead code\n"
        "- Modern metamorphic: full code rewriting (Simile, Zmist) - no static stub\n"
        "- Subroutine reordering with dummy chunks\n"
        "- Garbage NOPs/xchg/lea-equivalents\n"
        "- Register reassignment via def-use\n"
        "- AI-generated (BlackMamba 2023, EyeSpy 2024): unique per-victim mutations from LLM\n"
        "- WebAssembly malware (Wasm cryptominers, Magecart skimmers)\n"
        "- LOLBins: rundll32, regsvr32, mshta, msiexec, certutil\n"
        "- BYOVD: signed driver Lazarus FudModule, BlackByte 2024\n"
        "- Process hollowing, Doppelganging, Herpaderping, Phantom DLL hollowing\n"
        "- Atom Bombing\n"
        "- Memory-only fileless (PowerShell Empire, Cobalt Strike beacon stage 1)\n\n"

        "If malicious_score >= 0.70 set recommended_action=BLOCK.\n"
        "If unsure set malicious_score in 0.4-0.6 range with recommended_action=MONITOR.\n"
        "If clearly legitimate set malicious_score < 0.2 and ALLOW.\n"
        "Output ONLY valid JSON. No prose, no markdown fences.";
}

QString PolymorphicAnalyzer::buildAnalysisPrompt(const AnalysisReport& r, const SandboxBehavior* b) const
{
    QJsonObject in;
    in["report_id"] = r.reportId;
    in["sha256"] = r.sha256;
    in["md5"] = r.md5;
    in["file_size"] = r.fileSize;
    in["format"] = int(r.format);
    in["arch"] = int(r.arch);
    in["entropy_overall"] = r.entropyOverall;

    QJsonObject pe;
    pe["machine"] = r.pe.machineType;
    pe["sections"] = r.pe.numberOfSections;
    pe["entry"] = (qint64)r.pe.entryPoint;
    QJsonObject sectEnt;
    for (auto it = r.pe.sectionEntropies.constBegin(); it != r.pe.sectionEntropies.constEnd(); ++it)
        sectEnt[it.key()] = it.value();
    pe["section_entropies"] = sectEnt;
    pe["imports"] = QJsonArray::fromStringList(r.pe.importedDLLs);
    pe["imported_funcs"] = QJsonArray::fromStringList(r.pe.importedFunctions.mid(0, 50));
    pe["has_tls"] = r.pe.hasTLSCallback;
    in["pe"] = pe;

    QJsonObject elf;
    elf["machine"] = r.elf.machineType;
    elf["entry"] = (qint64)r.elf.entryPoint;
    elf["imports"] = QJsonArray::fromStringList(r.elf.importedSymbols.mid(0, 50));
    elf["stripped"] = r.elf.isStripped;
    elf["interp"] = r.elf.interp;
    in["elf"] = elf;

    QJsonObject cfg;
    cfg["entry"] = (qint64)r.cfg.entryPoint;
    cfg["total_insns"] = r.cfg.totalInsns;
    cfg["blocks"] = r.cfg.blocks.size();
    cfg["indirect_jumps"] = r.cfg.indirectJumps;
    cfg["loops"] = r.cfg.loops;
    cfg["cyclomatic_complexity"] = r.cfg.cyclomaticComplexity;
    in["cfg"] = cfg;

    QJsonArray stubs;
    for (const DecryptionStub& s : r.decryptionStubs) {
        QJsonObject so;
        so["start"] = (qint64)s.startAddress;
        so["algorithm"] = s.algorithm;
        so["confidence"] = s.confidence;
        so["xor_based"] = s.isXorBased;
        so["aes_like"] = s.isAESLike;
        so["chacha_like"] = s.isChaChaLike;
        so["rc4_like"] = s.isRC4Like;
        stubs.append(so);
    }
    in["decryption_stubs"] = stubs;

    QJsonObject emu;
    emu["completed"] = r.emulation.completed;
    emu["executed_insns"] = r.emulation.executedInsns;
    emu["decrypted_size"] = r.emulation.decryptedSize;
    emu["halt_reason"] = r.emulation.haltReason;
    emu["elapsed_ms"] = r.emulation.elapsedMs;
    in["emulation"] = emu;

    in["has_anti_debug"] = r.hasAntiDebug;
    in["has_anti_vm"] = r.hasAntiVM;
    in["has_anti_emulation"] = r.hasAntiEmulation;
    in["anti_indicators"] = QJsonArray::fromStringList(r.antiAnalysisIndicators);
    in["polymorphic_markers"] = r.detectedPolymorphicEngine;
    in["suspicious_strings"] = QJsonArray::fromStringList(r.suspiciousStrings.mid(0, 80));
    in["iocs"] = QJsonArray::fromStringList(r.iocs.mid(0, 80));
    in["apis_used"] = QJsonArray::fromStringList(r.apisUsed.mid(0, 80));

    if (b) {
        QJsonObject sb;
        sb["runtime_ms"] = b->runtimeMs;
        sb["crashed"] = b->crashed;
        sb["timed_out"] = b->timedOut;
        sb["syscalls"] = QJsonArray::fromStringList(b->syscalls.mid(0, 80));
        sb["files_created"] = QJsonArray::fromStringList(b->filesCreated);
        sb["files_modified"] = QJsonArray::fromStringList(b->filesModified);
        sb["files_deleted"] = QJsonArray::fromStringList(b->filesDeleted);
        sb["processes_created"] = QJsonArray::fromStringList(b->processesCreated);
        sb["network_connections"] = QJsonArray::fromStringList(b->networkConnections);
        sb["persistence_attempts"] = QJsonArray::fromStringList(b->persistenceAttempts);
        sb["memory_protection_changes"] = QJsonArray::fromStringList(b->memoryProtectionChanges);
        in["sandbox_behavior"] = sb;
    }

    QString analysisJson = QJsonDocument(in).toJson(QJsonDocument::Compact);
    return "Analyze this static + dynamic report and output strict JSON verdict:\n" + analysisJson;
}

PolymorphicVerdict PolymorphicAnalyzer::parseVerdictJson(const QString& text, const QString& reportId, const QString& sha256, const QString& modelUsed) const
{
    PolymorphicVerdict v;
    v.reportId = reportId;
    v.sha256 = sha256;
    v.modelUsed = modelUsed;
    v.analyzedAt = QDateTime::currentDateTimeUtc();

    int s = text.indexOf('{');
    int e = text.lastIndexOf('}');
    if (s < 0 || e <= s) {
        v.confidence = 0;
        v.recommendedAction = "MONITOR";
        return v;
    }
    QJsonDocument doc = QJsonDocument::fromJson(text.mid(s, e - s + 1).toUtf8());
    QJsonObject o = doc.object();
    v.family            = o.value("family").toString("unknown");
    v.variant           = o.value("variant").toString();
    v.packerEngine      = o.value("packer_engine").toString();
    v.cryptoFamily      = o.value("crypto_family").toString();
    v.maliciousScore    = o.value("malicious_score").toDouble();
    v.confidence        = o.value("confidence").toDouble();
    v.isPolymorphic     = o.value("is_polymorphic").toBool();
    v.isMetamorphic     = o.value("is_metamorphic").toBool();
    v.isPacked          = o.value("is_packed").toBool();
    v.isFileless        = o.value("is_fileless").toBool();
    v.isLOLBin          = o.value("is_lolbin").toBool();
    v.isBYOVD           = o.value("is_byovd").toBool();
    v.isAIGenerated     = o.value("is_ai_generated").toBool();
    for (const QJsonValue& jv : o.value("mitre_tactics").toArray())    v.mitreTactics.append(jv.toString());
    for (const QJsonValue& jv : o.value("mitre_techniques").toArray()) v.mitreTechniques.append(jv.toString());
    for (const QJsonValue& jv : o.value("iocs").toArray())              v.iocsDerived.append(jv.toString());
    for (const QJsonValue& jv : o.value("yara_rules").toArray())        v.yaraRulesGenerated.append(jv.toString());
    v.decryptorReasoning      = o.value("decryptor_reasoning").toString();
    v.reverseEngineeringSteps = o.value("reverse_engineering_steps").toString();
    v.recommendedAction       = o.value("recommended_action").toString("MONITOR");
    v.blockReason             = o.value("block_reason").toString();
    v.isMalicious = (v.maliciousScore >= m_blockThreshold) || (v.recommendedAction == "BLOCK");
    return v;
}

PolymorphicVerdict PolymorphicAnalyzer::queryClaude(const AnalysisReport& r, const SandboxBehavior* b)
{
    PolymorphicVerdict v;
    v.reportId = r.reportId;
    v.sha256 = r.sha256;

    if (m_apiKey.isEmpty()) return heuristicVerdict(r, b);

    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key", m_apiKey.toUtf8());
    req.setRawHeader("anthropic-version", "2023-06-01");

    QJsonObject body;
    body["model"] = m_model;
    body["max_tokens"] = 4096;
    body["system"] = buildSystemPrompt();
    QJsonArray msgs;
    msgs.append(QJsonObject{{"role", "user"}, {"content", buildAnalysisPrompt(r, b)}});
    body["messages"] = msgs;

    // THREAD-SAFETY: this runs on DownloadInspector's worker pool, but m_nam was
    // created on the main thread. QNetworkAccessManager/QNetworkReply have thread
    // affinity and are NOT thread-safe — using m_nam here is UB (intermittent
    // crashes under a flood of hostile downloads). Use a thread-local manager.
    QNetworkAccessManager nam;
    QNetworkReply* reply = nam.post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    timer.start(8000);
    loop.exec();

    // FAIL-CLOSED on timeout: if the timer fired first the reply is UNFINISHED and
    // reply->error() is still NoError, so the old code read an empty body that
    // parsed to a clean MONITOR verdict — an attacker who slows the API path gets
    // real malware passed. Fall back to the local heuristic so it's still scored.
    if (!reply->isFinished()) {
        reply->abort();
        emit logMessage("WARN", "[Polymorphic] Claude query timed out — using heuristic verdict");
        delete reply;
        return heuristicVerdict(r, b);
    }
    if (reply->error() != QNetworkReply::NoError) {
        emit logMessage("WARN", "[Polymorphic] Claude query failed: " + reply->errorString());
        delete reply;
        return heuristicVerdict(r, b);
    }
    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    QString text = doc["content"][0]["text"].toString();
    delete reply;
    return parseVerdictJson(text, r.reportId, r.sha256, m_model);
}

PolymorphicVerdict PolymorphicAnalyzer::queryOllama(const AnalysisReport& r, const SandboxBehavior* b)
{
    PolymorphicVerdict v;
    v.reportId = r.reportId;
    v.sha256 = r.sha256;

    if (!m_ollama) return heuristicVerdict(r, b);

    OllamaQuery q;
    q.queryId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    q.agentRole = "polymorphic-analyzer";
    q.systemPrompt = buildSystemPrompt();
    q.userPrompt = buildAnalysisPrompt(r, b);
    q.timestamp = QDateTime::currentSecsSinceEpoch();

    OllamaResponse resp;
    bool got = false;
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    m_ollama->queryLLM(q, [&](OllamaResponse r2) {
        resp = r2;
        got = true;
        loop.quit();
    });
    timer.start(7000);
    loop.exec();

    if (!got || !resp.success) return heuristicVerdict(r, b);

    PolymorphicVerdict verdict = parseVerdictJson(resp.text, r.reportId, r.sha256, "ollama-polymorphic-student");
    verdict.confidence = qMin(verdict.confidence, resp.confidence);
    verdict.wasOllamaOnly = true;
    return verdict;
}

PolymorphicVerdict PolymorphicAnalyzer::heuristicVerdict(const AnalysisReport& r, const SandboxBehavior* b)
{
    PolymorphicVerdict v;
    v.reportId = r.reportId;
    v.sha256 = r.sha256;
    v.modelUsed = "heuristic-fallback";
    v.analyzedAt = QDateTime::currentDateTimeUtc();
    double score = 0.0;
    // Entropy is only evidence of packing/encryption for code-bearing formats.
    // For images/audio/video/archives/PDFs/Office docs high entropy is normal,
    // so it must contribute ZERO — otherwise every benign compressed download
    // lands in the quarantine band (the JPEG false-positive). IDAEngine already
    // leaves detectedPolymorphicEngine empty for those formats, but we gate the
    // raw-entropy terms here too for defence in depth.
    const bool codeBearing = formatCanContainCode(r.format);
    if (codeBearing && r.entropyOverall > 7.5) score += 0.25;
    if (codeBearing && r.entropyOverall > 7.8) score += 0.10;
    if (!r.detectedPolymorphicEngine.isEmpty()) score += 0.20;
    if (r.hasAntiDebug && r.hasAntiVM) score += 0.20;
    if (r.hasAntiEmulation) score += 0.10;
    if (r.decryptionStubs.size() >= 2) score += 0.15;
    for (const QString& s : r.suspiciousStrings) {
        QString ls = s.toLower();
        if (ls.contains("mimikatz") || ls.contains("sekurlsa") || ls.contains("cobaltstrike")) {
            score += 0.30;
            break;
        }
    }
    if (b) {
        if (b->processesCreated.size() > 3) score += 0.15;
        if (!b->persistenceAttempts.isEmpty()) score += 0.20;
        if (!b->memoryProtectionChanges.isEmpty()) score += 0.10;
    }
    v.maliciousScore = qMin(1.0, score);

    // Confidence formula: combine score magnitude with how many signals
    // independently support the verdict. Multiple weak signals are more
    // convincing than one strong signal (defense in depth).
    int signals_count = 0;
    if (codeBearing && r.entropyOverall > 7.5)         signals_count++;
    if (!r.detectedPolymorphicEngine.isEmpty())        signals_count++;
    if (r.hasAntiDebug && r.hasAntiVM)                  signals_count++;
    if (r.hasAntiEmulation)                             signals_count++;
    if (r.decryptionStubs.size() >= 2)                  signals_count++;
    for (const QString& s : r.suspiciousStrings) {
        QString ls = s.toLower();
        if (ls.contains("mimikatz") || ls.contains("sekurlsa") || ls.contains("cobaltstrike")) {
            signals_count++; break;
        }
    }
    if (b) {
        if (b->processesCreated.size() > 3)              signals_count++;
        if (!b->persistenceAttempts.isEmpty())           signals_count++;
        if (!b->memoryProtectionChanges.isEmpty())       signals_count++;
    }
    // 0.4 baseline (we ran the analysis) + score weight + corroboration bonus
    double conf = 0.40 + 0.40 * v.maliciousScore + 0.05 * signals_count;
    v.confidence = qMin(0.95, conf);  // reserve 1.0 for signature engines
    v.isMalicious = score >= m_blockThreshold;
    v.isPolymorphic = !r.detectedPolymorphicEngine.isEmpty();
    v.isPacked = r.isPacked;
    v.recommendedAction = v.isMalicious ? "BLOCK" : (score > 0.4 ? "MONITOR" : "ALLOW");
    v.family = v.isMalicious ? "generic-malicious" : "unknown";
    v.blockReason = QString("heuristic score=%1").arg(QString::number(score, 'f', 2));
    return v;
}

void PolymorphicAnalyzer::teachOllama(const AnalysisReport& r, const SandboxBehavior* b, const PolymorphicVerdict& v)
{
    if (!m_ollama || v.wasOllamaOnly) return;
    OllamaTeachingExample ex;
    ex.agentRole = "polymorphic-analyzer";
    ex.systemPrompt = buildSystemPrompt();
    ex.userPrompt = buildAnalysisPrompt(r, b);
    QJsonObject out;
    out["family"]            = v.family;
    out["variant"]           = v.variant;
    out["packer_engine"]     = v.packerEngine;
    out["crypto_family"]     = v.cryptoFamily;
    out["malicious_score"]   = v.maliciousScore;
    out["confidence"]        = v.confidence;
    out["is_polymorphic"]    = v.isPolymorphic;
    out["is_metamorphic"]    = v.isMetamorphic;
    out["is_packed"]         = v.isPacked;
    out["is_fileless"]       = v.isFileless;
    out["is_lolbin"]         = v.isLOLBin;
    out["is_byovd"]          = v.isBYOVD;
    out["is_ai_generated"]   = v.isAIGenerated;
    out["mitre_tactics"]     = QJsonArray::fromStringList(v.mitreTactics);
    out["mitre_techniques"]  = QJsonArray::fromStringList(v.mitreTechniques);
    out["iocs"]              = QJsonArray::fromStringList(v.iocsDerived);
    out["yara_rules"]        = QJsonArray::fromStringList(v.yaraRulesGenerated);
    out["decryptor_reasoning"]      = v.decryptorReasoning;
    out["reverse_engineering_steps"]= v.reverseEngineeringSteps;
    out["recommended_action"]= v.recommendedAction;
    out["block_reason"]      = v.blockReason;
    ex.claudeResponse = QJsonDocument(out).toJson(QJsonDocument::Compact);
    ex.reasoning = v.decryptorReasoning;
    ex.outcome = QString("malicious=%1 score=%2 family=%3").arg(v.isMalicious).arg(v.maliciousScore).arg(v.family);
    ex.confidence = v.confidence;
    ex.timestamp = QDateTime::currentDateTimeUtc();
    ex.metadata["sha256"] = r.sha256;
    ex.metadata["model"]  = v.modelUsed;
    m_ollama->recordTeachingExample(ex);
}

void PolymorphicAnalyzer::enforceVerdict(const PolymorphicVerdict& v, const AnalysisReport& r)
{
    if (!v.isMalicious) return;

    if (m_postExploit) {
        PostExploitFinding f;
        f.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        f.title = QString("Malware sample detected: %1 / %2").arg(v.family, v.variant);
        f.severity = (v.maliciousScore >= 0.85) ? "CRITICAL" : "HIGH";
        f.phase = "MalwareAnalysis";
        f.affectedComponent = QString("file=%1 sha256=%2").arg(r.filePath, r.sha256);
        f.attackChain = v.decryptorReasoning;
        f.postExploitProof = QString("PolymorphicAnalyzer verdict: family=%1 packer=%2 crypto=%3 score=%4 mitre=%5")
            .arg(v.family, v.packerEngine, v.cryptoFamily)
            .arg(QString::number(v.maliciousScore, 'f', 2))
            .arg(v.mitreTechniques.join(","));
        f.recommendedFix = "Block sample hash, generate Suricata + YARA rules, scan host for persistence";
        f.detectionRule  = v.yaraRulesGenerated.join("\n\n");
        f.discoveredAt   = QDateTime::currentDateTimeUtc();
        m_postExploit->recordFinding(f);
    }

    emit maliciousDetected(v);
    emit logMessage("CRIT",
        QString("[Polymorphic] BLOCK sha256=%1 family=%2 packer=%3 score=%4 reason=%5")
            .arg(r.sha256.left(16), v.family, v.packerEngine)
            .arg(QString::number(v.maliciousScore, 'f', 2), v.blockReason));
}

PolymorphicVerdict PolymorphicAnalyzer::analyze(const AnalysisReport& r, const SandboxBehavior* b)
{
    // BUG #16 fix: use QElapsedTimer (monotonic nanosecond) instead of
    // currentMSecsSinceEpoch. The heuristic path can complete in <1ms which
    // rounded to 0 with the old millisecond-resolution clock. We still
    // report in ms, but with nanosecond accumulation so sub-ms paths show
    // up as 1 (instead of 0).
    QElapsedTimer timer;
    timer.start();
    PolymorphicVerdict v;
    if (m_ollamaOnly) {
        v = queryOllama(r, b);
        if (v.confidence < m_ollamaConfThreshold && !m_apiKey.isEmpty()) {
            emit logMessage("INFO", "[Polymorphic] Ollama low-confidence -> escalating to Claude");
            v = queryClaude(r, b);
        }
    } else if (!m_apiKey.isEmpty()) {
        v = queryClaude(r, b);
    } else if (m_ollama) {
        v = queryOllama(r, b);
    } else {
        v = heuristicVerdict(r, b);
    }
    qint64 nsec = timer.nsecsElapsed();
    v.analysisTimeMs = qMax<qint64>(1, nsec / 1'000'000);
    {
        QMutexLocker lk(&m_mutex);
        m_totalAnalyzed++;
        if (v.isMalicious) m_totalMalicious++;
        if (v.wasOllamaOnly) m_totalOllamaOnly++;
        m_history.append(v);
        while (m_history.size() > 200) m_history.removeFirst();
    }
    teachOllama(r, b, v);
    enforceVerdict(v, r);
    emit newVerdict(v);
    return v;
}

int PolymorphicAnalyzer::totalAnalyzed() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_totalAnalyzed);
}

int PolymorphicAnalyzer::totalMaliciousFound() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_totalMalicious);
}

int PolymorphicAnalyzer::totalOllamaOnly() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_totalOllamaOnly);
}

QList<PolymorphicVerdict> PolymorphicAnalyzer::recentVerdicts(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_history.size() <= limit) return m_history;
    return m_history.mid(m_history.size() - limit);
}

QVariantMap PolymorphicAnalyzer::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_analyzed"]      = (qulonglong)m_totalAnalyzed;
    m["total_malicious"]     = (qulonglong)m_totalMalicious;
    m["total_ollama_only"]   = (qulonglong)m_totalOllamaOnly;
    m["mode"]                = m_ollamaOnly ? "ollama-only" : "claude+ollama-student";
    m["block_threshold"]     = m_blockThreshold;
    m["ollama_confidence_threshold"] = m_ollamaConfThreshold;
    if (m_totalAnalyzed > 0)
        m["ollama_independence_pct"] = (m_totalOllamaOnly * 100.0) / m_totalAnalyzed;
    return m;
}
