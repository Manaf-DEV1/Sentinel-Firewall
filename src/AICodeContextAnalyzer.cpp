#include "AICodeContextAnalyzer.h"
#include "IDAEngine.h"
#include "DecompilerEngine.h"
#include "PostExploitLogger.h"
#include "OllamaBridge.h"
#include <QMutexLocker>
#include <QUuid>
#include <QDateTime>
#include <QSet>

AICodeContextAnalyzer::AICodeContextAnalyzer(QObject* parent) : QObject(parent) {}
AICodeContextAnalyzer::~AICodeContextAnalyzer() { stop(); }

void AICodeContextAnalyzer::setIDAEngine(IDAEngine* ida) { m_ida = ida; }
void AICodeContextAnalyzer::setDecompilerEngine(DecompilerEngine* dec) { m_decompiler = dec; }
void AICodeContextAnalyzer::setPostExploitLogger(PostExploitLogger* pe) { m_postExploit = pe; }
void AICodeContextAnalyzer::setOllamaBridge(OllamaBridge* o) { m_ollama = o; }
void AICodeContextAnalyzer::setSuspicionBlockThreshold(double t) { m_blockThreshold = t; }

void AICodeContextAnalyzer::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO",
        QString("[AICodeContext] Started - block_threshold=%1 (combined suspicion = AI_presence * malware_context)")
            .arg(QString::number(m_blockThreshold, 'f', 2)));
}

void AICodeContextAnalyzer::stop() { m_running = false; }
bool AICodeContextAnalyzer::isRunning() const { return m_running; }

AIPresenceSignals AICodeContextAnalyzer::scoreAIPresence(const AnalysisReport& r) const
{
    AIPresenceSignals s;
    QStringList allImports = r.pe.importedDLLs + r.pe.importedFunctions + r.elf.importedSymbols;
    QStringList allStrings = r.suspiciousStrings;
    QStringList allIOCs    = r.iocs;
    QStringList allFunctionsAndStrings = allImports + allStrings + allIOCs + r.apisUsed;

    static const QHash<QString, QString> aiLibs = {
        {"libtensorflow",    "TensorFlow"},
        {"tensorflowlite",   "TFLite"},
        {"libonnxruntime",   "ONNX Runtime"},
        {"onnxruntime",      "ONNX Runtime"},
        {"libtorch",         "PyTorch"},
        {"torch_cpu",        "PyTorch"},
        {"libcudnn",         "cuDNN"},
        {"libcublas",        "cuBLAS"},
        {"libtensorrt",      "TensorRT"},
        {"openvino",         "OpenVINO"},
        {"libcoreml",        "CoreML"},
        {"directml",         "DirectML"},
        {"winml",            "WinML"},
        {"llama.cpp",        "llama.cpp"},
        {"libllama",         "llama.cpp"},
        {"ggml",             "GGML/GGUF"},
        {"sentencepiece",    "SentencePiece"},
        {"transformers",     "HuggingFace Transformers"},
        {"safetensors",      "Safetensors"}
    };

    for (const QString& imp : allImports) {
        QString lower = imp.toLower();
        for (auto it = aiLibs.constBegin(); it != aiLibs.constEnd(); ++it) {
            if (lower.contains(it.key())) {
                if (!s.aiLibrariesImported.contains(it.value()))
                    s.aiLibrariesImported.append(it.value());
                break;
            }
        }
    }

    for (const QString& str : allFunctionsAndStrings) {
        QString lower = str.toLower();
        if (lower.contains("api.openai.com") || lower.contains("openai.azure.com")) {
            s.callsOpenAIAPI = true;
            if (!s.aiApiEndpointsCalled.contains("OpenAI/Azure OpenAI")) s.aiApiEndpointsCalled.append("OpenAI/Azure OpenAI");
        }
        if (lower.contains("api.anthropic.com")) {
            s.callsClaudeAPI = true;
            if (!s.aiApiEndpointsCalled.contains("Anthropic Claude")) s.aiApiEndpointsCalled.append("Anthropic Claude");
        }
        if (lower.contains("generativelanguage.googleapis.com") || lower.contains("aiplatform.googleapis.com")) {
            s.callsGeminiAPI = true;
            if (!s.aiApiEndpointsCalled.contains("Google Gemini/Vertex AI")) s.aiApiEndpointsCalled.append("Google Gemini/Vertex AI");
        }
        if (lower.contains("127.0.0.1:11434") || lower.contains("localhost:11434") || lower.contains("/api/generate") || lower.contains("/api/chat")) {
            s.callsOllamaLocal = true;
            if (!s.aiApiEndpointsCalled.contains("Ollama (local)")) s.aiApiEndpointsCalled.append("Ollama (local)");
        }
        if (lower.contains("huggingface.co") || lower.contains("hf.co")) {
            s.callsHuggingFace = true;
            if (!s.aiApiEndpointsCalled.contains("HuggingFace")) s.aiApiEndpointsCalled.append("HuggingFace");
        }
    }

    QSet<QString> promptMarkers;
    for (const QString& str : allStrings) {
        QString lower = str.toLower();
        if (lower.contains("\"system\":") || lower.contains("\"system_prompt\"") || lower == "system") promptMarkers.insert("system_role");
        if (lower.contains("\"messages\":") || lower.contains("\"role\":")) promptMarkers.insert("messages_array");
        if (lower.contains("\"max_tokens\"") || lower.contains("max_completion_tokens")) promptMarkers.insert("max_tokens");
        if (lower.contains("\"temperature\"") || lower.contains("\"top_p\"") || lower.contains("\"top_k\"")) promptMarkers.insert("sampling_params");
        if (lower.contains("\"function_call\"") || lower.contains("\"tool_calls\"") || lower.contains("\"tools\":")) promptMarkers.insert("tool_use");
        if (lower.contains("ignore previous instructions") || lower.contains("you are now")) promptMarkers.insert("prompt_injection_marker");
        if (lower.contains("you are an ai") || lower.contains("you are a helpful")) promptMarkers.insert("ai_persona_string");
    }
    s.aiPromptStrings = promptMarkers.values();

    for (const QString& str : allStrings) {
        if (str.contains("\\x08\\x07") || str.contains("onnxruntime.ai")) s.hasONNXModel = true;
        if (str.startsWith("TFL3") || str.contains("tflite")) s.hasTFLiteModel = true;
        if (str.startsWith("GGUF") || str.contains("gguf")) s.hasGGUFModel = true;
        if (str.contains("torch.save") || str.contains("__torch__")) s.hasPyTorchModel = true;
        if (str.contains("safetensors") || str.contains("__metadata__")) s.hasSafetensorsModel = true;
    }
    if (s.hasONNXModel)         s.embeddedModelFormats.append("ONNX");
    if (s.hasTFLiteModel)       s.embeddedModelFormats.append("TFLite");
    if (s.hasGGUFModel)         s.embeddedModelFormats.append("GGUF (llama.cpp)");
    if (s.hasPyTorchModel)      s.embeddedModelFormats.append("PyTorch");
    if (s.hasSafetensorsModel)  s.embeddedModelFormats.append("Safetensors");

    static const QStringList frameworkSyms = {
        "Conv2D", "MatMul", "Softmax", "Dense", "LSTM", "Attention", "Transformer",
        "tf_session_run", "ort_session_run", "torch_jit", "_ZN5torch", "_ZN10tensorflow"
    };
    for (const QString& sym : allFunctionsAndStrings) {
        for (const QString& fs : frameworkSyms) {
            if (sym.contains(fs)) {
                if (!s.aiFrameworkSymbols.contains(fs)) s.aiFrameworkSymbols.append(fs);
                break;
            }
        }
    }

    if (r.cfg.totalInsns > 100) {
        int matrixOpInsns = 0;
        for (auto it = r.cfg.blocks.constBegin(); it != r.cfg.blocks.constEnd(); ++it) {
            const BasicBlock& b = it.value();
            for (const DisasmInsn& d : b.insns) {
                if (d.mnemonic.contains("vfma") || d.mnemonic.contains("vmul") ||
                    d.mnemonic.startsWith("vp") || d.mnemonic.contains("fma") ||
                    d.mnemonic == "mulps" || d.mnemonic == "mulpd" ||
                    d.mnemonic == "mulss" || d.mnemonic == "mulsd") matrixOpInsns++;
            }
        }
        if (matrixOpInsns > r.cfg.totalInsns / 50) {
            s.hasMatrixMultiplyHeavy = true;
        }
    }

    double score = 0.0;
    if (!s.aiLibrariesImported.isEmpty())     score += 0.30;
    if (!s.aiApiEndpointsCalled.isEmpty())    score += 0.30;
    if (!s.aiPromptStrings.isEmpty())         score += 0.20;
    if (!s.embeddedModelFormats.isEmpty())    score += 0.25;
    if (!s.aiFrameworkSymbols.isEmpty())      score += 0.10;
    if (s.hasMatrixMultiplyHeavy)             score += 0.10;
    s.aiPresenceScore = qMin(1.0, score);
    return s;
}

MalwareContextSignals AICodeContextAnalyzer::scoreMalwareContext(const AnalysisReport& r) const
{
    MalwareContextSignals s;
    QStringList allImports = r.pe.importedFunctions + r.elf.importedSymbols + r.apisUsed;
    QStringList allStrings = r.suspiciousStrings;

    static const QStringList injectionAPIs = {
        "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
        "NtMapViewOfSection", "NtUnmapViewOfSection", "NtCreateThreadEx",
        "QueueUserAPC", "SetWindowsHookEx", "RtlCreateUserThread",
        "ZwMapViewOfSection", "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
        "ptrace", "process_vm_writev", "mmap"
    };
    for (const QString& imp : allImports) {
        for (const QString& api : injectionAPIs) {
            if (imp.contains(api)) {
                if (!s.processInjectionAPIs.contains(api)) s.processInjectionAPIs.append(api);
                s.hasProcessInjection = true;
                break;
            }
        }
    }

    static const QStringList persistencePatterns = {
        "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "schtasks", "CurrentControlSet\\Services",
        "/etc/cron", "/etc/systemd/system", "/etc/init.d",
        "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.config/autostart",
        "~/Library/LaunchAgents", "/Library/LaunchDaemons", "WMI __EventConsumer"
    };
    for (const QString& str : allStrings) {
        for (const QString& p : persistencePatterns) {
            if (str.contains(p, Qt::CaseInsensitive)) {
                if (!s.persistenceLocations.contains(p)) s.persistenceLocations.append(p);
                s.hasPersistenceAttempt = true;
                break;
            }
        }
    }

    s.antiAnalysisIndicators = r.antiAnalysisIndicators;
    s.hasAntiAnalysis = r.hasAntiDebug || r.hasAntiVM || r.hasAntiEmulation;

    if (r.entropyOverall > 7.5) s.hasPackedHighEntropy = true;
    bool highSection = false;
    for (auto it = r.pe.sectionEntropies.constBegin(); it != r.pe.sectionEntropies.constEnd(); ++it) {
        if (it.value() > 7.7) highSection = true;
    }
    if (highSection) s.hasPackedHighEntropy = true;

    static const QStringList memProtectAPIs = {
        "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory",
        "ZwProtectVirtualMemory", "mprotect"
    };
    for (const QString& imp : allImports) {
        for (const QString& api : memProtectAPIs) {
            if (imp.contains(api)) { s.hasMemoryProtectionAbuse = true; break; }
        }
    }
    if (s.hasMemoryProtectionAbuse && r.suspiciousStrings.contains("PAGE_EXECUTE_READWRITE", Qt::CaseInsensitive))
        s.hasShellcodeAllocation = true;

    static const QStringList lolbins = {
        "rundll32.exe", "regsvr32.exe", "mshta.exe", "msiexec.exe",
        "certutil.exe", "bitsadmin.exe", "wmic.exe", "powershell.exe",
        "wscript.exe", "cscript.exe", "forfiles.exe", "installutil.exe",
        "regasm.exe", "regsvcs.exe", "msbuild.exe", "dnscmd.exe",
        "scrobj.dll"
    };
    for (const QString& str : allStrings) {
        QString lower = str.toLower();
        for (const QString& l : lolbins) {
            if (lower.contains(l.toLower())) {
                if (!s.lolbinUsage.contains(l)) s.lolbinUsage.append(l);
                s.hasLOLBin = true;
                break;
            }
        }
    }

    for (const QString& ioc : r.iocs) {
        QString lower = ioc.toLower();
        if (lower.startsWith("url:") && (lower.contains("post") || lower.contains("upload") ||
            lower.contains("/c2") || lower.contains("/beacon") || lower.contains("/exfil"))) {
            s.networkExfilPatterns.append(ioc);
            s.hasNetworkExfil = true;
        }
        if (lower.contains("cobaltstrike") || lower.contains("metasploit") ||
            lower.contains("sliver") || lower.contains("brute_ratel")) {
            s.hasC2Beacon = true;
        }
    }

    if (r.format == FileFormat::PE && r.pe.importedDLLs.isEmpty() && r.pe.numberOfSections > 0) {
        s.isUnsigned = true;
    }

    double score = 0.0;
     if (s.hasProcessInjection)        score += 0.25;
    if (s.hasPersistenceAttempt)      score += 0.20;
    if (s.hasAntiAnalysis)            score += 0.15;
    if (s.hasPackedHighEntropy)       score += 0.15;
    if (s.hasShellcodeAllocation)     score += 0.20;
    if (s.hasMemoryProtectionAbuse && !s.hasShellcodeAllocation) score += 0.05;
    if (s.hasNetworkExfil)            score += 0.15;
    if (s.hasLOLBin)                  score += 0.15;
    if (s.hasC2Beacon)                score += 0.30;
    if (s.isUnsigned)                 score += 0.05;
    s.malwareContextScore = qMin(1.0, score);
    return s;
}

void AICodeContextAnalyzer::buildHumanReasoning(AICodeContextVerdict& v) const
{
    QStringList aiBits, malBits;
    if (!v.aiSignals.aiLibrariesImported.isEmpty())
        aiBits.append("imports " + v.aiSignals.aiLibrariesImported.join("/"));
    if (!v.aiSignals.aiApiEndpointsCalled.isEmpty())
        aiBits.append("calls " + v.aiSignals.aiApiEndpointsCalled.join("/"));
    if (!v.aiSignals.embeddedModelFormats.isEmpty())
        aiBits.append("embeds " + v.aiSignals.embeddedModelFormats.join("/") + " model");
    if (!v.aiSignals.aiPromptStrings.isEmpty())
        aiBits.append("contains LLM prompt structures (" + v.aiSignals.aiPromptStrings.join(",") + ")");
    if (v.aiSignals.hasMatrixMultiplyHeavy)
        aiBits.append("heavy SIMD matrix-multiply");

    if (v.malwareSignals.hasProcessInjection)
        malBits.append("process injection (" + v.malwareSignals.processInjectionAPIs.join(",") + ")");
    if (v.malwareSignals.hasPersistenceAttempt)
        malBits.append("persistence at " + v.malwareSignals.persistenceLocations.join(","));
    if (v.malwareSignals.hasAntiAnalysis)
        malBits.append("anti-analysis: " + v.malwareSignals.antiAnalysisIndicators.join(","));
    if (v.malwareSignals.hasShellcodeAllocation)
        malBits.append("PAGE_EXECUTE_READWRITE allocation pattern (shellcode runner)");
    if (v.malwareSignals.hasPackedHighEntropy)
        malBits.append("packed/encrypted (high entropy)");
    if (v.malwareSignals.hasC2Beacon)
        malBits.append("C2 framework strings (Cobalt/MSF/Sliver)");
    if (v.malwareSignals.hasLOLBin)
        malBits.append("LOLBin invocation: " + v.malwareSignals.lolbinUsage.join(","));
    if (v.malwareSignals.hasNetworkExfil)
        malBits.append("network exfil patterns");

    QString aiPart = aiBits.isEmpty() ? "no AI indicators" : aiBits.join(" + ");
    QString malPart = malBits.isEmpty() ? "no malware indicators" : malBits.join(" + ");

    if (v.aiSignals.aiPresenceScore >= 0.30 && v.malwareSignals.malwareContextScore >= 0.30) {
        v.classification = "AI-USING-MALWARE";
        v.recommendedAction = "BLOCK";
        v.mitreTechnique = "T1588.007 (Obtain Capabilities: Artificial Intelligence)";
        v.humanReasoning = QString("AI-using malware: binary [%1] AND ALSO [%2] - this combination is the MITRE T1588.007 pattern")
            .arg(aiPart, malPart);
    } else if (v.aiSignals.aiPresenceScore >= 0.30 && v.malwareSignals.malwareContextScore < 0.20) {
        v.classification = "LEGITIMATE-AI-SOFTWARE";
        v.recommendedAction = "ALLOW";
        v.mitreTechnique = "";
        v.humanReasoning = QString("Legitimate AI software: binary [%1] but no malware indicators - typical for Office Copilot, Chrome, Edge, VS Code, IDE plugins, photo apps")
            .arg(aiPart);
    } else if (v.malwareSignals.malwareContextScore >= 0.50 && v.aiSignals.aiPresenceScore < 0.20) {
        v.classification = "TRADITIONAL-MALWARE";
        v.recommendedAction = "BLOCK";
        v.mitreTechnique = "";
        v.humanReasoning = QString("Traditional malware (no AI involvement): [%1]")
            .arg(malPart);
    } else if (v.aiSignals.aiPresenceScore < 0.20 && v.malwareSignals.malwareContextScore < 0.20) {
        v.classification = "BENIGN";
        v.recommendedAction = "ALLOW";
        v.mitreTechnique = "";
        v.humanReasoning = "No AI indicators and no malware indicators - benign binary";
    } else {
        v.classification = "AMBIGUOUS";
        v.recommendedAction = "MONITOR";
        v.mitreTechnique = "";
        v.humanReasoning = QString("Mixed signals: AI=%1 malware=%2 - sandbox/behavioral analysis recommended")
            .arg(QString::number(v.aiSignals.aiPresenceScore, 'f', 2),
                 QString::number(v.malwareSignals.malwareContextScore, 'f', 2));
    }

    v.specificRedFlags.clear();
    if (v.aiSignals.callsClaudeAPI && v.malwareSignals.hasProcessInjection)
        v.specificRedFlags.append("AI API call PLUS process injection - canonical AI-using malware pattern");
    if (v.aiSignals.callsOpenAIAPI && v.malwareSignals.hasC2Beacon)
        v.specificRedFlags.append("OpenAI API call PLUS C2 framework strings");
    if (v.aiSignals.hasGGUFModel && v.malwareSignals.hasShellcodeAllocation)
        v.specificRedFlags.append("Embedded local LLM (GGUF) PLUS shellcode allocation");
    if (!v.aiSignals.aiPromptStrings.isEmpty() && v.malwareSignals.hasPackedHighEntropy)
        v.specificRedFlags.append("LLM prompt strings PLUS packed binary - LLM-driven runtime malware likely");
    if (v.aiSignals.callsOllamaLocal && v.malwareSignals.hasPersistenceAttempt)
        v.specificRedFlags.append("Local Ollama call PLUS persistence - on-host LLM-augmented malware");
}

AICodeContextVerdict AICodeContextAnalyzer::analyzeReport(const AnalysisReport& r)
{
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    AICodeContextVerdict v;
    v.reportId = r.reportId;
    v.sha256 = r.sha256;
    v.analyzedAt = QDateTime::currentDateTimeUtc();
    v.aiSignals = scoreAIPresence(r);
    v.malwareSignals = scoreMalwareContext(r);
    v.combinedSuspicion = v.aiSignals.aiPresenceScore * v.malwareSignals.malwareContextScore;
    v.isLikelyAIUsingMalware = v.combinedSuspicion >= m_blockThreshold;
    v.isLikelyLegitimateAI =
        v.aiSignals.aiPresenceScore >= 0.30 &&
        v.malwareSignals.malwareContextScore < 0.20;
    buildHumanReasoning(v);
    v.analysisTimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    {
        QMutexLocker lk(&m_mutex);
        m_totalAnalyzed++;
        if (v.isLikelyAIUsingMalware) m_aiUsingMalware++;
        if (v.isLikelyLegitimateAI)   m_legitimateAI++;
        m_history.append(v);
        while (m_history.size() > 200) m_history.removeFirst();
    }

    QString sevLevel = v.isLikelyAIUsingMalware ? "CRIT" : "INFO";
    emit logMessage(sevLevel,
        QString("[AICodeContext] sha256=%1 ai_score=%2 mal_score=%3 combined=%4 verdict=%5")
            .arg(r.sha256.left(16))
            .arg(QString::number(v.aiSignals.aiPresenceScore, 'f', 2))
            .arg(QString::number(v.malwareSignals.malwareContextScore, 'f', 2))
            .arg(QString::number(v.combinedSuspicion, 'f', 2))
            .arg(v.classification));

    if (v.isLikelyAIUsingMalware) {
        emit aiUsingMalwareDetected(v);
        reportToPostExploit(v, r);
    }
    emit newVerdict(v);
    return v;
}

void AICodeContextAnalyzer::reportToPostExploit(const AICodeContextVerdict& v, const AnalysisReport& r)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    f.title = QString("AI-using malware detected (T1588.007): combined_suspicion=%1")
        .arg(QString::number(v.combinedSuspicion, 'f', 2));
    f.severity = v.combinedSuspicion >= 0.80 ? "CRITICAL" : "HIGH";
    f.phase = "AICodeContextAnalysis";
    f.affectedComponent = QString("file=%1 sha256=%2").arg(r.filePath, r.sha256);
    f.attackChain = v.humanReasoning;
    f.postExploitProof = QString("AI signals: %1 ; Malware signals: %2 ; Red flags: %3")
        .arg(v.aiSignals.aiLibrariesImported.join(",") + " " + v.aiSignals.aiApiEndpointsCalled.join(","))
        .arg(v.malwareSignals.processInjectionAPIs.join(",") + " " + v.malwareSignals.persistenceLocations.join(","))
        .arg(v.specificRedFlags.join(" | "));
    f.recommendedFix = "Block sample hash, generate YARA rule, scan host for similar samples, alert SOC for AI-augmented threat";
    f.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(f);
}

int AICodeContextAnalyzer::totalAnalyzed() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_totalAnalyzed);
}

int AICodeContextAnalyzer::legitimateAIDetected() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_legitimateAI);
}

int AICodeContextAnalyzer::aiUsingMalwareCount() const
{
    QMutexLocker lk(&m_mutex);
    return int(m_aiUsingMalware);
}

QList<AICodeContextVerdict> AICodeContextAnalyzer::recentVerdicts(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_history.size() <= limit) return m_history;
    return m_history.mid(m_history.size() - limit);
}

QVariantMap AICodeContextAnalyzer::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_analyzed"]            = (qulonglong)m_totalAnalyzed;
    m["legitimate_ai_detected"]    = (qulonglong)m_legitimateAI;
    m["ai_using_malware_detected"] = (qulonglong)m_aiUsingMalware;
    m["block_threshold"]           = m_blockThreshold;
    if (m_totalAnalyzed > 0) {
        m["false_positive_protection_pct"] = (m_legitimateAI * 100.0) / m_totalAnalyzed;
    }
    return m;
}
