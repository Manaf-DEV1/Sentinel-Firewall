#include "BehavioralSignatureEngine.h"
#include "IDAEngine.h"
#include "SandboxDetonator.h"


QVariantMap BehavioralVerdict::toVariantMap() const
{
    QVariantMap m;
    m["malicious_score"] = maliciousScore;
    m["confidence"]      = confidence;
    m["summary"]         = summary;
    m["mitre"]           = mitreTechniques;
    QVariantList techs;
    for (const TechniqueMatch& t : techniques) {
        QVariantMap tm;
        tm["id"]              = t.id;
        tm["name"]            = t.name;
        tm["score"]           = t.score;
        tm["confidence"]      = t.confidence;
        tm["static_evidence"] = t.staticEvidence;
        tm["dynamic_evidence"]= t.dynamicEvidence;
        tm["indicators"]      = t.matchedIndicators;
        tm["why"]             = t.explanation;
        techs.append(tm);
    }
    m["techniques"] = techs;
    return m;
}

BehavioralSignatureEngine::BehavioralSignatureEngine()
{
    // ── Technique catalog ────────────────────────────────────────────────
    // Each entry is the INVARIANT of an attack technique: the API/behavior
    // combination that must be present to perform it, regardless of byte-level
    // mutation. Authored from MITRE ATT&CK technique definitions.

    // T1055.002 — Process injection via remote thread (classic).
    m_defs.append({
        "T1055", "Process Injection (remote-thread)",
        "Allocates executable memory in another process, writes a payload into "
        "it, and starts a remote thread — the canonical code-injection chain. "
        "The bytes can be rewritten freely; this API combination cannot.",
        /*staticAll*/   { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread" },
        /*staticAnyOf*/ {}, 1,
        /*dynSyscalls*/ { "ptrace", "process_vm_writev", "mprotect" },
        /*dynBehaviors*/{ "PAGE_EXECUTE", "RWX", "remote thread", "inject" },
        /*base*/ 0.80, /*dynBonus*/ 0.15
    });

    // T1055.012 — Process hollowing.
    m_defs.append({
        "T1055.012", "Process Hollowing",
        "Creates a process in a suspended state, unmaps its image, writes a "
        "replacement, and resumes it — runs malicious code under a trusted name.",
        { "CreateProcess", "NtUnmapViewOfSection", "WriteProcessMemory", "ResumeThread" },
        { "SetThreadContext", "ZwUnmapViewOfSection" }, 1,
        { "ptrace" },
        { "suspended", "unmap", "hollow" },
        0.85, 0.12
    });

    // T1003.001 — LSASS credential dumping.
    m_defs.append({
        "T1003.001", "LSASS Credential Dumping",
        "Opens the LSASS process and reads its memory to extract credentials. "
        "Opening LSASS for read + memory access is the invariant.",
        { "OpenProcess", "ReadProcessMemory" },
        { "MiniDumpWriteDump", "lsass", "NtReadVirtualMemory" }, 1,
        { "process_vm_readv", "ptrace" },
        { "lsass", "MiniDump", "sekurlsa" },
        0.85, 0.10
    });

    // T1027 — Dynamic API resolution (anti-static-analysis, common in poly malware).
    m_defs.append({
        "T1027", "Dynamic API Resolution / Obfuscation",
        "Resolves API addresses at runtime by hash or name lookup to hide its "
        "imports from static analysis — a hallmark of packed/polymorphic code.",
        { "GetProcAddress", "LoadLibrary" },
        { "LdrGetProcedureAddress", "GetModuleHandle" }, 1,
        {},
        { "hash resolution", "dynamic resolution", "GetProcAddress" },
        0.45, 0.10
    });

    // T1486 — Data encrypted for impact (ransomware shape).
    m_defs.append({
        "T1486", "Ransomware Encryption Behavior",
        "Enumerates files, reads them, writes encrypted output, and deletes the "
        "originals at volume — the behavioral shape of ransomware, independent of "
        "which cipher or packer is used.",
        {},
        { "CryptEncrypt", "CryptAcquireContext", "EncryptFile", "BCryptEncrypt",
          "FindFirstFile", "FindNextFile" }, 2,
        { "rename", "unlink", "openat" },
        { "encrypt", ".locked", ".encrypted", "ransom", "shadowcopy", "vssadmin" },
        0.55, 0.30
    });

    // T1547 / T1053 — Persistence (registry run-key or scheduled task).
    m_defs.append({
        "T1547", "Persistence (autostart / scheduled task)",
        "Installs an autostart entry (Run key, service, or scheduled task) so it "
        "survives reboot — the persistence invariant across delivery methods.",
        {},
        { "RegSetValue", "RegCreateKey", "CreateService", "schtasks",
          "ITaskScheduler", "StartServiceCtrlDispatcher" }, 1,
        {},
        { "\\Run", "CurrentVersion\\Run", "scheduled task", "crontab",
          "systemd", ".service", "persistence" },
        0.50, 0.30
    });

    // T1562.001 — Disabling/evading defenses (AMSI/ETW/AV tamper).
    m_defs.append({
        "T1562.001", "Defense Evasion (AMSI/ETW/AV tamper)",
        "Patches or disables security instrumentation (AMSI, ETW) or AV services "
        "to blind the host before acting.",
        {},
        { "AmsiScanBuffer", "EtwEventWrite", "amsi.dll", "VirtualProtect" }, 1,
        { "mprotect" },
        { "amsi", "etw", "patch", "disable defender", "AMSI" },
        0.55, 0.20
    });

    // T1112 — In-memory only / fileless execution markers.
    m_defs.append({
        "T1059", "Script/Living-off-the-Land Execution",
        "Spawns a system INTERPRETER (PowerShell/cmd/wscript/bash) to run script "
        "content — often used for fileless execution. Keyed on the interpreter "
        "being invoked, NOT on generic process creation (every program forks).",
        {},
        { "ShellExecute", "WinExec", "powershell", "cmd.exe", "wscript", "cscript" }, 1,
        // Dynamic: only an actual interpreter process counts — NOT bare
        // execve/clone/fork, which every benign program triggers on startup and
        // would otherwise make this fire on everything.
        {},
        { "powershell", "cmd.exe", "wscript", "cscript", "-enc", "bash -c",
          "/bin/sh -c", "/bin/bash -c", "python -c" }, 0.35, 0.25
    });
}

// Case-insensitive: does `hay` contain any of `needles` (as substrings)?
bool BehavioralSignatureEngine::listContainsAnyCI(const QStringList& hay,
                                                  const QStringList& needles,
                                                  QStringList* matched)
{
    bool any = false;
    for (const QString& n : needles) {
        const QString nl = n.toLower();
        for (const QString& h : hay) {
            if (h.toLower().contains(nl)) {
                if (matched) matched->append(n);
                any = true;
                break;
            }
        }
    }
    return any;
}

QStringList BehavioralSignatureEngine::allImportsAndApis(const AnalysisReport& r)
{
    QStringList out;
    out += r.apisUsed;
    out += r.pe.importedFunctions;
    out += r.elf.importedSymbols;
    out += r.suspiciousStrings;   // sometimes API names show up only as strings
    return out;
}

QStringList BehavioralSignatureEngine::allBehaviors(const SandboxBehavior* b)
{
    QStringList out;
    if (!b) return out;
    out += b->syscalls;
    out += b->filesCreated;
    out += b->filesDeleted;
    out += b->filesModified;
    out += b->processesCreated;
    out += b->networkConnections;
    out += b->registryKeysAccessed;
    out += b->persistenceAttempts;
    out += b->memoryProtectionChanges;
    out += b->rawStraceEvents;
    return out;
}

BehavioralVerdict BehavioralSignatureEngine::analyze(const AnalysisReport& staticReport,
                                                     const SandboxBehavior* behavior) const
{
    BehavioralVerdict v;
    const QStringList statics  = allImportsAndApis(staticReport);
    const QStringList dynamics = allBehaviors(behavior);

    for (const TechniqueDef& d : m_defs) {
        QStringList matchedInd;
        bool staticHit = false;

        // Static matching: requiredAll must all be present; OR enough of anyOf.
        if (!d.staticAll.isEmpty()) {
            int present = 0;
            for (const QString& api : d.staticAll) {
                QStringList tmp;
                if (listContainsAnyCI(statics, { api }, &tmp)) { present++; matchedInd += tmp; }
            }
            staticHit = (present == d.staticAll.size());
        }
        if (!staticHit && !d.staticAnyOf.isEmpty()) {
            QStringList tmp;
            int cnt = 0;
            for (const QString& api : d.staticAnyOf) {
                QStringList one;
                if (listContainsAnyCI(statics, { api }, &one)) { cnt++; tmp += one; }
            }
            if (cnt >= d.staticAnyOfMin) { staticHit = true; matchedInd += tmp; }
        }

        // Dynamic matching: any configured syscall or behavior substring.
        QStringList dynMatched;
        bool dynHit = false;
        if (!d.dynamicSyscalls.isEmpty())
            dynHit |= listContainsAnyCI(dynamics, d.dynamicSyscalls, &dynMatched);
        if (!d.dynamicBehaviors.isEmpty())
            dynHit |= listContainsAnyCI(dynamics, d.dynamicBehaviors, &dynMatched);

        if (!staticHit && !dynHit) continue;   // technique not present

        TechniqueMatch m;
        m.id = d.id;
        m.name = d.name;
        m.explanation = d.explanation;
        m.staticEvidence = staticHit;
        m.dynamicEvidence = dynHit;
        m.matchedIndicators = matchedInd + dynMatched;

        // Scoring: base for presence; bonus when dynamic corroborates static.
        double score = 0.0;
        if (staticHit) score = d.baseScore;
        else if (dynHit) score = d.baseScore * 0.85;   // dynamic-only slightly lower (no capability confirmation)
        if (staticHit && dynHit) score = qMin(0.98, d.baseScore + d.dynamicBonus);
        m.score = score;

        // Confidence: static+dynamic agreement is the strongest signal.
        if (staticHit && dynHit)      m.confidence = 0.90;
        else if (staticHit)           m.confidence = 0.65;  // capability, not proof of execution
        else                          m.confidence = 0.70;  // observed behavior, but couldn't confirm imports

        v.techniques.append(m);
        if (!v.mitreTechniques.contains(m.id)) v.mitreTechniques.append(m.id);
    }

    // Aggregate: strongest technique drives the score (one confirmed injection
    // is enough to be malicious), with a small bump for multiple corroborating
    // techniques (an attack chain is more convincing than a lone signal).
    double top = 0.0;
    int strongCount = 0;
    for (const TechniqueMatch& t : v.techniques) {
        top = qMax(top, t.score);
        if (t.score >= 0.6) strongCount++;
    }
    double chainBonus = (strongCount > 1) ? qMin(0.10, 0.03 * (strongCount - 1)) : 0.0;
    v.maliciousScore = qMin(0.98, top + chainBonus);

    // Overall confidence = best technique's confidence, nudged by corroboration.
    double bestConf = 0.0;
    for (const TechniqueMatch& t : v.techniques) bestConf = qMax(bestConf, t.confidence);
    v.confidence = qMin(0.97, bestConf + (strongCount > 1 ? 0.05 : 0.0));

    // Summary line.
    if (v.techniques.isEmpty()) {
        v.summary = "No known attack-technique behavior matched.";
    } else {
        QStringList names;
        for (const TechniqueMatch& t : v.techniques) names << (t.id + " " + t.name);
        v.summary = QString("Matched %1 technique(s) by behavior: %2")
                        .arg(v.techniques.size()).arg(names.join("; "));
    }
    return v;
}
