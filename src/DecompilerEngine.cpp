// ============================================================================
//  SentinelFirewall v9.17
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DecompilerEngine.h"
#include "CapabilityRules.h"
#include "FirewallEngine.h"
#include "ForensicTimeline.h"
#include "IDAEngine.h"

#include <QMutexLocker>
#include <QProcess>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QUuid>
#include <QCryptographicHash>
#include <QDateTime>
#include <QRegularExpression>
#include <QSet>


DecompilerEngine::DecompilerEngine(QObject* parent) : QObject(parent) {}

DecompilerEngine::~DecompilerEngine() { stop(); }

void DecompilerEngine::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void DecompilerEngine::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void DecompilerEngine::setIDAEngine(IDAEngine* ida)                  { m_ida = ida; }
void DecompilerEngine::setRizinBinary(const QString& path)           { m_rizinPath = path; }
void DecompilerEngine::setTimeoutSec(int sec)                         { m_timeoutSec = sec; }
void DecompilerEngine::setMaxFunctions(int n)                         { m_maxFunctions = n; }
void DecompilerEngine::setCachePath(const QString& path)              { m_cachePath = path; }
void DecompilerEngine::setCacheEnabled(bool on)                       { m_cacheEnabled = on; }

bool DecompilerEngine::isRunning() const                              { return m_running; }
bool DecompilerEngine::isRizinAvailable() const                       { return m_rizinAvailable; }
bool DecompilerEngine::isGhidraPluginAvailable() const                { return m_ghidraPluginAvailable; }


bool DecompilerEngine::probeRizin()
{
    QProcess p;
    p.start(m_rizinPath, {"-v"});
    if (!p.waitForStarted(2000)) return false;
    if (!p.waitForFinished(3000)) { p.kill(); return false; }
    QString out = QString::fromUtf8(p.readAllStandardOutput() + p.readAllStandardError());
    return out.contains("rizin", Qt::CaseInsensitive);
}


bool DecompilerEngine::probeGhidraPlugin()
{
    // Run `rizin -qcL` to list available plugins
    QProcess p;
    p.start(m_rizinPath, {"-qcLc", "-"});
    if (!p.waitForStarted(2000)) return false;
    p.write("L\n");
    p.closeWriteChannel();
    if (!p.waitForFinished(5000)) { p.kill(); return false; }
    QString out = QString::fromUtf8(p.readAllStandardOutput());
    // Alternative: check for the pdg command being available
    if (out.contains("ghidra", Qt::CaseInsensitive)) return true;

    // Fallback: test pdg directly against /bin/ls
    QProcess p2;
    p2.start(m_rizinPath, {"-qc", "aaa; pdg?", "/bin/ls"});
    if (!p2.waitForStarted(2000)) return false;
    if (!p2.waitForFinished(8000)) { p2.kill(); return false; }
    QString out2 = QString::fromUtf8(p2.readAllStandardOutput() + p2.readAllStandardError());
    return out2.contains("pdg", Qt::CaseInsensitive) && !out2.contains("Unknown command");
}


QString DecompilerEngine::sha256OfFile(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return QString();
    QCryptographicHash hash(QCryptographicHash::Sha256);
    hash.addData(&f);
    f.close();
    return QString::fromUtf8(hash.result().toHex());
}


QString DecompilerEngine::cachePathFor(const QString& sha256) const
{
    return m_cachePath + "/" + sha256.left(2) + "/" + sha256 + ".json";
}


bool DecompilerEngine::loadFromCache(const QString& sha256, DecompilationResult& out)
{
    if (!m_cacheEnabled) return false;
    QFile f(cachePathFor(sha256));
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isObject()) return false;
    QJsonObject o = doc.object();
    out.id              = o.value("id").toString();
    out.filePath        = o.value("file_path").toString();
    out.sha256          = o.value("sha256").toString();
    out.architecture    = o.value("arch").toString();
    out.fileFormat      = o.value("format").toString();
    out.fileSize        = (qint64)o.value("size").toDouble();
    out.success         = o.value("success").toBool();
    out.errorMessage    = o.value("error").toString();
    out.decompileTimeMs = (qint64)o.value("time_ms").toDouble();
    out.entryPointPseudoCode = o.value("entry_pseudocode").toString();
    out.decompiledAt    = QDateTime::fromString(o.value("decompiled_at").toString(), Qt::ISODate);

    auto strArr = [&](const QString& k) {
        QStringList l;
        for (const QJsonValue& v : o.value(k).toArray()) l.append(v.toString());
        return l;
    };
    out.allStrings           = strArr("strings");
    out.imports              = strArr("imports");
    out.exports              = strArr("exports");
    out.sections             = strArr("sections");
    out.suspiciousPatterns   = strArr("suspicious_patterns");

    for (const QJsonValue& v : o.value("functions").toArray()) {
        QJsonObject fo = v.toObject();
        DecompiledFunction df;
        df.name           = fo.value("name").toString();
        df.address        = (quint64)fo.value("address").toDouble();
        df.size           = (qint64)fo.value("size").toDouble();
        df.pseudoCode     = fo.value("pseudocode").toString();
        df.complexity     = fo.value("complexity").toInt();
        df.isEntryPoint   = fo.value("is_entry").toBool();
        df.isImported     = fo.value("is_imported").toBool();
        df.isExported     = fo.value("is_exported").toBool();
        for (const QJsonValue& cv : fo.value("callees").toArray())          df.callees.append(cv.toString());
        for (const QJsonValue& av : fo.value("suspicious_apis").toArray())  df.suspiciousAPIs.append(av.toString());
        out.functions.append(df);
    }
    return true;
}


bool DecompilerEngine::saveToCache(const DecompilationResult& r)
{
    if (!m_cacheEnabled || r.sha256.isEmpty()) return false;
    QFileInfo fi(cachePathFor(r.sha256));
    QDir().mkpath(fi.absolutePath());
    QFile f(cachePathFor(r.sha256));
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;

    QJsonObject o;
    o["id"]               = r.id;
    o["file_path"]        = r.filePath;
    o["sha256"]           = r.sha256;
    o["arch"]             = r.architecture;
    o["format"]           = r.fileFormat;
    o["size"]             = (double)r.fileSize;
    o["success"]          = r.success;
    o["error"]            = r.errorMessage;
    o["time_ms"]          = (double)r.decompileTimeMs;
    o["entry_pseudocode"] = r.entryPointPseudoCode;
    o["decompiled_at"]    = r.decompiledAt.toString(Qt::ISODate);
    o["strings"]                = QJsonArray::fromStringList(r.allStrings);
    o["imports"]                = QJsonArray::fromStringList(r.imports);
    o["exports"]                = QJsonArray::fromStringList(r.exports);
    o["sections"]               = QJsonArray::fromStringList(r.sections);
    o["suspicious_patterns"]    = QJsonArray::fromStringList(r.suspiciousPatterns);

    QJsonArray funcs;
    for (const DecompiledFunction& df : r.functions) {
        QJsonObject fo;
        fo["name"]              = df.name;
        fo["address"]           = (double)df.address;
        fo["size"]              = (double)df.size;
        fo["pseudocode"]        = df.pseudoCode;
        fo["complexity"]        = df.complexity;
        fo["is_entry"]          = df.isEntryPoint;
        fo["is_imported"]       = df.isImported;
        fo["is_exported"]       = df.isExported;
        fo["callees"]           = QJsonArray::fromStringList(df.callees);
        fo["suspicious_apis"]   = QJsonArray::fromStringList(df.suspiciousAPIs);
        funcs.append(fo);
    }
    o["functions"] = funcs;

    f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
    f.close();
    return true;
}


QString DecompilerEngine::runRizinCommand(const QString& filePath, const QString& script, bool* ok)
{
    QProcess p;
    p.setProcessChannelMode(QProcess::SeparateChannels);
    // BUG #18 fix: previous code used "-qcAA" as one combined flag, which
    // rizin parsed as -q, -c <script>, then -A -A. The second -A became an
    // EXTRA argument interpreted as command "A" — which doesn't exist, so
    // rizin printed "ERROR: Command 'AA' does not exist." and never executed
    // our actual command. Every rizin invocation across the project was
    // silently broken by this. Use separate args; rely on "aaa;" in the
    // script when analysis is needed.
    QStringList args;
    args << "-q" << "-c" << script << filePath;
    p.start(m_rizinPath, args);
    if (!p.waitForStarted(3000)) {
        if (ok) *ok = false;
        return "ERROR: rizin failed to start";
    }
    if (!p.waitForFinished(m_timeoutSec * 1000)) {
        p.kill();
        p.waitForFinished(2000);
        if (ok) *ok = false;
        return "ERROR: rizin timed out";
    }
    QString stdoutStr = QString::fromUtf8(p.readAllStandardOutput());
    QString stderrStr = QString::fromUtf8(p.readAllStandardError());
    if (p.exitCode() != 0 && stdoutStr.isEmpty()) {
        if (ok) *ok = false;
        return "ERROR: " + stderrStr.left(500);
    }
    if (ok) *ok = true;
    return stdoutStr;
}


DecompilationResult DecompilerEngine::parseJSONOutput(const QString& filePath, const QString& jsonOutput)
{
    DecompilationResult r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    r.filePath = filePath;
    r.decompiledAt = QDateTime::currentDateTimeUtc();
    r.success = false;

    QFileInfo fi(filePath);
    if (fi.exists()) {
        r.fileSize = fi.size();
        r.sha256   = sha256OfFile(filePath);
    }

    QJsonDocument doc = QJsonDocument::fromJson(jsonOutput.toUtf8());
    if (!doc.isObject()) {
        r.errorMessage = "Output is not valid JSON";
        return r;
    }
    QJsonObject root = doc.object();

    QJsonObject info = root.value("info").toObject();
    if (!info.isEmpty()) {
        QJsonObject core = info.value("core").toObject();
        QJsonObject bin  = info.value("bin").toObject();
        r.fileFormat   = bin.value("bintype").toString();
        r.architecture = bin.value("arch").toString();
        if (r.architecture.isEmpty()) r.architecture = bin.value("machine").toString();
    }

    for (const QJsonValue& v : root.value("imports").toArray()) {
        QString name = v.toObject().value("name").toString();
        if (!name.isEmpty()) r.imports.append(name);
    }
    for (const QJsonValue& v : root.value("exports").toArray()) {
        QString name = v.toObject().value("name").toString();
        if (!name.isEmpty()) r.exports.append(name);
    }
    for (const QJsonValue& v : root.value("sections").toArray()) {
        QString name = v.toObject().value("name").toString();
        if (!name.isEmpty()) r.sections.append(name);
    }
    for (const QJsonValue& v : root.value("strings").toArray()) {
        QString s = v.toObject().value("string").toString();
        if (!s.isEmpty() && s.length() >= 4) r.allStrings.append(s);
    }

    QJsonArray funcs = root.value("functions").toArray();
    int count = 0;
    for (const QJsonValue& v : funcs) {
        if (count++ >= m_maxFunctions) break;
        QJsonObject fo = v.toObject();
        DecompiledFunction df;
        df.name           = fo.value("name").toString();
        df.address        = (quint64)fo.value("offset").toDouble();
        df.size           = (qint64)fo.value("size").toDouble();
        df.pseudoCode     = fo.value("pseudocode").toString();
        df.complexity     = fo.value("nbbs").toInt();
        df.isEntryPoint   = df.name == "main" || df.name == "entry0";
        df.isImported     = df.name.startsWith("sym.imp.") || df.name.startsWith("imp.");
        df.isExported     = fo.value("type").toString() == "sym";

        for (const QJsonValue& cv : fo.value("callrefs").toArray()) {
            QString cn = cv.toObject().value("name").toString();
            if (!cn.isEmpty()) df.callees.append(cn);
        }

        // Mark suspicious imports inside this function
        static const QStringList kSuspiciousAPIs = {
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "SetWindowsHookEx", "GetAsyncKeyState", "URLDownloadToFile",
            "WinExec", "ShellExecute", "CreateProcess", "LoadLibrary",
            "GetProcAddress", "VirtualProtect", "NtCreateThreadEx",
            "RtlCreateUserThread", "QueueUserAPC", "NtAllocateVirtualMemory",
            "ReadProcessMemory", "OpenProcess", "CryptEncrypt", "CryptGenKey",
            "InternetOpen", "InternetConnect", "HttpSendRequest",
            "system", "execve", "execv", "execl", "fork", "ptrace", "mprotect"
        };
        for (const QString& callee : df.callees) {
            for (const QString& api : kSuspiciousAPIs) {
                if (callee.contains(api, Qt::CaseInsensitive)) {
                    df.suspiciousAPIs.append(api);
                    break;
                }
            }
        }

        if (df.isEntryPoint && !df.pseudoCode.isEmpty()) {
            r.entryPointPseudoCode = df.pseudoCode;
        }
        r.functions.append(df);
    }

    r.success = true;
    r.suspiciousPatterns = scanForSuspiciousPatterns(r);
    return r;
}


// New entry-point that takes 6 separate JSON documents (one per rizin
// invocation) instead of one combined blob. Each piece can fail
// independently and we still produce a partial result. (BUG #17 fix.)
DecompilationResult DecompilerEngine::parseFromMultipleSources(
    const QString& filePath,
    const QString& infoJson,
    const QString& importsJson,
    const QString& exportsJson,
    const QString& sectionsJson,
    const QString& stringsJson,
    const QString& functionsJson)
{
    DecompilationResult r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    r.filePath = filePath;
    r.decompiledAt = QDateTime::currentDateTimeUtc();
    r.success = false;

    QFileInfo fi(filePath);
    if (fi.exists()) {
        r.fileSize = fi.size();
        r.sha256   = sha256OfFile(filePath);
    }

    int piecesParsed = 0;

    // 1. Info JSON
    {
        QJsonDocument doc = QJsonDocument::fromJson(infoJson.toUtf8());
        if (doc.isObject()) {
            QJsonObject info = doc.object();
            // rizin's "iIj" command returns a flat object — bintype/arch
            // are at the top level, not under "core"/"bin" sub-objects.
            // The nested form was an incorrect assumption from earlier code.
            r.fileFormat   = info.value("bintype").toString();
            r.architecture = info.value("arch").toString();
            if (r.architecture.isEmpty()) r.architecture = info.value("machine").toString();
            // Append bit-width if available (e.g. "x86" + 64 → "x86_64")
            if (info.contains("bits")) {
                int bits = info.value("bits").toInt();
                if (r.architecture == "x86" && bits == 64) r.architecture = "x86_64";
                else if (r.architecture == "x86" && bits == 32) r.architecture = "x86_32";
            }
            piecesParsed++;
        }
    }

    // 2. Imports JSON - array of {name, ...}
    {
        QJsonDocument doc = QJsonDocument::fromJson(importsJson.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue& v : doc.array()) {
                QString name = v.toObject().value("name").toString();
                if (!name.isEmpty()) r.imports.append(name);
            }
            piecesParsed++;
        }
    }

    // 3. Exports JSON - array of {name, ...}
    {
        QJsonDocument doc = QJsonDocument::fromJson(exportsJson.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue& v : doc.array()) {
                QString name = v.toObject().value("name").toString();
                if (!name.isEmpty()) r.exports.append(name);
            }
            piecesParsed++;
        }
    }

    // 4. Sections JSON - array of {name, ...}
    {
        QJsonDocument doc = QJsonDocument::fromJson(sectionsJson.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue& v : doc.array()) {
                QString name = v.toObject().value("name").toString();
                if (!name.isEmpty()) r.sections.append(name);
            }
            piecesParsed++;
        }
    }

    // 5. Strings JSON - izj returns array of {string, ...}
    {
        QJsonDocument doc = QJsonDocument::fromJson(stringsJson.toUtf8());
        if (doc.isArray()) {
            for (const QJsonValue& v : doc.array()) {
                QString s = v.toObject().value("string").toString();
                if (!s.isEmpty() && s.length() >= 4) r.allStrings.append(s);
            }
            piecesParsed++;
        }
    }

    // 6. Functions JSON - aflj returns array of {name, offset, size, nbbs, ...}
    {
        QJsonDocument doc = QJsonDocument::fromJson(functionsJson.toUtf8());
        if (doc.isArray()) {
            QJsonArray funcs = doc.array();
            int count = 0;
            for (const QJsonValue& v : funcs) {
                if (count++ >= m_maxFunctions) break;
                QJsonObject fo = v.toObject();
                DecompiledFunction df;
                df.name           = fo.value("name").toString();
                df.address        = (quint64)fo.value("offset").toDouble();
                df.size           = (qint64)fo.value("size").toDouble();
                df.complexity     = fo.value("nbbs").toInt();
                df.isEntryPoint   = (df.name == "main" || df.name == "entry0");
                df.isImported     = df.name.startsWith("sym.imp.") || df.name.startsWith("imp.");
                df.isExported     = (fo.value("type").toString() == "sym");

                for (const QJsonValue& cv : fo.value("callrefs").toArray()) {
                    QString cn = cv.toObject().value("name").toString();
                    if (!cn.isEmpty()) df.callees.append(cn);
                }

                // Tag suspicious callees (same logic as parseJSONOutput)
                static const QStringList kSuspiciousAPIs = {
                    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                    "SetWindowsHookEx", "GetAsyncKeyState", "URLDownloadToFile",
                    "WinExec", "ShellExecute", "CreateProcess", "LoadLibrary",
                    "GetProcAddress", "VirtualProtect", "NtCreateThreadEx",
                    "RtlCreateUserThread", "QueueUserAPC", "NtAllocateVirtualMemory",
                    "ReadProcessMemory", "OpenProcess", "CryptEncrypt", "CryptGenKey",
                    "InternetOpen", "InternetConnect", "HttpSendRequest",
                    "system", "execve", "execv", "execl", "fork", "ptrace", "mprotect"
                };
                for (const QString& callee : df.callees) {
                    for (const QString& api : kSuspiciousAPIs) {
                        if (callee.contains(api, Qt::CaseInsensitive)) {
                            df.suspiciousAPIs.append(api);
                            break;
                        }
                    }
                }
                r.functions.append(df);
            }
            piecesParsed++;
        }
    }

    // Success if we got at least the function list. A binary with no
    // imports/exports/sections is unusual but possible (statically linked stripped).
    if (!r.functions.isEmpty()) {
        r.success = true;
        r.suspiciousPatterns = scanForSuspiciousPatterns(r);
    } else if (piecesParsed == 0) {
        r.errorMessage = "All rizin invocations returned invalid JSON";
    } else {
        // Partial success — we parsed something but no functions found.
        // This is fine for files like RAW data where there's nothing to analyze.
        r.success = (piecesParsed >= 2);
        if (!r.success) {
            r.errorMessage = QString("Only %1 of 6 rizin invocations returned parseable JSON").arg(piecesParsed);
        }
    }

    return r;
}


QStringList DecompilerEngine::scanForSuspiciousPatterns(const DecompilationResult& r) const
{
    QStringList found;

    int totalSuspApis = 0;
    QSet<QString> uniqApis;
    for (const DecompiledFunction& df : r.functions) {
        for (const QString& api : df.suspiciousAPIs) {
            uniqApis.insert(api);
            totalSuspApis++;
        }
    }
    // COVERAGE: the per-function callrefs above MISS APIs resolved dynamically
    // (GetProcAddress/dlsym by hash), ordinal-only imports, or indirect calls —
    // exactly what evasive malware uses. Cross-reference the IMPORT TABLE and the
    // recovered strings against the dangerous-API set so a sample is flagged when
    // the API is present even if no named call edge was recovered.
    static const QStringList kDangerousApis = {
        "VirtualAllocEx","NtAllocateVirtualMemory","WriteProcessMemory","CreateRemoteThread",
        "RtlCreateUserThread","NtCreateThreadEx","QueueUserAPC","LoadLibrary","GetProcAddress",
        "URLDownloadToFile","InternetOpen","WinExec","ShellExecute","CreateProcess","system",
        "execve","ptrace","mprotect","VirtualProtect","SetWindowsHookEx","CreateProcessHollow"
    };
    auto harvest = [&](const QStringList& names) {
        for (const QString& n : names)
            for (const QString& api : kDangerousApis)
                if (n.contains(api)) { uniqApis.insert(api); ++totalSuspApis; }
    };
    harvest(r.imports);
    harvest(r.allStrings);
    if (uniqApis.size() >= 3) {
        found.append(QString("multi_api_misuse: %1 distinct suspicious APIs called (%2 total calls)")
            .arg(uniqApis.size()).arg(totalSuspApis));
    }

    bool hasVAlloc = uniqApis.contains("VirtualAllocEx") || uniqApis.contains("NtAllocateVirtualMemory");
    bool hasWPM   = uniqApis.contains("WriteProcessMemory");
    bool hasCRT   = uniqApis.contains("CreateRemoteThread") || uniqApis.contains("RtlCreateUserThread")
                  || uniqApis.contains("NtCreateThreadEx") || uniqApis.contains("QueueUserAPC");
    if (hasVAlloc && hasWPM && hasCRT) {
        found.append("classic_process_injection: VirtualAllocEx + WriteProcessMemory + CreateRemoteThread pattern");
    }

    bool hasLoadLib = uniqApis.contains("LoadLibrary");
    bool hasGetProc = uniqApis.contains("GetProcAddress");
    if (hasLoadLib && hasGetProc) {
        found.append("dynamic_resolution: LoadLibrary + GetProcAddress pattern (anti-static-analysis)");
    }

    bool hasURL    = uniqApis.contains("URLDownloadToFile") || uniqApis.contains("InternetOpen");
    bool hasExec   = uniqApis.contains("WinExec") || uniqApis.contains("ShellExecute")
                   || uniqApis.contains("CreateProcess") || uniqApis.contains("system")
                   || uniqApis.contains("execve");
    if (hasURL && hasExec) {
        found.append("downloader_dropper: download + execute pattern");
    }

    bool hasCrypt = uniqApis.contains("CryptEncrypt") || uniqApis.contains("CryptGenKey");
    if (hasCrypt) {
        found.append("crypto_usage: cryptographic APIs (potential ransomware or C2 traffic encryption)");
    }

    bool hasPtrace  = uniqApis.contains("ptrace");
    if (hasPtrace) {
        found.append("debugger_or_anti_debug: ptrace usage");
    }

    bool hasMProtect = uniqApis.contains("VirtualProtect") || uniqApis.contains("mprotect");
    if (hasMProtect) {
        found.append("memory_protection_change: writable→executable memory transitions");
    }

    // Count "junk" (suspiciously small) functions, but EXCLUDE PLT stubs.
    // PLT entries (sym.imp.*) are always ~6 bytes by ELF design — a tiny
    // jump-to-resolver stub. Counting them as "obfuscation" produces false
    // positives on every stock Linux binary.
    int realFuncs = 0;
    int junkFuncs = 0;
    for (const DecompiledFunction& df : r.functions) {
        if (df.isImported || df.name.startsWith("sym.imp.") || df.name.startsWith("imp."))
            continue;  // skip PLT stubs
        realFuncs++;
        if (df.size > 0 && df.size < 16) junkFuncs++;
    }
    if (realFuncs > 20 && junkFuncs > realFuncs / 3) {
        found.append(QString("possible_obfuscation: %1 of %2 non-stub functions are unusually small (<16 bytes)")
            .arg(junkFuncs).arg(realFuncs));
    }

    // Capability-combination rules (shared CapabilityRules.h): imports/exports that
    // only co-occur in malware (process injection, hollowing, downloader+exec,
    // keylogger, ransomware, reverse shell, …). Each needs several specific APIs
    // together, so a clean binary using one in isolation is not flagged. Also feed
    // recovered strings so dynamically-resolved API names still count.
    for (const CapabilityFinding& c : detectCapabilityCombos(r.imports + r.allStrings, r.exports)) {
        if (!c.apis.isEmpty())
            found.append(QString("capability_%1 [%2]: %3")
                .arg(c.id, c.mitre, c.apis.join(" + ")));
    }

    return found;
}


DecompilationResult DecompilerEngine::decompileFile(const QString& filePath)
{
    DecompilationResult r;
    r.filePath = filePath;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    r.decompiledAt = QDateTime::currentDateTimeUtc();

    if (!m_running) {
        r.errorMessage = "DecompilerEngine not running";
        emit decompilationFailed(filePath, r.errorMessage);
        return r;
    }

    QFileInfo fi(filePath);
    if (!fi.exists()) {
        r.errorMessage = "File does not exist: " + filePath;
        emit decompilationFailed(filePath, r.errorMessage);
        return r;
    }
    r.fileSize = fi.size();
    r.sha256   = sha256OfFile(filePath);

    // Cache check first
    if (loadFromCache(r.sha256, r)) {
        QMutexLocker lk(&m_mutex);
        m_cacheHits++;
        lk.unlock();
        emit logMessage("INFO",
            QString("[Decompiler] Cache hit for %1 (sha256=%2)")
                .arg(fi.fileName()).arg(r.sha256.left(16)));
        emit decompilationComplete(r);
        return r;
    }

    if (!m_rizinAvailable) {
        r.errorMessage = "rizin not available (install with: sudo apt install rizin rz-ghidra)";
        emit decompilationFailed(filePath, r.errorMessage);
        QMutexLocker lk(&m_mutex);
        m_failures++;
        return r;
    }

    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    // BUG #17 fix — Call rizin multiple times, one per data type, instead of
    // trying to build one big JSON by stringing commands together with echo
    // statements. The original combined-script approach produced malformed
    // JSON because aaa prints progress messages, j-commands have their own
    // newlines/whitespace, and the result was never parseable.
    //
    // New approach: each rizin invocation runs ONE command and produces
    // ONE well-formed JSON document. We combine them in C++.
    //
    // Cost: ~5 rizin invocations × ~100-200ms = ~1-2 sec per file.
    // Cache hides this on repeat samples.

    auto runOne = [&](const QString& script) -> QString {
        bool ok = false;
        QString out = runRizinCommand(filePath, script, &ok);
        if (!ok) return QString();
        return out;
    };

    // 1. Header / binary info (cheap - no analysis needed)
    QString infoJson = runOne("iIj");
    // 2. Imports (binary header, no analysis needed)
    QString importsJson = runOne("iij");
    // 3. Exports
    QString exportsJson = runOne("iEj");
    // 4. Sections
    QString sectionsJson = runOne("iSj");
    // 5. Strings (z = binary strings)
    QString stringsJson = runOne("izj");
    // 6. Function list (needs analysis - prefix with aaa)
    QString functionsJson = runOne("aaa; aflj");

    // Now parse each piece independently into one DecompilationResult
    r = parseFromMultipleSources(filePath, infoJson, importsJson,
                                  exportsJson, sectionsJson,
                                  stringsJson, functionsJson);
    if (!r.success && r.errorMessage.isEmpty()) {
        r.errorMessage = "Could not parse rizin output (all invocations may have failed)";
    }
    r.decompileTimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;

    // Pull pseudo-code for the entry-point function via rz-ghidra (pdgj)
    if (r.success && m_ghidraPluginAvailable && !r.functions.isEmpty()) {
        // SECURITY: seek by ADDRESS, never by name. Function names come from the
        // HOSTILE binary's symbol table; interpolating one into the rizin `-c`
        // script (which splits on ';' and honours '!'/'#!pipe') is arbitrary
        // command execution. A symbol named e.g. "x;!sh -c evil" would run a shell.
        const DecompiledFunction* entry = nullptr;
        for (const DecompiledFunction& df : r.functions)
            if (df.isEntryPoint) { entry = &df; break; }
        if (!entry) entry = &r.functions.first();

        if (entry && entry->address != 0) {
            const quint64 addr = entry->address;
            QString pseudoScript = QString("aaa; s 0x%1; pdgj").arg(addr, 0, 16);
            bool ok2 = false;
            QString pseudoJson = runRizinCommand(filePath, pseudoScript, &ok2);
            if (ok2) {
                QJsonDocument doc = QJsonDocument::fromJson(pseudoJson.toUtf8());
                if (doc.isObject()) {
                    QString code = doc.object().value("code").toString();
                    if (!code.isEmpty()) {
                        r.entryPointPseudoCode = code;
                        for (DecompiledFunction& df : r.functions) {
                            if (df.address == addr) { df.pseudoCode = code; break; }
                        }
                    }
                }
            }
        }
    }

    saveToCache(r);

    {
        QMutexLocker lk(&m_mutex);
        m_totalDecompiled++;
        m_cacheMisses++;
        m_totalTimeMs += r.decompileTimeMs;
        if (!r.suspiciousPatterns.isEmpty()) m_suspiciousFound += r.suspiciousPatterns.size();
    }

    if (m_timeline && r.success) {
        QHash<QString, QString> meta;
        meta["sha256"]       = r.sha256;
        meta["arch"]         = r.architecture;
        meta["format"]       = r.fileFormat;
        meta["functions"]    = QString::number(r.functions.size());
        meta["susp_patterns"] = QString::number(r.suspiciousPatterns.size());
        m_timeline->recordEvent("DecompilerEngine", "binary_decompiled",
            r.suspiciousPatterns.isEmpty() ? "INFO" : "MEDIUM",
            "system", fi.fileName(),
            QString("Decompiled %1 functions in %2ms (%3 suspicious patterns)")
                .arg(r.functions.size()).arg(r.decompileTimeMs).arg(r.suspiciousPatterns.size()),
            meta);
    }

    for (const QString& pat : r.suspiciousPatterns) {
        emit suspiciousPatternFound(filePath, pat);
    }

    emit logMessage("INFO",
        QString("[Decompiler] %1 functions=%2 time=%3ms suspicious=%4")
            .arg(fi.fileName()).arg(r.functions.size())
            .arg(r.decompileTimeMs).arg(r.suspiciousPatterns.size()));
    emit decompilationComplete(r);
    return r;
}


DecompilationResult DecompilerEngine::decompileFunction(const QString& filePath, quint64 address)
{
    DecompilationResult r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    r.filePath = filePath;
    r.decompiledAt = QDateTime::currentDateTimeUtc();
    if (!m_running || !m_rizinAvailable || !m_ghidraPluginAvailable) {
        r.errorMessage = "DecompilerEngine or rz-ghidra not available";
        return r;
    }
    QString script = QString("aaa; s 0x%1; pdgj").arg(address, 0, 16);
    bool ok = false;
    QString out = runRizinCommand(filePath, script, &ok);
    if (!ok) {
        r.errorMessage = out;
        return r;
    }
    QJsonDocument doc = QJsonDocument::fromJson(out.toUtf8());
    if (!doc.isObject()) {
        r.errorMessage = "Failed to parse decompile output";
        return r;
    }
    DecompiledFunction df;
    df.address = address;
    df.pseudoCode = doc.object().value("code").toString();
    r.functions.append(df);
    r.success = !df.pseudoCode.isEmpty();
    return r;
}


QString DecompilerEngine::pseudoCodeFor(const QString& filePath, const QString& functionName)
{
    if (!m_running || !m_rizinAvailable || !m_ghidraPluginAvailable) return QString();
    // SECURITY: the name is interpolated into a rizin `-c` script — reject anything
    // that isn't a plain symbol/offset token so a hostile binary's crafted symbol
    // name (containing ';', '!', '#', backtick, quotes, whitespace…) can't inject
    // rizin/shell commands. Allowlist matches rizin symbol + 0x-offset forms only.
    static const QRegularExpression kSafeName(QStringLiteral("^[A-Za-z0-9_.@$]{1,256}$"));
    if (!kSafeName.match(functionName).hasMatch()) return QString();
    QString script = QString("aaa; s %1; pdgj").arg(functionName);
    bool ok = false;
    QString out = runRizinCommand(filePath, script, &ok);
    if (!ok) return QString();
    QJsonDocument doc = QJsonDocument::fromJson(out.toUtf8());
    if (!doc.isObject()) return QString();
    return doc.object().value("code").toString();
}


QStringList DecompilerEngine::enumerateFunctions(const QString& filePath)
{
    QStringList out;
    if (!m_running || !m_rizinAvailable) return out;
    bool ok = false;
    QString rizOut = runRizinCommand(filePath, "aaa; aflqj", &ok);
    if (!ok) return out;
    QJsonDocument doc = QJsonDocument::fromJson(rizOut.toUtf8());
    if (!doc.isArray()) return out;
    for (const QJsonValue& v : doc.array()) {
        QString name = v.toString();
        if (name.isEmpty()) name = v.toObject().value("name").toString();
        if (!name.isEmpty()) out.append(name);
    }
    return out;
}


QStringList DecompilerEngine::extractAPIs(const QString& filePath)
{
    QStringList out;
    if (!m_running || !m_rizinAvailable) return out;
    bool ok = false;
    QString rizOut = runRizinCommand(filePath, "iij", &ok);
    if (!ok) return out;
    QJsonDocument doc = QJsonDocument::fromJson(rizOut.toUtf8());
    if (!doc.isArray()) return out;
    for (const QJsonValue& v : doc.array()) {
        QString n = v.toObject().value("name").toString();
        if (!n.isEmpty()) out.append(n);
    }
    return out;
}


QStringList DecompilerEngine::extractAllStrings(const QString& filePath)
{
    QStringList out;
    if (!m_running || !m_rizinAvailable) return out;
    bool ok = false;
    QString rizOut = runRizinCommand(filePath, "izj", &ok);
    if (!ok) return out;
    QJsonDocument doc = QJsonDocument::fromJson(rizOut.toUtf8());
    if (!doc.isArray()) return out;
    for (const QJsonValue& v : doc.array()) {
        QString s = v.toObject().value("string").toString();
        if (!s.isEmpty() && s.length() >= 4) out.append(s);
    }
    return out;
}


QString DecompilerEngine::promptReadyContext(const DecompilationResult& r, int maxBytes) const
{
    QString out;
    out += QString("=== Binary Decompilation Context ===\n");
    out += QString("File: %1\nSHA256: %2\nArch: %3 Format: %4 Size: %5 bytes\n\n")
        .arg(QFileInfo(r.filePath).fileName())
        .arg(r.sha256.left(16))
        .arg(r.architecture).arg(r.fileFormat).arg(r.fileSize);

    out += QString("=== Imports (%1) ===\n").arg(r.imports.size());
    out += r.imports.mid(0, 30).join(", ") + "\n\n";

    if (!r.suspiciousPatterns.isEmpty()) {
        out += "=== Suspicious patterns detected ===\n";
        for (const QString& p : r.suspiciousPatterns) out += "  - " + p + "\n";
        out += "\n";
    }

    if (!r.entryPointPseudoCode.isEmpty()) {
        out += "=== Entry point pseudo-code (rz-ghidra) ===\n";
        out += r.entryPointPseudoCode;
        out += "\n\n";
    }

    out += QString("=== Functions with suspicious APIs (top 5) ===\n");
    int shown = 0;
    for (const DecompiledFunction& df : r.functions) {
        if (df.suspiciousAPIs.isEmpty()) continue;
        out += QString("  %1 @ 0x%2 (%3 bytes, complexity=%4)\n")
            .arg(df.name).arg(df.address, 0, 16).arg(df.size).arg(df.complexity);
        out += QString("    calls: %1\n").arg(df.suspiciousAPIs.join(", "));
        if (++shown >= 5) break;
    }

    if (!r.allStrings.isEmpty()) {
        out += QString("\n=== Top strings (%1 total, showing first 15) ===\n").arg(r.allStrings.size());
        for (int i = 0; i < qMin(15, r.allStrings.size()); ++i) {
            out += "  " + r.allStrings[i] + "\n";
        }
    }

    if (out.size() > maxBytes) {
        out = out.left(maxBytes - 30) + "\n... [truncated for prompt length]\n";
    }
    return out;
}


void DecompilerEngine::start()
{
    if (m_running) return;
    m_running = true;
    QDir().mkpath(m_cachePath);

    m_rizinAvailable = probeRizin();
    if (m_rizinAvailable) {
        m_ghidraPluginAvailable = probeGhidraPlugin();
    }

    emit logMessage("INFO",
        QString("[Decompiler] Started — rizin=%1 rz-ghidra=%2 cache_path=%3 cache_enabled=%4 timeout=%5s")
            .arg(m_rizinAvailable ? "available" : "MISSING")
            .arg(m_ghidraPluginAvailable ? "available" : "MISSING")
            .arg(m_cachePath)
            .arg(m_cacheEnabled ? "yes" : "no")
            .arg(m_timeoutSec));
    if (!m_rizinAvailable) {
        emit logMessage("WARN",
            "[Decompiler] rizin not found. Install with: sudo apt install rizin rz-ghidra");
    } else if (!m_ghidraPluginAvailable) {
        emit logMessage("WARN",
            "[Decompiler] rz-ghidra plugin not found. Decompilation will fall back to disasm only. "
            "Install with: sudo apt install rz-ghidra");
    }
}


void DecompilerEngine::stop()
{
    if (!m_running) return;
    m_running = false;
}


QVariantMap DecompilerEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["rizin_available"]         = m_rizinAvailable;
    m["ghidra_plugin_available"] = m_ghidraPluginAvailable;
    m["cache_enabled"]           = m_cacheEnabled;
    m["cache_path"]              = m_cachePath;
    m["total_decompiled"]        = (qulonglong)m_totalDecompiled;
    m["cache_hits"]              = (qulonglong)m_cacheHits;
    m["cache_misses"]            = (qulonglong)m_cacheMisses;
    m["failures"]                = (qulonglong)m_failures;
    m["suspicious_patterns_found"] = (qulonglong)m_suspiciousFound;
    m["total_time_ms"]           = (qulonglong)m_totalTimeMs;
    if (m_totalDecompiled > 0) {
        m["avg_time_ms"] = (double)m_totalTimeMs / m_totalDecompiled;
    }
    m["timeout_sec"]             = m_timeoutSec;
    m["max_functions"]           = m_maxFunctions;
    return m;
}
