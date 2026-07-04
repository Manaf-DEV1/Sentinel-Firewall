// ============================================================================
//  SentinelFirewall v9.17
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  DecompilerEngine - wraps rizin + rz-ghidra (the NSA Ghidra decompiler
//  ported to a C++ library) via subprocess. Produces real pseudo-C
//  decompilation output that AICodeContextAnalyzer can consume.
//
//  Why rizin instead of full Ghidra:
//    - Ghidra is 1+ GB JVM application; takes 10-60s per binary
//    - rizin+rz-ghidra is ~25 MB, takes 1-5s per binary
//    - The rz-ghidra plugin uses the same decompiler engine internally
//      (Ghidra's decompiler is written in C++ and is portable)
//    - Available as a Kali package: sudo apt install rizin rz-ghidra
// ============================================================================
#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>
#include <QProcess>

class FirewallEngine;
class ForensicTimeline;
class IDAEngine;
class PythonBridge;

struct DecompiledFunction {
    QString name;
    quint64 address = 0;
    qint64  size = 0;
    QString pseudoCode;
    QStringList callees;
    QStringList suspiciousAPIs;
    int    complexity = 0;
    bool   isEntryPoint = false;
    bool   isImported = false;
    bool   isExported = false;
};

struct DecompilationResult {
    QString id;
    QString filePath;
    QString sha256;
    QString architecture;
    QString fileFormat;
    qint64  fileSize = 0;
    QList<DecompiledFunction> functions;
    QStringList allStrings;
    QStringList imports;
    QStringList exports;
    QStringList sections;
    QStringList suspiciousPatterns;
    QString    entryPointPseudoCode;
    bool       success = false;
    QString    errorMessage;
    qint64     decompileTimeMs = 0;
    QDateTime  decompiledAt;
};

class DecompilerEngine : public QObject {
    Q_OBJECT
public:
    explicit DecompilerEngine(QObject* parent = nullptr);
    ~DecompilerEngine();

    void setFirewallEngine(FirewallEngine* fw);
    void setForensicTimeline(ForensicTimeline* t);
    void setIDAEngine(IDAEngine* ida);
    void setRizinBinary(const QString& path);
    void setTimeoutSec(int sec);
    void setMaxFunctions(int n);
    void setCachePath(const QString& path);
    void setCacheEnabled(bool on);

    void start();
    void stop();
    bool isRunning() const;
    bool isRizinAvailable() const;
    bool isGhidraPluginAvailable() const;

    DecompilationResult decompileFile(const QString& filePath);
    DecompilationResult decompileFunction(const QString& filePath, quint64 address);
    QString             pseudoCodeFor(const QString& filePath, const QString& functionName);
    QStringList         enumerateFunctions(const QString& filePath);
    QStringList         extractAPIs(const QString& filePath);
    QStringList         extractAllStrings(const QString& filePath);

    QString             promptReadyContext(const DecompilationResult& r, int maxBytes = 8000) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void decompilationComplete(const DecompilationResult& r);
    void decompilationFailed(const QString& filePath, const QString& reason);
    void suspiciousPatternFound(const QString& filePath, const QString& pattern);

private:
    bool   probeRizin();
    bool   probeGhidraPlugin();
    QString runRizinCommand(const QString& filePath, const QString& script, bool* ok = nullptr);
    DecompilationResult parseJSONOutput(const QString& filePath, const QString& jsonOutput);
    DecompilationResult parseFromMultipleSources(const QString& filePath,
                                                  const QString& infoJson,
                                                  const QString& importsJson,
                                                  const QString& exportsJson,
                                                  const QString& sectionsJson,
                                                  const QString& stringsJson,
                                                  const QString& functionsJson);
    QString sha256OfFile(const QString& path) const;
    QString cachePathFor(const QString& sha256) const;
    bool    loadFromCache(const QString& sha256, DecompilationResult& out);
    bool    saveToCache(const DecompilationResult& r);
    QStringList scanForSuspiciousPatterns(const DecompilationResult& r) const;

    bool   m_running = false;
    bool   m_rizinAvailable = false;
    bool   m_ghidraPluginAvailable = false;
    bool   m_cacheEnabled = true;
    QString m_rizinPath = "rizin";
    QString m_cachePath = "/var/lib/sentinel/decompile_cache";
    int     m_timeoutSec = 60;
    int     m_maxFunctions = 200;

    FirewallEngine*    m_fw = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    IDAEngine*         m_ida = nullptr;

    mutable QMutex m_mutex;
    qint64 m_totalDecompiled = 0;
    qint64 m_cacheHits = 0;
    qint64 m_cacheMisses = 0;
    qint64 m_failures = 0;
    qint64 m_totalTimeMs = 0;
    qint64 m_suspiciousFound = 0;
};
