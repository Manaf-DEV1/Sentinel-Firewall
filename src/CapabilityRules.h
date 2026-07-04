// ============================================================================
//  SentinelFirewall — capability-combination rules
//
//  Imports/exports tell you what a program CAN do. Any single API (open a socket,
//  spawn a process, allocate memory) is used by countless clean programs — so
//  flagging one is noise. Malware is given away by COMBINATIONS that have no
//  benign reason to co-occur (allocate-in-another-process + write-to-it + run-a-
//  thread-in-it = process injection). Every rule here requires multiple high-
//  specificity APIs together, so a clean file using one of them in isolation is
//  NOT flagged; only the malicious combination scores.
//
//  Used by IDAEngine (parsed PE/ELF imports) and DecompilerEngine (recovered
//  imports) so "imports/exports used together" is recognised wherever they're seen.
// ============================================================================
#pragma once

#include <QString>
#include <QStringList>
#include <initializer_list>

struct CapabilityFinding {
    QString     id;       // e.g. "process_injection"
    QString     mitre;    // e.g. "T1055"
    double      score;    // confidence/severity 0..1
    QStringList apis;     // the co-occurring APIs that matched (for the report)
};

// Returns one finding per matched combination. `imports`/`exports` are raw symbol
// names (PE imported functions, ELF symbols, decompiler call targets); matching is
// case-insensitive substring so "VirtualAllocEx" satisfies "virtualalloc".
inline QList<CapabilityFinding> detectCapabilityCombos(const QStringList& imports,
                                                       const QStringList& exports = {})
{
    QStringList low;
    low.reserve(imports.size() + exports.size());
    for (const QString& a : imports) low << a.toLower();
    for (const QString& a : exports) low << a.toLower();

    auto has = [&](const char* needle) -> bool {
        const QString n = QString::fromLatin1(needle).toLower();
        for (const QString& a : low) if (a.contains(n)) return true;
        return false;
    };
    auto hasAny = [&](std::initializer_list<const char*> ns) -> bool {
        for (const char* n : ns) if (has(n)) return true;
        return false;
    };

    QList<CapabilityFinding> out;
    auto add = [&](const char* id, const char* mitre, double score,
                   std::initializer_list<const char*> apis) {
        CapabilityFinding f; f.id = id; f.mitre = mitre; f.score = score;
        for (const char* a : apis) if (has(a)) f.apis << a;
        out << f;
    };

    // ── Windows ────────────────────────────────────────────────────────────
    // Classic remote process injection — allocate in a remote process, write to
    // it, run a thread there. Essentially never benign.
    if (hasAny({"virtualallocex", "ntallocatevirtualmemory"}) && has("writeprocessmemory") &&
        hasAny({"createremotethread", "ntcreatethreadex", "queueuserapc",
                "rtlcreateuserthread", "setthreadcontext"}))
        add("process_injection", "T1055", 0.88,
            {"VirtualAllocEx","WriteProcessMemory","CreateRemoteThread","NtCreateThreadEx","QueueUserAPC","SetThreadContext"});

    // Process hollowing — start suspended, unmap, rewrite, resume.
    if (has("createprocess") && hasAny({"ntunmapviewofsection","zwunmapviewofsection"}) &&
        has("writeprocessmemory") && hasAny({"setthreadcontext","resumethread"}))
        add("process_hollowing", "T1055.012", 0.90,
            {"CreateProcess","NtUnmapViewOfSection","WriteProcessMemory","SetThreadContext","ResumeThread"});

    // Dynamic API resolution + RWX memory — packer/loader evasion. Lower score:
    // some legit loaders do this, so it needs the memory-protection API too.
    if (has("loadlibrary") && has("getprocaddress") && hasAny({"virtualprotect","virtualalloc"}))
        add("dynamic_api_resolution", "T1027", 0.50,
            {"LoadLibrary","GetProcAddress","VirtualProtect","VirtualAlloc"});

    // Downloader / dropper — fetch from the network, then execute.
    // Specific exec APIs only — NOT a bare "system" substring (that would false-
    // match GetSystemTime/GetSystemInfo, which clean network apps import too).
    if (hasAny({"urldownloadtofile","internetopenurl","winhttpopenrequest","httpsendrequest",
                "internetreadfile","winhttpsendrequest","internetconnect"}) &&
        hasAny({"winexec","shellexecute","createprocessa","createprocessw","createprocessinternal"}))
        add("downloader_dropper", "T1105", 0.80,
            {"URLDownloadToFile","InternetOpenUrl","WinHttpSendRequest","WinExec","ShellExecute","CreateProcess"});

    // Keylogging — capture keys + the focused window/title.
    if (hasAny({"setwindowshookex","getasynckeystate","getrawinputdata","getkeyboardstate"}) &&
        hasAny({"getforegroundwindow","getwindowtext","getkeynametext"}))
        add("keylogger", "T1056.001", 0.78,
            {"SetWindowsHookEx","GetAsyncKeyState","GetForegroundWindow","GetWindowText"});

    // Anti-debug — contributes, low on its own (some clean software self-checks).
    if (has("isdebuggerpresent") &&
        hasAny({"checkremotedebuggerpresent","ntqueryinformationprocess","outputdebugstring"}))
        add("anti_debug", "T1622", 0.45,
            {"IsDebuggerPresent","CheckRemoteDebuggerPresent","NtQueryInformationProcess"});

    // Credential access — DPAPI/LSASS/SAM. These APIs are strong even alone.
    if (hasAny({"cryptunprotectdata","lsaretrieveprivatedata","minidumpwritedump",
                "samiconnect","lsaopenpolicy"}))
        add("credential_access", "T1003", 0.72,
            {"CryptUnprotectData","MiniDumpWriteDump","LsaRetrievePrivateData","SamIConnect"});

    // Token / privilege manipulation.
    if (has("adjusttokenprivileges") && has("openprocesstoken") && has("lookupprivilegevalue"))
        add("token_privilege_manipulation", "T1134", 0.60,
            {"AdjustTokenPrivileges","OpenProcessToken","LookupPrivilegeValue"});

    // Ransomware shape — enumerate files + crypto + overwrite/rename.
    if (hasAny({"cryptencrypt","bcryptencrypt","cryptgenkey","cryptacquirecontext"}) &&
        hasAny({"findfirstfile","findnextfile"}) && hasAny({"writefile","movefileex","createfile"}))
        add("ransomware_crypto", "T1486", 0.72,
            {"CryptEncrypt","FindFirstFile","WriteFile","MoveFileEx"});

    // ── Linux / ELF ────────────────────────────────────────────────────────
    // Reverse shell — socket + redirect stdio + exec a shell.
    if (has("socket") && hasAny({"connect"}) && hasAny({"dup2","dup3"}) &&
        hasAny({"execve","execvp","/bin/sh","system"}))
        add("linux_reverse_shell", "T1059.004", 0.82,
            {"socket","connect","dup2","execve"});

    // ptrace-based injection / anti-debug combined with code exec.
    if (has("ptrace") && hasAny({"process_vm_writev","mprotect","mmap"}) &&
        hasAny({"execve","fork","clone"}))
        add("linux_process_injection", "T1055.008", 0.68,
            {"ptrace","process_vm_writev","mprotect","execve"});

    // Dynamic symbol resolution + RWX — packed/obfuscated ELF. Lower score.
    if (has("dlopen") && has("dlsym") && hasAny({"mprotect","mmap"}))
        add("linux_dynamic_resolution", "T1027", 0.45,
            {"dlopen","dlsym","mprotect"});

    return out;
}

// Convenience: the single strongest combination score (0 if none), for engines
// that fold capabilities into one suspicion number.
inline double capabilityComboScore(const QList<CapabilityFinding>& f) {
    double m = 0.0;
    for (const CapabilityFinding& c : f) if (c.score > m) m = c.score;
    return m;
}
