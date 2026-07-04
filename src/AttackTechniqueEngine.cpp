#include "AttackTechniqueEngine.h"

#include <QDateTime>
#include <initializer_list>
#include <cmath>

// ──────────────────────────── construction ────────────────────────────
AttackTechniqueEngine::AttackTechniqueEngine(QObject* parent) : QObject(parent)
{
    // techniqueDetected() crosses from the API thread (where telemetry is parsed)
    // to FirewallEngine on the main thread, so AttackDetection must be a metatype.
    qRegisterMetaType<AttackDetection>("AttackDetection");
    loadRules();
}

void AttackTechniqueEngine::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO", QString("[ATT&CK] technique engine started — %1 rules across the "
                                    "MITRE ATT&CK matrix").arg(m_rules.size()));
}

void AttackTechniqueEngine::stop()
{
    m_running = false;
    emit logMessage("INFO", "[ATT&CK] technique engine stopped");
}

// ──────────────────────────── ruleset ────────────────────────────
// The built-in behavioural ruleset, each entry mapped to a MITRE ATT&CK
// technique id. Conservative by design: most rules require a specific
// command-line combination or a known offensive-tool signature so a clean
// endpoint produces no detections. Scores accumulate per device + per tactic.
void AttackTechniqueEngine::loadRules()
{
    // Core builder: process-name / command-line / parent matchers.
    auto add = [&](const char* id, const char* tech, const char* tactic, const char* name,
                   double score, const char* resp,
                   std::initializer_list<const char*> procAny,
                   std::initializer_list<const char*> cmdAll,
                   std::initializer_list<const char*> cmdAny,
                   std::initializer_list<const char*> parentAny = {},
                   std::initializer_list<const char*> notAny = {}) {
        AttackRule r;
        r.id = id; r.technique = tech; r.tactic = tactic; r.name = name;
        r.score = score; r.response = resp;
        for (auto s : procAny)   r.procAny   << QString::fromLatin1(s);
        for (auto s : cmdAll)    r.cmdAll    << QString::fromLatin1(s);
        for (auto s : cmdAny)    r.cmdAny    << QString::fromLatin1(s);
        for (auto s : parentAny) r.parentAny << QString::fromLatin1(s);
        for (auto s : notAny)    r.notAny    << QString::fromLatin1(s);
        m_rules << r;
    };

    // ===================== EXECUTION (TA0002) =====================
    add("exec_ps_encoded","T1059.001","Execution","PowerShell encoded/hidden command",0.7,"alert",
        {"powershell","pwsh"}, {}, {"-enc","-encodedcommand","-e ","frombase64string","-nop -w hidden","-windowstyle hidden","-ep bypass","-executionpolicy bypass"});
    add("exec_ps_download","T1059.001","Execution","PowerShell in-memory download-exec",0.85,"kill",
        {"powershell","pwsh"}, {}, {"downloadstring","downloadfile","iex(","invoke-expression","net.webclient","invoke-webrequest -uri","start-bitstransfer"});
    add("exec_cmd_chain","T1059.003","Execution","cmd.exe download/exec chain",0.6,"alert",
        {"cmd.exe","cmd "}, {}, {"& curl","&& certutil","|cmd","for /f","start /b"});
    add("exec_wscript","T1059.005","Execution","WScript/CScript script execution",0.55,"alert",
        {"wscript","cscript","mshta"}, {}, {".vbs",".js",".jse",".wsf","javascript:","vbscript:"});
    add("exec_unix_revshell","T1059.004","Execution","Unix reverse shell",0.9,"kill",
        {"bash","sh"," sh ","zsh"}, {}, {"/dev/tcp/","/dev/udp/","-i >& ","0>&1","bash -i"});
    add("exec_curl_to_shell","T1059.004","Execution","curl piped directly to a shell",0.85,"kill",
        {}, {"curl"}, {"|sh","| sh","|bash","| bash","| python","|python"});
    add("exec_wget_to_shell","T1059.004","Execution","wget piped directly to a shell",0.85,"kill",
        {}, {"wget"}, {"|sh","| sh","|bash","| bash","| python","|python"});
    add("exec_wmic_create","T1047","Execution","WMI process creation",0.7,"alert",
        {"wmic"}, {"process","call","create"}, {});
    add("exec_office_spawn","T1204.002","Execution","Office app spawned a shell",0.8,"kill",
        {"powershell","cmd.exe","wscript","cscript","mshta","regsvr32"}, {}, {},
        {"winword","excel","powerpnt","outlook","mspub","onenote"});
    add("exec_service_create","T1569.002","Execution","Service-based execution",0.6,"alert",
        {"sc.exe","sc "}, {"create"}, {"binpath"});
    add("exec_schtasks","T1053.005","Execution/Persistence","Scheduled task created",0.6,"alert",
        {"schtasks"}, {"/create"}, {});
    add("exec_at","T1053.002","Execution/Persistence","AT job scheduled",0.55,"alert",
        {"at.exe","at "}, {}, {});
    add("exec_cron","T1053.003","Execution/Persistence","Cron job modification",0.5,"alert",
        {"crontab"}, {}, {"-e","/etc/cron","/var/spool/cron"});

    // ===================== PERSISTENCE (TA0003) =====================
    add("persist_runkey","T1547.001","Persistence","Registry Run-key autostart",0.7,"alert",
        {"reg.exe","reg ","new-itemproperty","set-itemproperty"}, {}, {"\\currentversion\\run","\\runonce"});
    add("persist_winservice","T1543.003","Persistence","New Windows service",0.6,"alert",
        {"sc.exe","sc ","new-service"}, {"create"}, {});
    add("persist_systemd","T1543.002","Persistence","systemd service install",0.55,"alert",
        {}, {}, {"/etc/systemd/system/","systemctl enable","/lib/systemd/system/"});
    add("persist_wmi_sub","T1546.003","Persistence","WMI event subscription persistence",0.8,"kill",
        {}, {}, {"__eventfilter","commandlineeventconsumer","__filtertoconsumerbinding","eventconsumer"});
    add("persist_webshell","T1505.003","Persistence","Web server spawned a shell (web shell)",0.9,"isolate",
        {"cmd.exe","powershell","bash","sh","whoami","wscript"}, {}, {},
        {"w3wp","httpd","nginx","apache2","tomcat","php-fpm","java"});
    add("persist_account_add","T1136.001","Persistence","Local account created",0.65,"alert",
        {"net.exe","net ","useradd","adduser","new-localuser"}, {}, {"user /add","localuser"});
    add("persist_admin_add","T1098","Persistence","Account added to admin group",0.8,"kill",
        {"net.exe","net ","usermod"}, {}, {"localgroup administrators","/add","-ag sudo","group adm"});
    add("persist_startup_folder","T1547.001","Persistence","Startup-folder drop",0.55,"alert",
        {}, {}, {"\\start menu\\programs\\startup",".bashrc",".bash_profile","/etc/rc.local",".profile"});
    add("persist_ifeo","T1546.012","Persistence","Image File Execution Options hijack",0.85,"kill",
        {}, {"image file execution options"}, {"debugger"});
    add("persist_appinit","T1546.010","Persistence","AppInit_DLLs persistence",0.8,"kill",
        {}, {}, {"appinit_dlls"});

    // ===================== PRIVILEGE ESCALATION (TA0004) =====================
    add("privesc_uac_bypass","T1548.002","Privilege Escalation","UAC bypass via auto-elevate binary",0.85,"kill",
        {"fodhelper","eventvwr","computerdefaults","sdclt","slui","wsreset"}, {}, {});
    add("privesc_sudo_edit","T1548.003","Privilege Escalation","Sudoers / sudo abuse",0.6,"alert",
        {}, {}, {"/etc/sudoers","visudo","sudo -l","nopasswd:"});
    add("privesc_token","T1134","Privilege Escalation","Access-token manipulation tool",0.8,"kill",
        {"incognito","printspoofer","juicypotato","roguepotato","getsystem","sweetpotato"}, {}, {});
    add("privesc_setuid_hunt","T1548.001","Privilege Escalation","SUID/GTFOBins enumeration",0.45,"log",
        {}, {"find"}, {"-perm -4000","-perm -u=s"});

    // ===================== DEFENSE EVASION (TA0005) =====================
    add("evade_clear_evtlog","T1070.001","Defense Evasion","Windows event logs cleared",0.85,"kill",
        {"wevtutil","clear-eventlog"}, {}, {"cl ","clear-log"});
    add("evade_clear_history","T1070.003","Defense Evasion","Shell history cleared",0.6,"alert",
        {}, {}, {"history -c","/dev/null > ~/.bash_history","unset hist","rm ~/.bash_history"});
    add("evade_timestomp","T1070.006","Defense Evasion","Timestomping",0.7,"alert",
        {"timestomp","touch -r","touch -t"}, {}, {});
    add("evade_disable_defender","T1562.001","Defense Evasion","Security tooling disabled",0.9,"isolate",
        {}, {}, {"set-mppreference","disablerealtimemonitoring","disableantispyware","add-mppreference -exclusionpath",
                 "sc stop windefend","net stop windefend","stop-service windefend"});
    add("evade_disable_fw","T1562.004","Defense Evasion","Host firewall disabled",0.75,"alert",
        {}, {}, {"netsh advfirewall set allprofiles state off","ufw disable","iptables -f","setenforce 0","systemctl stop firewalld"});
    add("evade_certutil_decode","T1140","Defense Evasion","certutil/base64 deobfuscation",0.7,"alert",
        {"certutil"}, {}, {"-decode","-urlcache","decodehex"});
    add("evade_rundll32","T1218.011","Defense Evasion","rundll32 proxy execution",0.6,"alert",
        {"rundll32"}, {}, {"javascript:","url.dll","shell32.dll,control_rundll","comsvcs.dll","mshtml"});
    add("evade_regsvr32","T1218.010","Defense Evasion","regsvr32 scriptlet (squiblydoo)",0.8,"kill",
        {"regsvr32"}, {}, {"/i:http","scrobj.dll","/s /u /i"});
    add("evade_mshta","T1218.005","Defense Evasion","mshta remote scriptlet",0.8,"kill",
        {"mshta"}, {}, {"http","javascript:","vbscript:",".hta"});
    add("evade_cmstp","T1218.003","Defense Evasion","CMSTP INF execution",0.75,"kill",
        {"cmstp"}, {}, {"/s","/ni"});
    add("evade_msbuild","T1127.001","Defense Evasion","MSBuild inline-task proxy execution",0.75,"kill",
        {"msbuild"}, {}, {".xml",".csproj","inline"});
    add("evade_installutil","T1218","Defense Evasion","InstallUtil proxy execution",0.7,"alert",
        {"installutil","regasm","regsvcs"}, {}, {"/logfile=","/u "});
    add("evade_disable_registry","T1112","Defense Evasion","Defender disabled via registry",0.8,"kill",
        {"reg.exe","reg "}, {"windows defender"}, {"disableantispyware","disablerealtimemonitoring","tamperprotection"});
    add("evade_attrib_hide","T1564.001","Defense Evasion","Hidden file/attribute",0.4,"log",
        {"attrib"}, {}, {"+h","+s"});
    add("evade_bash_b64","T1027","Defense Evasion","base64-decoded shell payload",0.75,"kill",
        {}, {}, {"base64 -d","base64 --decode","echo ","| bash","| sh"});

    // ===================== CREDENTIAL ACCESS (TA0006) =====================
    add("cred_mimikatz","T1003.001","Credential Access","Mimikatz credential theft",0.95,"isolate",
        {"mimikatz","mimilib","invoke-mimikatz"}, {}, {"sekurlsa","lsadump","kerberos::","privilege::debug"});
    add("cred_lsass_procdump","T1003.001","Credential Access","LSASS memory dump",0.95,"isolate",
        {"procdump","procdump64","rundll32","tasklist"}, {}, {"lsass","comsvcs.dll, minidump","-ma lsass"});
    add("cred_lsass_comsvcs","T1003.001","Credential Access","LSASS dump via comsvcs MiniDump",0.95,"isolate",
        {"rundll32"}, {"comsvcs"}, {"minidump"});
    add("cred_sam_dump","T1003.002","Credential Access","SAM/SYSTEM hive dump",0.9,"isolate",
        {"reg.exe","reg ","esentutl"}, {}, {"save hklm\\sam","save hklm\\system","save hklm\\security"});
    add("cred_ntds","T1003.003","Credential Access","NTDS.dit extraction",0.95,"isolate",
        {"ntdsutil","vssadmin"}, {}, {"ntds","create shadow","ifm","ac i ntds"});
    add("cred_dcsync","T1003.006","Credential Access","DCSync replication abuse",0.95,"isolate",
        {"mimikatz","secretsdump"}, {}, {"lsadump::dcsync","/all","domain-secrets"});
    add("cred_secretsdump","T1003","Credential Access","Impacket secretsdump",0.9,"isolate",
        {"secretsdump","secretsdump.py"}, {}, {});
    add("cred_lazagne","T1555","Credential Access","LaZagne credential harvester",0.9,"kill",
        {"lazagne"}, {}, {"all","browsers"});
    add("cred_browser","T1555.003","Credential Access","Browser credential store access",0.7,"alert",
        {}, {}, {"login data","key4.db","logins.json","\\user data\\","cookies.sqlite","webcacheV01"});
    add("cred_files_grep","T1552.001","Credential Access","Searching files for credentials",0.55,"alert",
        {"findstr","grep","select-string"}, {}, {"password","passwd","secret","/si pass","apikey","aws_secret"});
    add("cred_kerberoast","T1558.003","Credential Access","Kerberoasting",0.85,"kill",
        {"rubeus","getuserspns","getuserspns.py"}, {}, {"kerberoast","/spn","invoke-kerberoast"});
    add("cred_asreproast","T1558.004","Credential Access","AS-REP roasting",0.85,"kill",
        {"rubeus","getnpusers","getnpusers.py"}, {}, {"asreproast","-no-preauth"});
    add("cred_brute_tool","T1110","Credential Access","Brute-force / password spray tool",0.8,"isolate",
        {"hydra","medusa","ncrack","crackmapexec","crackmapexec.py","kerbrute"}, {}, {});
    add("cred_unshadow","T1003.008","Credential Access","/etc/shadow access",0.8,"alert",
        {}, {}, {"/etc/shadow","unshadow","cat /etc/shadow","cp /etc/shadow"});

    // ===================== DISCOVERY (TA0007) =====================
    add("disc_sysinfo","T1082","Discovery","System information discovery",0.3,"log",
        {"systeminfo","hostnamectl"}, {}, {});
    add("disc_netconfig","T1016","Discovery","Network configuration discovery",0.3,"log",
        {"ipconfig","route.exe"}, {}, {"/all","print"});
    add("disc_remote_sys","T1018","Discovery","Remote system discovery",0.45,"log",
        {"net.exe","net ","nltest"}, {}, {"view","group \"domain controllers\"","/dclist","dsquery"});
    add("disc_account","T1087.002","Discovery","Domain account discovery",0.5,"alert",
        {"net.exe","net ","dscacheutil","dsquery"}, {}, {"user /domain","group \"domain admins\"","accounts /domain"});
    add("disc_owner","T1033","Discovery","User/owner discovery",0.25,"log",
        {"whoami","quser","query.exe"}, {}, {"/groups","/priv","user"});
    add("disc_netscan","T1046","Discovery","Network service scanning",0.7,"alert",
        {"nmap","masscan","rustscan","netscan","advanced_ip_scanner","crackmapexec"}, {}, {});
    add("disc_sandbox","T1497","Discovery","Sandbox/VM evasion check",0.5,"alert",
        {}, {}, {"vmware","virtualbox","vboxservice","sbiedll","wine_get_unix_file","systeminfo | findstr virtual"});
    add("disc_bloodhound","T1087.002","Discovery","BloodHound/AD enumeration",0.75,"alert",
        {"sharphound","bloodhound","sharphound.ps1"}, {}, {"-collectionmethod","invoke-bloodhound"});

    // ===================== LATERAL MOVEMENT (TA0008) =====================
    add("lat_psexec","T1021.002","Lateral Movement","PsExec / SMB remote exec",0.8,"isolate",
        {"psexec","psexec.py","paexec","smbexec","smbexec.py"}, {}, {"\\admin$","-accepteula","cmd /c"});
    add("lat_wmiexec","T1047","Lateral Movement","WMI remote execution",0.8,"isolate",
        {"wmiexec","wmiexec.py","wmic"}, {}, {"/node:","process call create"});
    add("lat_dcomexec","T1021.003","Lateral Movement","DCOM remote execution",0.8,"isolate",
        {"dcomexec","dcomexec.py"}, {}, {"mmc20","shellwindows"});
    add("lat_winrm","T1021.006","Lateral Movement","WinRM/PSRemoting lateral movement",0.75,"alert",
        {"winrs","evil-winrm"}, {}, {"enter-pssession","invoke-command -computername","new-pssession"});
    add("lat_pth","T1550.002","Lateral Movement","Pass-the-Hash",0.85,"isolate",
        {"crackmapexec","pth-winexe","mimikatz"}, {}, {"-h ","ntlm:","sekurlsa::pth","pass-the-hash"});
    add("lat_tool_transfer","T1570","Lateral Movement","Lateral tool transfer over share",0.6,"alert",
        {"copy","xcopy","robocopy"}, {}, {"\\\\","admin$","c$\\"});

    // ===================== COLLECTION (TA0009) =====================
    add("coll_archive","T1560.001","Collection","Collected data archived for exfil",0.55,"alert",
        {"rar.exe","rar ","7z.exe","7z ","winrar","compress-archive"}, {}, {" a ","-hp","-r ","-p"});
    add("coll_screencap","T1113","Collection","Screen capture tool",0.5,"alert",
        {"screenshot","nircmd savescreenshot","import -window"}, {}, {});
    add("coll_keylog","T1056.001","Collection","Keylogger",0.8,"kill",
        {"keylogger","get-keystrokes","klg"}, {}, {"setwindowshookex","getasynckeystate"});
    add("coll_clipboard","T1115","Collection","Clipboard data collection",0.4,"log",
        {"get-clipboard","xclip","pbpaste"}, {}, {});

    // ===================== COMMAND & CONTROL (TA0011) =====================
    add("c2_known_beacon","T1071.001","Command and Control","Known C2 framework beacon",0.95,"isolate",
        {"beacon","sliver","meterpreter","havoc","mythic","brute_ratel","cobaltstrike","posh"}, {}, {});
    add("c2_certutil_dl","T1105","Command and Control","Ingress tool transfer (certutil)",0.8,"kill",
        {"certutil"}, {}, {"-urlcache","-split -f http","-verifyctl -f http"});
    add("c2_bitsadmin","T1105","Command and Control","Ingress tool transfer (BITS)",0.75,"alert",
        {"bitsadmin","start-bitstransfer"}, {}, {"/transfer","/download","-source http"});
    add("c2_wget_exe","T1105","Command and Control","Downloaded executable payload",0.7,"alert",
        {"wget","curl"}, {}, {".exe",".dll",".sh -o",".ps1","-o /tmp/",".elf"});
    add("c2_tunnel","T1572","Command and Control","Tunneling / port-forward tool",0.85,"isolate",
        {"ngrok","chisel","plink","frpc","gost","iodine","dnscat","socat"}, {}, {"-r ","-l ","-d ","reverse"});
    add("c2_ssh_tunnel","T1090","Command and Control","SSH reverse/dynamic tunnel",0.7,"alert",
        {"ssh","ssh.exe"}, {}, {"-r ","-d ","-l ","-n -t","-o stricthostkey"});

    // ===================== EXFILTRATION (TA0010) =====================
    add("exfil_cloud","T1567.002","Exfiltration","Exfiltration to cloud/web service",0.8,"isolate",
        {"rclone","megacmd","megaput","mega-put"}, {}, {"copy","--config","sync"});
    add("exfil_curl_upload","T1567","Exfiltration","Data upload to paste/transfer site",0.7,"alert",
        {"curl","wget","powershell","pwsh"}, {}, {"pastebin","transfer.sh","file.io","-t put","-d @","uploadfile","anonfiles"});
    add("exfil_dns","T1048.003","Exfiltration","Exfiltration over DNS",0.8,"isolate",
        {"iodine","dnscat","dnsteal","dns2tcp"}, {}, {});

    // ===================== IMPACT (TA0040) =====================
    add("impact_vss_delete","T1490","Impact","Shadow copies / backups deleted",0.95,"isolate",
        {"vssadmin","wmic","wbadmin","bcdedit","powershell"}, {}, {"delete shadows","shadowcopy delete","delete catalog",
                 "recoveryenabled no","bootstatuspolicy ignoreallfailures","win32_shadowcopy"});
    add("impact_ransomware_ext","T1486","Impact","Mass file encryption (ransomware)",0.9,"isolate",
        {}, {}, {".locked",".encrypted",".crypt",".enc",".ryk",".lockbit","readme_decrypt","how_to_decrypt","restore_files"});
    add("impact_cipher_wipe","T1485","Impact","Data destruction / secure wipe",0.85,"isolate",
        {"cipher","sdelete","shred"}, {}, {"/w:","-z ","-u "});
    add("impact_disk_wipe","T1561","Impact","Disk/boot wipe",0.95,"isolate",
        {"dd","diskpart"}, {}, {"of=/dev/sd","of=/dev/nvme","clean all","/dev/disk"});
    add("impact_service_stop","T1489","Impact","Critical service stopped (pre-ransom)",0.7,"alert",
        {"net.exe","net ","sc.exe","sc ","taskkill"}, {}, {"stop sql","stop veeam","stop backup","stop msexchange","/im sqlservr"});
    add("impact_recursive_delete","T1485","Impact","Destructive recursive delete",0.8,"isolate",
        {}, {}, {"rm -rf /","rm -rf /*","remove-item -recurse -force c:\\","format c:","del /f /s /q c:\\"});

    // RDP/SMB/WinRM lateral movement by *network port* to internal hosts.
    { AttackRule r; r.id="lat_rdp_port"; r.technique="T1021.001"; r.tactic="Lateral Movement";
      r.name="RDP connection (lateral movement)"; r.score=0.45; r.response="log";
      r.ports={3389}; m_rules<<r; }
    { AttackRule r; r.id="lat_winrm_port"; r.technique="T1021.006"; r.tactic="Lateral Movement";
      r.name="WinRM connection"; r.score=0.45; r.response="log"; r.ports={5985,5986}; m_rules<<r; }
    { AttackRule r; r.id="c2_nonstandard_port"; r.technique="T1571"; r.tactic="Command and Control";
      r.name="Connection on common C2 port"; r.score=0.4; r.response="log";
      r.ports={4444,1337,8081,9001,50050}; m_rules<<r; }   // 50050 = Cobalt Strike default
}

// ──────────────────────────── matching ────────────────────────────
static bool anyContains(const QString& hay, const QStringList& needles) {
    for (const QString& n : needles) if (!n.isEmpty() && hay.contains(n)) return true;
    return false;
}

bool AttackTechniqueEngine::ruleMatches(const AttackRule& r, const QString& name,
                                        const QString& cmd, const QString& path,
                                        const QString& parent, const QList<int>& ports,
                                        QString* evidence) const
{
    const QString nm = (name + " " + path).toLower();
    const QString cl = cmd.toLower();
    const QString pp = parent.toLower();

    // FP guard: explicit suppressions.
    if (!r.notAny.isEmpty() && (anyContains(cl, r.notAny) || anyContains(nm, r.notAny)))
        return false;

    bool constrained = false;   // ensure at least one positive matcher exists+matches

    if (!r.procAny.isEmpty()) {
        if (!anyContains(nm, r.procAny)) return false;
        constrained = true;
    }
    if (!r.pathAny.isEmpty()) {
        if (!anyContains(path.toLower(), r.pathAny)) return false;
        constrained = true;
    }
    if (!r.parentAny.isEmpty()) {
        if (!anyContains(pp, r.parentAny)) return false;
        constrained = true;
    }
    if (!r.cmdAll.isEmpty()) {
        for (const QString& t : r.cmdAll) if (!cl.contains(t)) return false;
        constrained = true;
    }
    if (!r.cmdAny.isEmpty()) {
        if (!anyContains(cl, r.cmdAny)) return false;
        constrained = true;
    }
    if (!r.ports.isEmpty()) {
        bool hit = false;
        for (int p : ports) if (r.ports.contains(p)) { hit = true; break; }
        if (!hit) return false;
        constrained = true;
    }
    if (!constrained) return false;   // never match an all-empty rule

    if (evidence) {
        QStringList ev;
        if (!r.procAny.isEmpty())   ev << "proc~" + r.procAny.join("|");
        if (!r.cmdAll.isEmpty())    ev << "cmd&" + r.cmdAll.join("+");
        if (!r.cmdAny.isEmpty())    ev << "cmd~" + r.cmdAny.join("|");
        if (!r.parentAny.isEmpty()) ev << "parent~" + r.parentAny.join("|");
        if (!r.ports.isEmpty())     ev << "port";
        *evidence = ev.join(" ");
    }
    return true;
}

// ──────────────────────────── analysis ────────────────────────────
static QList<int> portsFromEndpoints(const QStringList& endpoints) {
    QList<int> ports;
    for (const QString& e : endpoints) {
        const int c = e.lastIndexOf(':');
        if (c < 0) continue;
        bool ok = false; const int p = e.mid(c + 1).toInt(&ok);
        if (ok && p > 0) ports << p;
    }
    return ports;
}

QList<AttackDetection> AttackTechniqueEngine::analyzeProcess(
        const QString& ip, int pid, const QString& name, const QString& cmdline,
        const QString& path, const QString& parent, const QStringList& endpoints)
{
    ++m_processesSeen;
    QList<AttackDetection> out;
    const QList<int> ports = portsFromEndpoints(endpoints);
    const qint64 now = QDateTime::currentMSecsSinceEpoch();

    for (const AttackRule& r : m_rules) {
        QString ev;
        if (!ruleMatches(r, name, cmdline, path, parent, ports, &ev)) continue;
        AttackDetection d;
        d.deviceIp = ip; d.pid = pid; d.process = name; d.cmdline = cmdline;
        d.technique = r.technique; d.tactic = r.tactic; d.name = r.name;
        d.ruleId = r.id; d.score = r.score; d.recommendedResponse = r.response;
        d.evidence = ev; d.tsMs = now;
        out << d;
        accumulate(d, ip);              // always feed the per-device kill-chain profile
        ++m_detections;
        m_byTactic[r.tactic]++;
        m_byTechnique[r.technique]++;
        // Only surface meaningful detections individually; low-signal "log" hits
        // (e.g. a single RDP connection) stay quiet but still build the profile,
        // so a multi-stage chain still escalates via deviceUnderAttack().
        if (m_running && d.score >= m_minScore && r.response != "log")
            emit techniqueDetected(d);
    }
    return out;
}

QList<AttackDetection> AttackTechniqueEngine::analyzeTelemetry(const QString& ip,
                                                              const QVariantMap& telemetry)
{
    QList<AttackDetection> all;
    const QVariantList procs = telemetry.value("processes").toList();
    for (const QVariant& pv : procs) {
        const QVariantMap p = pv.toMap();
        const int     pid  = p.value("pid").toInt();
        const QString name = p.value("name").toString();
        // tolerate a few field spellings the agent might use
        QString cmd = p.value("cmdline").toString();
        if (cmd.isEmpty()) cmd = p.value("cmd").toString();
        if (cmd.isEmpty()) cmd = p.value("command_line").toString();
        QString path = p.value("exe_path").toString();
        if (path.isEmpty()) path = p.value("exePath").toString();
        if (path.isEmpty()) path = p.value("path").toString();
        QString parent = p.value("parent").toString();
        if (parent.isEmpty()) parent = p.value("parent_name").toString();
        if (parent.isEmpty()) parent = p.value("ppid_name").toString();
        QStringList endpoints;
        for (const QVariant& e : p.value("remote_endpoints").toList()) endpoints << e.toString();
        if (endpoints.isEmpty())
            for (const QVariant& e : p.value("connections").toList()) endpoints << e.toString();
        all += analyzeProcess(ip, pid, name, cmd, path, parent, endpoints);
    }

    // Kernel event stream (optional): {type, name, cmdline, path, parent, dst}
    for (const QVariant& ev : telemetry.value("events").toList()) {
        const QVariantMap e = ev.toMap();
        QStringList eps;
        const QString dst = e.value("dst").toString();
        if (!dst.isEmpty()) eps << dst;
        all += analyzeProcess(ip, e.value("pid").toInt(), e.value("name").toString(),
                              e.value("cmdline").toString(), e.value("path").toString(),
                              e.value("parent").toString(), eps);
    }
    return all;
}

void AttackTechniqueEngine::accumulate(const AttackDetection& d, const QString& ip)
{
    DeviceState& s = m_devices[ip];
    const qint64 now = d.tsMs;
    // Decay the running score by ~half every 10 minutes so old activity fades.
    if (s.lastMs > 0) {
        const double dtMin = (now - s.lastMs) / 60000.0;
        if (dtMin > 0) s.score *= std::pow(0.5, dtMin / 10.0);
    }
    s.lastMs = now;
    s.score += d.score;
    s.tactics.insert(d.tactic);
    s.techniques.insert(d.technique);

    // Kill-chain escalation: enough cumulative severity, OR a critical single
    // technique (isolate-recommended), OR ≥3 distinct tactics → device is under
    // active, multi-stage attack.
    const bool critical = (d.recommendedResponse == "isolate");
    if (!s.escalated && (s.score >= m_escalateScore || critical || s.tactics.size() >= 3)) {
        s.escalated = true;
        ++m_escalations;
        QStringList tac(s.tactics.begin(), s.tactics.end());
        tac.sort();
        QVariantMap detail{
            {"ip", ip}, {"score", s.score}, {"tactics", tac.join(", ")},
            {"techniques", static_cast<int>(s.techniques.size())},
            {"trigger", d.technique + " " + d.name}, {"response", d.recommendedResponse}};
        if (m_running) {
            emit logMessage("CRIT", QString("[ATT&CK] device %1 UNDER ATTACK — %2 tactics, "
                                            "trigger %3 (%4)")
                            .arg(ip).arg(tac.size()).arg(d.technique, d.name));
            emit deviceUnderAttack(ip, s.score, tac, detail);
        }
    }
}

// ──────────────────────────── reporting ────────────────────────────
QVariantMap AttackTechniqueEngine::statistics() const
{
    QVariantMap topTac, topTech;
    for (auto it = m_byTactic.begin(); it != m_byTactic.end(); ++it)
        topTac[it.key()] = static_cast<qulonglong>(it.value());
    for (auto it = m_byTechnique.begin(); it != m_byTechnique.end(); ++it)
        topTech[it.key()] = static_cast<qulonglong>(it.value());
    return QVariantMap{
        {"running", m_running},
        {"rules", m_rules.size()},
        {"processes_seen", static_cast<qulonglong>(m_processesSeen)},
        {"detections", static_cast<qulonglong>(m_detections)},
        {"escalations", static_cast<qulonglong>(m_escalations)},
        {"devices_tracked", m_devices.size()},
        {"by_tactic", topTac},
        {"by_technique", topTech},
    };
}

QVariantMap AttackTechniqueEngine::deviceProfile(const QString& ip) const
{
    auto it = m_devices.find(ip);
    if (it == m_devices.end()) return {};
    QStringList tac(it->tactics.begin(), it->tactics.end()); tac.sort();
    QStringList tech(it->techniques.begin(), it->techniques.end()); tech.sort();
    return QVariantMap{
        {"ip", ip}, {"score", it->score}, {"escalated", it->escalated},
        {"tactics", tac}, {"techniques", tech}};
}
