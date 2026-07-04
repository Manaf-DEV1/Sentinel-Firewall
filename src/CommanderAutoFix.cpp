#include "CommanderAutoFix.h"
#include "PostExploitLogger.h"
#include "FirewallEngine.h"
#include "VulnerabilityFeedEngine.h"
#include "OllamaBridge.h"
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QProcess>
#include <QProcessEnvironment>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QSet>

CommanderAutoFix::CommanderAutoFix(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &CommanderAutoFix::onCheckTimer);
    // Opt in to unattended auto-apply only when the operator sets the env var.
    m_autoApplyEnabled = (qEnvironmentVariableIntValue("SENTINEL_AUTOFIX_APPLY") != 0);
}

CommanderAutoFix::~CommanderAutoFix() { stop(); }

void CommanderAutoFix::setAnthropicKey(const QString& key) { m_apiKey = key; }
void CommanderAutoFix::setModel(const QString& m) { m_model = m; }
void CommanderAutoFix::setPostExploitLogger(PostExploitLogger* l) { m_logger = l; }
void CommanderAutoFix::setFirewallEngine(FirewallEngine* e) { m_engine = e; }
void CommanderAutoFix::setOllamaBridge(OllamaBridge* o) { m_ollama = o; }
void CommanderAutoFix::setCheckIntervalSec(int s) { m_checkIntervalSec = s; }
void CommanderAutoFix::setAutoApplyEnabled(bool on) {
    if (m_autoApplyEnabled == on) return;
    m_autoApplyEnabled = on;
    emit logMessage("WARN", QString("[Commander-AutoFix] Unattended auto-apply %1 by operator.")
                                .arg(on ? "ENABLED" : "DISABLED (propose-only)"));
}
bool CommanderAutoFix::autoApplyEnabled() const { return m_autoApplyEnabled; }

void CommanderAutoFix::start()
{
    if (m_running) return;
    m_running = true;
    m_timer->start(m_checkIntervalSec * 1000);
    emit logMessage("INFO",
        QString("[Commander-AutoFix] Started — reads PostExploit findings every %1s and %2")
            .arg(m_checkIntervalSec)
            .arg(m_autoApplyEnabled ? "AUTO-APPLIES fixes (operator opted in)"
                                    : "PROPOSES fixes only (set SENTINEL_AUTOFIX_APPLY=1 or toggle in GUI to auto-apply)"));
    QTimer::singleShot(20000, this, &CommanderAutoFix::onCheckTimer);
}

void CommanderAutoFix::stop()
{
    if (!m_running) return;
    m_running = false;
    m_timer->stop();
}

bool CommanderAutoFix::isRunning() const { return m_running; }
int CommanderAutoFix::fixesApplied() const { return m_fixesApplied; }
int CommanderAutoFix::fixesFailed() const { return m_fixesFailed; }

void CommanderAutoFix::onCheckTimer()
{
    if (!m_running || !m_logger) return;
    int unfixed = m_logger->unfixedCount();
    if (unfixed == 0) return;
    emit logMessage("INFO",
        QString("[Commander-AutoFix] %1 unfixed PostExploit findings - dispatching Claude Opus")
            .arg(unfixed));
    processNextUnfixed();
}

void CommanderAutoFix::processNextUnfixed()
{
    if (!m_logger) return;
    QList<PostExploitFinding> unfixed = m_logger->unfixedFindings();
    if (unfixed.isEmpty()) return;

    PostExploitFinding f = unfixed.first();
    QJsonObject vuln;
    vuln["id"]                    = f.id;
    vuln["title"]                 = f.title;
    vuln["severity"]              = f.severity;
    vuln["phase"]                 = f.phase;
    vuln["affected_component"]    = f.affectedComponent;
    vuln["attack_chain"]          = f.attackChain;
    vuln["post_exploit_proof"]    = f.postExploitProof;
    vuln["files_accessed"]        = QJsonArray::fromStringList(f.filesAccessed);
    vuln["commands_executed"]     = QJsonArray::fromStringList(f.commandsExecuted);
    vuln["recommended_fix"]       = f.recommendedFix;
    vuln["nft_rule_patch"]        = f.nftRulePatch;
    vuln["sysctl_patch"]          = f.sysctlPatch;
    vuln["config_patch"]          = f.configPatch;
    vuln["kernel_cve_reference"]  = f.kernelCveReference;
    QString vulnJson = QJsonDocument(vuln).toJson(QJsonDocument::Compact);
    queryClaudeForFixPlan(f.id, vulnJson);
}

void CommanderAutoFix::queryClaudeForFixPlan(const QString& findingId, const QString& vulnJson)
{
    if (m_apiKey.isEmpty()) {
        static bool warned = false;          // log once, not every 60s timer tick
        if (!warned) { warned = true;
            emit logMessage("WARN", "[Commander-AutoFix] No Anthropic key — AI auto-fix disabled "
                                    "(set a key to enable). Suppressing further notices."); }
        return;
    }

    QString systemPrompt =
        "You are the Commander Claude Opus 4.8 instance for SentinelFirewall. "
        "Your job is to take a PostExploit vulnerability finding and produce a CONCRETE FIX PLAN "
        "that can be applied automatically. The fix must be safe, idempotent, and not break the firewall.\n\n"
        "OUTPUT STRICT JSON ONLY (no markdown, no preamble):\n"
        "{\n"
        "  \"finding_id\": \"<echo back>\",\n"
        "  \"fix_summary\": \"one-line description\",\n"
        "  \"shell_commands\": [\"safe shell commands to execute\"],\n"
        "  \"nft_rules\": [\"nft rules to add\"],\n"
        "  \"sysctl_changes\": [\"key.path = value\"],\n"
        "  \"file_edits\": [{\"path\":\"\", \"action\":\"append|replace_line\", \"content\":\"\"}],\n"
        "  \"apt_packages_to_install\": [\"package-name\"],\n"
        "  \"apt_packages_to_upgrade\": [\"package-name\"],\n"
        "  \"systemd_units_to_restart\": [\"unit-name\"],\n"
        "  \"verification_command\": \"shell command to verify fix worked\",\n"
        "  \"rollback_commands\": [\"how to undo if something breaks\"],\n"
        "  \"confidence\": 0.0-1.0\n"
        "}\n\n"
        "SAFETY RULES (absolute):\n"
        "- NEVER include rm -rf, dd, mkfs, shutdown, reboot, or destructive commands\n"
        "- NEVER touch /boot, /etc/passwd, /etc/shadow, /etc/sudoers directly\n"
        "- NEVER disable critical services (systemd, sshd if remote, networking)\n"
        "- NEVER drop ALL traffic in a single nft rule (that would lock out admin)\n"
        "- Always make changes that preserve administrator access\n"
        "- Use absolute paths in commands\n"
        "- Prefer apt-get install <pkg> --no-install-recommends -y for packages\n"
        "- Prefer sysctl -w for kernel params (no reboot needed)\n"
        "- For Kali AND Ubuntu compatibility: use generic Debian commands\n\n"
        "If the vulnerability is in the kernel, find the correct CVE and patch via apt-get upgrade.\n"
        "If the vulnerability is a misconfiguration, generate the right sysctl/nft change.\n"
        "If the vulnerability is an outdated package, generate the apt-get upgrade command.\n"
        "If unsafe to auto-fix, return empty arrays and confidence=0.";

    QString userPrompt = QString(
        "Generate fix plan for this PostExploit finding:\n%1\n\n"
        "Reply ONLY with valid JSON matching the schema in your system prompt."
    ).arg(vulnJson);

    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key", m_apiKey.toUtf8());
    req.setRawHeader("anthropic-version", "2023-06-01");

    QJsonObject body;
    body["model"]      = m_model;
    body["max_tokens"] = 4096;
    body["system"]     = systemPrompt;
    QJsonArray msgs;
    msgs.append(QJsonObject{{"role", "user"}, {"content", userPrompt}});
    body["messages"] = msgs;

    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    QString fid = findingId;
    connect(reply, &QNetworkReply::finished, this, [this, reply, fid]() {
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[Commander-AutoFix] Claude query failed: " + reply->errorString());
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QString text = doc["content"][0]["text"].toString();
        reply->deleteLater();
        applyFixPlan(fid, text);
    });
}

bool CommanderAutoFix::isCommandSafe(const QString& cmd) const
{
    static const QStringList forbidden = {
        "rm -rf /", "rm -rf /*", "rm -rf ~", ":(){:|:&};:", "dd if=", "mkfs",
        "shutdown", "reboot", "halt", "poweroff", "init 0", "init 6",
        "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        "iptables -F", "nft flush ruleset", "ufw disable",
        "systemctl stop sshd", "systemctl disable sshd",
        "systemctl stop networking", "systemctl stop network",
        "chmod -R 777 /", "chown -R", "> /dev/sda", "of=/dev/",
        "/boot/", "userdel root", "passwd root"
    };
    QString lc = cmd.toLower();
    for (const QString& bad : forbidden) {
        if (lc.contains(bad.toLower())) return false;
    }
    return true;
}

bool CommanderAutoFix::runShellCommand(const QString& cmd, QString& outputOut)
{
    // ── SECURITY (critical) ─────────────────────────────────────────────────
    // This runs AI-generated commands AS ROOT on the firewall. We therefore do
    // NOT use a shell: there is no `bash -c`, so shell metacharacters (; | & &&
    // $(...) `...` > < newline) cannot chain a second command, substitute, or
    // redirect — they are passed verbatim as arguments to a single allow-listed
    // program, which simply rejects them as bad syntax. On top of that we:
    //   1) run the substring blocklist (defence-in-depth),
    //   2) allow only {sysctl, nft, apt-get/apt} as the program,
    //   3) validate that program's arguments against a strict grammar.
    // Anything else (curl, bash, python, chmod, useradd, a malicious package
    // path, a destructive nft verb, …) is refused. This converts a previous
    // arbitrary-root-RCE surface into a small, bounded, additive-only one.
    if (!isCommandSafe(cmd)) { outputOut = "UNSAFE: rejected by safety blocklist"; return false; }

    const QStringList argv = cmd.simplified().split(' ', Qt::SkipEmptyParts);
    if (argv.isEmpty()) { outputOut = "UNSAFE: empty command"; return false; }
    // The program must be a BARE command name resolved from the system PATH. Reject
    // any explicit path — otherwise the LLM could pass "/tmp/evil/nft", whose
    // basename "nft" would pass the allow-list while p.start() runs the planted
    // binary. With no '/', p.start() resolves it from the trusted root PATH.
    if (argv.first().contains('/')) { outputOut = "UNSAFE: program must be a bare name, not a path"; return false; }
    const QString prog = argv.first();

    if (prog == "sysctl") {
        // only `sysctl -w key=value` with a dotted key and a numeric value
        static const QRegularExpression kv(QStringLiteral("^[a-z][a-z0-9_.]*=-?[0-9 ]+$"));
        if (argv.size() != 3 || argv[1] != "-w" || !kv.match(argv[2]).hasMatch()) {
            outputOut = "UNSAFE: sysctl must be `-w key=<numeric>`"; return false;
        }
    } else if (prog == "nft") {
        // additive only — never flush/delete/destroy/replace, never load a file
        if (argv.size() < 2 || argv[1] != "add") { outputOut = "UNSAFE: nft is additive-only (`add ...`)"; return false; }
        static const QSet<QString> nftBad = { "flush","delete","destroy","replace","rename","reset","-f","include","monitor" };
        for (const QString& t : argv) if (nftBad.contains(t)) { outputOut = "UNSAFE: destructive nft op"; return false; }
    } else if (prog == "apt-get" || prog == "apt") {
        // install / upgrade of validly-named packages only — no local .deb paths
        if (argv.size() < 3 || (argv[1] != "install" && argv[1] != "upgrade")) {
            outputOut = "UNSAFE: apt allows install/upgrade only"; return false;
        }
        static const QRegularExpression pkg(QStringLiteral("^[a-z0-9][a-z0-9.+-]*$"));
        for (int i = 2; i < argv.size(); ++i) {
            if (argv[i].startsWith('-')) continue;            // flags: -y, --no-install-recommends, --only-upgrade
            if (!pkg.match(argv[i]).hasMatch()) { outputOut = "UNSAFE: bad apt package name: " + argv[i]; return false; }
        }
    } else {
        outputOut = "UNSAFE: program not allow-listed: " + prog;  // bash/curl/python/chmod/useradd/… all land here
        return false;
    }

    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    // apt needs DEBIAN_FRONTEND=noninteractive; with no shell we set it on the
    // environment instead of as a (shell-only) `VAR=val cmd` prefix.
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert("DEBIAN_FRONTEND", "noninteractive");
    p.setProcessEnvironment(env);
    p.start(argv.first(), argv.mid(1));                       // argv exec — NO shell
    const bool finished = p.waitForFinished(60000);
    outputOut = QString::fromUtf8(p.readAll()).left(8192);
    return finished && p.exitCode() == 0;
}

int CommanderAutoFix::applyBaselineHardening()
{
    // CIS-aligned, LOCKOUT-SAFE kernel/network hardening. Every line tightens the
    // stack against spoofing, redirects, info-leak, SYN floods, ptrace abuse, and
    // unsafe file ops — none of them break SSH, routing, or the firewall itself.
    static const QStringList sysctls = {
        "net.ipv4.tcp_syncookies=1",
        "net.ipv4.conf.all.rp_filter=1",
        "net.ipv4.conf.default.rp_filter=1",
        "net.ipv4.conf.all.accept_redirects=0",
        "net.ipv4.conf.default.accept_redirects=0",
        "net.ipv4.conf.all.secure_redirects=0",
        "net.ipv4.conf.all.send_redirects=0",
        "net.ipv4.conf.default.send_redirects=0",
        "net.ipv4.conf.all.accept_source_route=0",
        "net.ipv6.conf.all.accept_redirects=0",
        "net.ipv6.conf.all.accept_source_route=0",
        "net.ipv4.icmp_echo_ignore_broadcasts=1",
        "net.ipv4.icmp_ignore_bogus_error_responses=1",
        "net.ipv4.conf.all.log_martians=1",
        "net.ipv4.tcp_rfc1337=1",
        "kernel.kptr_restrict=2",
        "kernel.dmesg_restrict=1",
        "kernel.randomize_va_space=2",
        "kernel.yama.ptrace_scope=1",
        "fs.protected_hardlinks=1",
        "fs.protected_symlinks=1",
        "fs.protected_fifos=2",
        "fs.protected_regular=2",
        "fs.suid_dumpable=0",
    };
    int applied = 0;
    QStringList persisted;
    for (const QString& kv : sysctls) {
        const QString key = kv.section('=', 0, 0);
        const QString val = kv.section('=', 1, 1);
        QString out;
        if (runShellCommand(QString("sysctl -w %1=%2").arg(key, val), out)) {
            ++applied;
            persisted << kv;
        }
    }
    // Persist across reboot via our own drop-in (write directly — we run as root).
    if (!persisted.isEmpty()) {
        QFile f("/etc/sysctl.d/99-sentinel-hardening.conf");
        if (f.open(QFile::WriteOnly | QFile::Truncate)) {
            f.write(("# SentinelFirewall CIS-aligned hardening (auto-generated)\n"
                     + persisted.join('\n') + "\n").toUtf8());
            f.close();
        }
    }
    return applied;
}

void CommanderAutoFix::remediateAndHarden()
{
    emit logMessage("INFO", "[Commander-AutoFix] Fix-all & harden requested — starting…");

    // 1) Deterministic hardening baseline (no key needed; the reliable core).
    const int hardened = applyBaselineHardening();
    emit logMessage("WARN", QString("[Commander-AutoFix] Applied %1 CIS-aligned kernel/network "
        "hardening parameters (persisted to /etc/sysctl.d/99-sentinel-hardening.conf).").arg(hardened));

    // 2) Review the live CVE feed; surface each mitigation + patch.
    int cveCount = 0, withMitigation = 0;
    QStringList cveSummary;
    if (m_engine && m_engine->vulnFeed()) {
        QMap<QString, CVEEntry> all;
        for (const CVEEntry& c : m_engine->vulnFeed()->getActivelyExploited()) all[c.id] = c;
        for (const CVEEntry& c : m_engine->vulnFeed()->getCritical())          all[c.id] = c;
        cveCount = all.size();
        for (const CVEEntry& c : all) {
            if (!c.firewallRule.isEmpty()) {
                ++withMitigation;
                emit logMessage("WARN", QString("[Commander-AutoFix] %1 (%2 CVSS %3%4): mitigation=%5 | patch=%6")
                    .arg(c.id, c.severity).arg(c.cvssV3, 0, 'f', 1)
                    .arg(c.activelyExploited ? ", KEV" : "", c.firewallRule,
                         c.patchUrl.isEmpty() ? "see advisory" : c.patchUrl));
            }
            if (cveSummary.size() < 40)
                cveSummary << QString("%1 (%2, CVSS %3): %4")
                    .arg(c.id, c.severity).arg(c.cvssV3, 0, 'f', 1).arg(c.description.left(160));
        }
    }

    {
        QMutexLocker lk(&m_mutex);
        m_lastReport = QVariantMap{
            {"last_run", QDateTime::currentDateTime().toString(Qt::ISODate)},
            {"hardened_params", hardened},
            {"cves_reviewed", cveCount},
            {"cves_with_mitigation", withMitigation},
            {"ai_tailoring", false},
        };
    }

    // 3) If Claude is available, ask for a tailored, safety-vetted hardening plan.
    QString key; { QMutexLocker lk(&m_mutex); key = m_apiKey; }
    if (!key.isEmpty() && cveCount > 0) {
        emit logMessage("INFO", "[Commander-AutoFix] Requesting Claude-tailored hardening for the active CVEs…");
        queryClaudeForHardeningPlan(cveSummary.join("\n"));
    } else {
        emit logMessage("WARN", QString("[Commander-AutoFix] Fix-all & harden complete: %1 params set, "
            "%2 active CVEs reviewed (%3 with firewall mitigations).%4")
            .arg(hardened).arg(cveCount).arg(withMitigation)
            .arg(key.isEmpty() ? " Set the Claude key in the GUI for AI-tailored remediation." : ""));
    }
}

void CommanderAutoFix::queryClaudeForHardeningPlan(const QString& cveSummary)
{
    QString key; { QMutexLocker lk(&m_mutex); key = m_apiKey; }

    QNetworkRequest req{QUrl("https://api.anthropic.com/v1/messages")};
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("x-api-key", key.toUtf8());
    req.setRawHeader("anthropic-version", "2023-06-01");

    const QString sys =
        "You are the hardening engineer for SentinelFirewall on a Linux host. Given the active CVEs, "
        "produce a SAFE system-hardening plan that reduces this host's attack surface against those CVEs "
        "and in general. STRICT SAFETY RULES — only NON-destructive, NON-lockout shell commands: prefer "
        "`sysctl -w`, ADDITIVE nft rules, file-permission tightening, disabling unused services, and "
        "`apt-get install --only-upgrade <pkg>` for an affected package. NEVER touch sshd/networking, "
        "never `nft flush`, `rm`, `dd`, `mkfs`, `reboot`, or password/sudoers files. "
        "Output STRICT JSON only, no prose: {\"commands\":[{\"command\":\"...\",\"why\":\"...\",\"risk\":\"low|medium\"}]}";
    const QString usr = "Active CVEs affecting this firewall host:\n" + cveSummary +
        "\n\nProduce the hardening plan, lowest-risk commands first.";

    QJsonObject body;
    body["model"]      = m_model;
    body["max_tokens"] = 2048;
    body["system"]     = sys;
    body["messages"]   = QJsonArray{ QJsonObject{{"role", "user"}, {"content", usr}} };

    QNetworkReply* reply = m_nam->post(req, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[Commander-AutoFix] hardening-plan query failed: " + reply->errorString());
            reply->deleteLater();
            return;
        }
        const QString text = QJsonDocument::fromJson(reply->readAll())["content"][0]["text"].toString();
        reply->deleteLater();
        const int s = text.indexOf('{'), e = text.lastIndexOf('}');
        if (s < 0 || e <= s) { emit logMessage("WARN", "[Commander-AutoFix] unparseable hardening plan"); return; }
        const QJsonArray cmds = QJsonDocument::fromJson(text.mid(s, e - s + 1).toUtf8())
                                    .object().value("commands").toArray();
        int applied = 0, rejected = 0;
        for (const QJsonValue& v : cmds) {
            const QString cmd = v.toObject().value("command").toString().trimmed();
            const QString why = v.toObject().value("why").toString();
            if (cmd.isEmpty()) continue;
            if (!isCommandSafe(cmd)) {
                ++rejected;
                emit logMessage("WARN", "[Commander-AutoFix] rejected unsafe hardening cmd: " + cmd.left(90));
                continue;
            }
            QString out;
            if (runShellCommand(cmd, out)) {
                ++applied; ++m_fixesApplied;
                emit fixApplied("harden", cmd.left(120));
                emit logMessage("INFO", QString("[Commander-AutoFix] hardened: %1 — %2").arg(cmd.left(100), why.left(80)));
            } else {
                ++m_fixesFailed;
                emit logMessage("WARN", QString("[Commander-AutoFix] hardening cmd failed: %1 → %2")
                    .arg(cmd.left(80), out.left(120)));
            }
        }
        {
            QMutexLocker lk(&m_mutex);
            m_lastReport["ai_tailoring"]        = true;
            m_lastReport["ai_commands_applied"] = applied;
            m_lastReport["ai_commands_rejected"]= rejected;
        }
        emit logMessage("WARN", QString("[Commander-AutoFix] AI hardening done: %1 applied, %2 rejected as unsafe.")
            .arg(applied).arg(rejected));
    });
}

QVariantMap CommanderAutoFix::remediationReport() const
{
    QMutexLocker lk(&m_mutex);
    return m_lastReport;
}

void CommanderAutoFix::applyFixPlan(const QString& findingId, const QString& fixPlanJson)
{
    int start = fixPlanJson.indexOf('{');
    int end   = fixPlanJson.lastIndexOf('}');
    if (start < 0 || end <= start) {
        emit logMessage("WARN", "[Commander-AutoFix] Could not parse fix plan JSON");
        m_fixesFailed++;
        return;
    }
    QJsonDocument doc = QJsonDocument::fromJson(fixPlanJson.mid(start, end - start + 1).toUtf8());
    QJsonObject plan = doc.object();

    double confidence = plan["confidence"].toDouble();
    QString summary = plan["fix_summary"].toString();

    if (confidence < 0.5) {
        emit logMessage("WARN",
            QString("[Commander-AutoFix] Low-confidence plan rejected (conf=%1) for finding=%2")
                .arg(QString::number(confidence, 'f', 2), findingId));
        return;
    }

    // ── SAFETY GATE ─────────────────────────────────────────────────────────
    // Unless an operator opted into unattended auto-apply, the autonomous loop
    // does NOT touch the host: it records the proposed plan (visible via
    // remediationReport()/GUI) and returns. The operator applies it deliberately
    // (GUI "Fix & Harden" → remediateAndHarden, or by enabling auto-apply).
    if (!m_autoApplyEnabled) {
        QStringList proposed;
        for (const QJsonValue& v : plan["shell_commands"].toArray())          proposed << "shell: "       + v.toString().trimmed();
        for (const QJsonValue& v : plan["nft_rules"].toArray())               proposed << "nft: "         + v.toString().trimmed();
        for (const QJsonValue& v : plan["sysctl_changes"].toArray())          proposed << "sysctl: "      + v.toString().trimmed();
        for (const QJsonValue& v : plan["file_edits"].toArray())              proposed << "file-edit: "   + v.toObject().value("path").toString();
        for (const QJsonValue& v : plan["apt_packages_to_install"].toArray()) proposed << "apt-install: " + v.toString().trimmed();
        for (const QJsonValue& v : plan["apt_packages_to_upgrade"].toArray()) proposed << "apt-upgrade: " + v.toString().trimmed();
        for (const QJsonValue& v : plan["systemd_units_to_restart"].toArray())proposed << "restart: "     + v.toString().trimmed();
        {
            QMutexLocker lk(&m_mutex);
            m_lastReport["proposed_finding"]    = findingId;
            m_lastReport["proposed_summary"]    = summary;
            m_lastReport["proposed_confidence"] = confidence;
            m_lastReport["proposed_steps"]      = proposed;
            m_lastReport["proposed_at"]         = QDateTime::currentDateTime().toString(Qt::ISODate);
        }
        emit logMessage("WARN",
            QString("[Commander-AutoFix] PROPOSED fix for finding=%1 (conf=%2) — %3 step(s) held for operator "
                    "review; auto-apply is OFF: %4")
                .arg(findingId, QString::number(confidence, 'f', 2))
                .arg(proposed.size()).arg(summary.left(120)));
        return;
    }

    emit logMessage("INFO",
        QString("[Commander-AutoFix] Auto-applying fix plan: %1 (conf=%2)")
            .arg(summary, QString::number(confidence, 'f', 2)));

    QStringList appliedSteps;

    for (const QJsonValue& v : plan["shell_commands"].toArray()) {
        QString cmd = v.toString().trimmed();
        if (cmd.isEmpty()) continue;
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   shell: %1 [%2] %3")
                .arg(cmd.left(120), ok ? "OK" : "FAIL", out.left(200)));
        if (ok) appliedSteps.append("shell: " + cmd.left(80));
    }

    for (const QJsonValue& v : plan["nft_rules"].toArray()) {
        QString rule = v.toString().trimmed();
        if (rule.isEmpty()) continue;
        QString cmd = "nft " + rule;
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   nft: %1 [%2]").arg(rule.left(120), ok ? "OK" : "FAIL"));
        if (ok) appliedSteps.append("nft: " + rule.left(80));
    }

    for (const QJsonValue& v : plan["sysctl_changes"].toArray()) {
        QString change = v.toString().trimmed();
        QStringList parts = change.split('=');
        if (parts.size() != 2) continue;
        QString key = parts[0].trimmed();
        QString val = parts[1].trimmed();
        QString cmd = QString("sysctl -w %1=%2").arg(key, val);
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   sysctl: %1=%2 [%3]").arg(key, val, ok ? "OK" : "FAIL"));
        if (ok) appliedSteps.append("sysctl: " + change);
    }

    for (const QJsonValue& v : plan["file_edits"].toArray()) {
        QJsonObject edit = v.toObject();
        QString path = edit["path"].toString();
        QString action = edit["action"].toString();
        QString content = edit["content"].toString();
        if (path.isEmpty() || content.isEmpty()) continue;
        // SAFETY: restrict file edits to inert config drop-in dirs. Appending to
        // cron/systemd/profile.d/.ssh/ld.so.preload etc. would be a persistence/RCE
        // vector, so anything outside this allow-list is refused even with auto-apply
        // on. cleanPath() collapses any ../ traversal before the prefix check.
        static const QStringList allowedDirs = {
            "/etc/sysctl.d/", "/etc/modprobe.d/", "/etc/security/limits.d/",
            "/etc/sentinel/", "/etc/nftables.d/"
        };
        const QString canon = QDir::cleanPath(path);
        bool allowed = false;
        for (const QString& d : allowedDirs) if (canon.startsWith(d)) { allowed = true; break; }
        if (!allowed) {
            emit logMessage("WARN", "[Commander-AutoFix]   file edit BLOCKED (outside allow-listed config dirs): " + path);
            continue;
        }
        QFileInfo fi(path);
        QDir().mkpath(fi.absolutePath());
        if (action == "append") {
            QFile f(path);
            if (f.open(QFile::Append | QFile::Text)) {
                f.write(("\n" + content + "\n").toUtf8());
                f.close();
                emit logMessage("INFO", QString("[Commander-AutoFix]   file append: %1 (%2 bytes)")
                    .arg(path).arg(content.size()));
                appliedSteps.append("append: " + path);
            }
        }
    }

    for (const QJsonValue& v : plan["apt_packages_to_install"].toArray()) {
        QString pkg = v.toString().trimmed();
        if (pkg.isEmpty()) continue;
        QString cmd = "apt-get install -y --no-install-recommends " + pkg;  // DEBIAN_FRONTEND set via env
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   apt install: %1 [%2]").arg(pkg, ok ? "OK" : "FAIL"));
        if (ok) appliedSteps.append("apt-install: " + pkg);
    }

    for (const QJsonValue& v : plan["apt_packages_to_upgrade"].toArray()) {
        QString pkg = v.toString().trimmed();
        if (pkg.isEmpty()) continue;
        QString cmd = "apt-get install -y --only-upgrade " + pkg;  // DEBIAN_FRONTEND set via env
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   apt upgrade: %1 [%2]").arg(pkg, ok ? "OK" : "FAIL"));
        if (ok) appliedSteps.append("apt-upgrade: " + pkg);
    }

    for (const QJsonValue& v : plan["systemd_units_to_restart"].toArray()) {
        QString unit = v.toString().trimmed();
        if (unit.isEmpty()) continue;
        if (unit.contains("ssh") || unit.contains("network")) {
            emit logMessage("WARN", "[Commander-AutoFix]   restart BLOCKED for safety: " + unit);
            continue;
        }
        QString cmd = "systemctl restart " + unit;
        QString out;
        bool ok = runShellCommand(cmd, out);
        emit logMessage(ok ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   restart: %1 [%2]").arg(unit, ok ? "OK" : "FAIL"));
        if (ok) appliedSteps.append("restart: " + unit);
    }

    QString verifyCmd = plan["verification_command"].toString().trimmed();
    bool verified = true;
    if (!verifyCmd.isEmpty()) {
        QString out;
        verified = runShellCommand(verifyCmd, out);
        emit logMessage(verified ? "INFO" : "WARN",
            QString("[Commander-AutoFix]   verify: %1 [%2]")
                .arg(verifyCmd.left(120), verified ? "PASSED" : "FAILED"));
    }

    if (!appliedSteps.isEmpty() && verified && m_logger) {
        QString fixDesc = summary + " | applied: " + appliedSteps.join(" ; ");
        m_logger->markFixed(findingId, fixDesc);
        m_fixesApplied++;
        emit fixApplied(findingId, fixDesc);

        if (m_ollama) {
            OllamaTeachingExample ex;
            ex.agentRole = "commander-autofix";
            ex.systemPrompt = "Learn how to auto-patch PostExploit vulnerabilities";
            ex.userPrompt = "Vulnerability:\n" + fixPlanJson.left(2048);
            ex.claudeResponse = fixPlanJson;
            ex.reasoning = QString("Applied %1 fix steps, verified=%2").arg(appliedSteps.size()).arg(verified);
            ex.outcome = fixDesc.left(500);
            ex.confidence = confidence;
            ex.timestamp = QDateTime::currentDateTimeUtc();
            ex.metadata["finding_id"] = findingId;
            m_ollama->recordTeachingExample(ex);
        }
    } else {
        m_fixesFailed++;
        emit fixFailed(findingId, verified ? "no steps applied" : "verification failed");
    }
}
