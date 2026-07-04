#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QCommandLineParser>
#include <QFile>
#include <QTextStream>
#include <iostream>
#include <cstdio>
#include <unistd.h>
#include <cstdlib>

#include "FirewallEngine.h"
#include "LicenseManager.h"

static QFile* g_logFile = nullptr;
static bool   g_logToStdout = true;   // disabled once a log file is in use

static void sentinelLogger(QtMsgType type, const QMessageLogContext&, const QString& msg)
{
    QString level;
    switch (type) {
    case QtCriticalMsg: level = "CRIT";  break;
    case QtWarningMsg:  level = "WARN";  break;
    case QtDebugMsg:    level = "DEBUG"; break;
    default:            level = "INFO";  break;
    }
    QString line = QString("[%1][%2] %3\n")
                   .arg(QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss"), level, msg);
    // CRITICAL: do NOT write to std::cout/stderr when a log file is configured.
    // Writing to a terminal/pipe that isn't being drained fast enough (e.g. the
    // heavy CVE-feed log burst at startup) BLOCKS on the TTY, and because this
    // handler runs on the main thread, that stall freezes the entire event loop —
    // which starves the API server so it never answers requests. The log FILE is
    // the durable sink; stdout is only used when no file is set (and even then
    // failures are swallowed so a blocked/closed stdout can't wedge the process).
    if (g_logFile && g_logFile->isOpen()) {
        g_logFile->write(line.toUtf8());
        g_logFile->flush();
    } else if (g_logToStdout) {
        // Best-effort console output only when there's no log file. Never let a
        // blocked console wedge the main thread: use fputs to the C stream which
        // is line-buffered, and ignore errors.
        std::fputs(line.toUtf8().constData(), stdout);
    }
}

int main(int argc, char* argv[])
{
    ::setenv("QT_TLS_BACKEND", "openssl", 1);
    ::setenv("QT_QPA_PLATFORM", "offscreen", 1);

    QCoreApplication app(argc, argv);
    app.setApplicationName("SentinelFirewall");
    app.setApplicationVersion("5.0");
    app.setOrganizationName("SentinelSecurity");

    QCommandLineParser cli;
    cli.setApplicationDescription("SentinelFirewall v5 - AI-orchestrated enterprise firewall");
    cli.addHelpOption();
    cli.addVersionOption();
    cli.addOption({"interface", "Network interface to monitor (default: eth0)", "iface", "eth0"});
    cli.addOption({"network",   "Home network CIDR (default: 192.168.0.0/16)", "cidr", "192.168.0.0/16"});
    cli.addOption({"config",    "Path to config file", "path", "/etc/sentinel/sentinel.json"});
    cli.addOption({"log-file",  "Log file path", "path", "/var/log/sentinel/sentinel.log"});
    cli.addOption({"print-fingerprint", "Print this machine's license hardware fingerprint and exit"});
    cli.addOption({"check-license", "Verify the installed license, print status, and exit"});
    cli.addOption({"license", "Path to the license file", "path", "/etc/sentinel/license.key"});
    cli.process(app);

    // --print-fingerprint: the operator runs this (as ROOT) on the target machine
    // and sends the value to the vendor, who issues a license bound to it.
    // MUST be root: the fingerprint uses root-only DMI ids; a non-root value would
    // differ from what the service computes → the license would never match.
    if (cli.isSet("print-fingerprint")) {
        if (geteuid() != 0) {
            std::fprintf(stderr, "ERROR: run with sudo — the fingerprint uses root-only DMI "
                "identifiers; a non-root value will NOT match the service.\n");
            return 1;
        }
        const LicenseManager::FingerprintInfo fi = LicenseManager::fingerprintInfo();
        if (fi.fingerprint.isEmpty()) {
            std::fprintf(stderr, "ERROR: cannot compute a hardware fingerprint on this host "
                "(no machine-id / DMI / MAC).\n");
            return 1;
        }
        if (!fi.strong)
            std::fprintf(stderr, "WARNING: no DMI hardware anchor (product UUID/serial) present; "
                "the node-lock relies on machine-id + MAC (stable, but weaker).\n");
        std::printf("%s\n", fi.fingerprint.toUtf8().constData());
        return 0;
    }

    // --check-license: verify the installed license and report (operator + tests).
    if (cli.isSet("check-license")) {
        if (geteuid() != 0)
            std::fprintf(stderr, "NOTE: not root — fingerprint may differ from the service's.\n");
        const LicenseStatus lic = LicenseManager::check(cli.value("license"));
        std::printf("configured: %s\nvalid: %s\nreason: %s\nfingerprint: %s\n",
            lic.configured ? "yes" : "no", lic.valid ? "yes" : "no",
            lic.reason.toUtf8().constData(), lic.fingerprint.toUtf8().constData());
        return lic.valid ? 0 : 3;
    }

    QDir().mkpath("/var/log/sentinel");
    QString logPath = cli.value("log-file");
    g_logFile = new QFile(logPath);
    g_logFile->open(QFile::Append | QFile::Text);
    if (g_logFile->isOpen()) g_logToStdout = false;   // file is the sink; never block on console
    qInstallMessageHandler(sentinelLogger);

    qInfo() << "SentinelFirewall v5 starting -" << QDateTime::currentDateTime().toString();
    qInfo() << "Commander: Claude Opus 4.8 + 5 specialist agents + dedicated PenTester Opus + RedTeam Opus";
    qInfo() << "Interface:" << cli.value("interface");
    qInfo() << "Home network:" << cli.value("network");

    if (geteuid() != 0) {
        qWarning() << "WARNING: Not running as root. eBPF/XDP loading may fail.";
        qWarning() << "Run with: sudo sentinel or grant CAP_NET_ADMIN capability.";
    }

    // ── License gate (anti-theft, hardware-locked) ──────────────────────────
    // A copied binary/appliance on different hardware computes a different
    // fingerprint, so its license no longer validates and we refuse to start.
    bool licenseOk = false;
    {
        LicenseStatus lic = LicenseManager::check(cli.value("license"));
        if (!lic.configured) {
            qInfo().noquote() << "[License] not configured — running unlocked (development build).";
            licenseOk = true;
        } else if (!lic.valid) {
            qCritical().noquote() << "[License] REFUSING TO START — " + lic.reason;
            qCritical().noquote() << "[License] this machine's fingerprint: " + lic.fingerprint;
            qCritical().noquote() << "[License] obtain a license for that fingerprint and place it at "
                                     "/etc/sentinel/license.key";
            if (g_logFile) { g_logFile->close(); delete g_logFile; }
            return 3;
        } else {
            qInfo().noquote() << QString("[License] valid — licensed to %1%2")
                .arg(lic.customer, lic.expires.isValid()
                     ? QString(" (expires %1)").arg(lic.expires.toString(Qt::ISODate))
                     : QString(" (perpetual)"));
            // Anti-theft robustness advisory (non-blocking): if this host has no
            // strong DMI anchor (product UUID/serial), the node-lock rests on
            // machine-id + MAC and is weaker against cloning. Surface it in the log.
            if (!LicenseManager::fingerprintInfo().strong)
                qWarning().noquote() << "[License] WEAK hardware lock — no DMI product UUID/serial "
                                        "on this host; node-lock relies on machine-id + MAC.";
            licenseOk = true;
        }
    }

    FirewallEngine engine;
    engine.setInterface(cli.value("interface"));
    engine.setHomeNetwork(cli.value("network"));

    // BUG #6 fix — bridge FirewallEngine::logMessage signal (used by all
    // engines via emit logMessage("INFO", "...")) into the qt log handler
    // chain (qInfo / qWarning / qCritical) which sentinelLogger() above
    // writes to /var/log/sentinel/sentinel.log. Without this connection,
    // every engine's emit logMessage call goes to /dev/null — which is
    // why the log file was only showing main.cpp's startup banners.
    QObject::connect(&engine, &FirewallEngine::logMessage,
                     [](const QString& level, const QString& msg) {
        if (level == "ERROR")      qCritical().noquote() << msg;
        else if (level == "WARN")  qWarning().noquote()  << msg;
        else                        qInfo().noquote()     << msg;
    });

    QString configPath = cli.value("config");
    if (QFile::exists(configPath))
        engine.loadConfig(configPath);

    // Defense-in-depth: never start the engine if the gate wasn't satisfied
    // (guards against a future refactor accidentally dropping the early return).
    if (!licenseOk) {
        qCritical() << "[License] gate not satisfied — refusing to start.";
        if (g_logFile) { g_logFile->close(); delete g_logFile; }
        return 3;
    }

    if (!engine.start()) {
        qCritical() << "FirewallEngine failed to start. Exiting.";
        if (g_logFile) { g_logFile->close(); delete g_logFile; }
        return 1;
    }

    QObject::connect(&app, &QCoreApplication::aboutToQuit, [&engine, configPath] {
        qInfo() << "Shutting down...";
        engine.stop();
        engine.saveConfig(configPath);
        qInfo() << "SentinelFirewall stopped cleanly.";
    });

    int ret = app.exec();
    if (g_logFile) { g_logFile->close(); delete g_logFile; }
    return ret;
}
