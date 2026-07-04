// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "SignatureUpdater.h"
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QFile>
#include <QDir>
#include <QProcess>
#include <QMutexLocker>
#include <QDateTime>
#include <QRegularExpression>
#include <QTextStream>

SignatureUpdater::SignatureUpdater(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_timer = new QTimer(this);
    m_timer->setInterval(6 * 60 * 60 * 1000);  
    connect(m_timer, &QTimer::timeout, this, &SignatureUpdater::scheduledUpdate);
}

SignatureUpdater::~SignatureUpdater() { stop(); }

void SignatureUpdater::start()
{
    m_running = true;
    m_timer->start();
    QDir().mkpath(rulesDirPath());
    emit logMessage("INFO", "[SigUpdater] Starting — will maintain 10,000+ signatures");
    updateAll();
}

void SignatureUpdater::stop()
{
    m_running = false;
    m_timer->stop();
}

void SignatureUpdater::scheduledUpdate() { if (m_running) updateAll(); }

void SignatureUpdater::updateAll()
{
    emit logMessage("INFO", "[SigUpdater] Updating all signature sources...");
    updateETOpen();
    updateSSLBL();
    updateFeodoTracker();
    purgeOldRules();
}

void SignatureUpdater::updateETOpen()
{
    QNetworkRequest req{QUrl(ET_OPEN_URL)};
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/5.0 suricata-update");
    req.setRawHeader("Accept-Encoding", "gzip");
    QNetworkReply* reply = m_nam->get(req);

    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[SigUpdater] ET Open fetch failed: " + reply->errorString());
            
            QProcess su;
            su.start("suricata-update");
            if (su.waitForFinished(120000)) {
                emit logMessage("INFO", "[SigUpdater] suricata-update fallback succeeded");
                reloadSuricata();
            } else {
                su.kill();
                su.waitForFinished(1000);
            }
            return;
        }
        
        QString tarPath = rulesDirPath() + "/emerging-all.rules.tar.gz";
        QFile f(tarPath);
        if (f.open(QFile::WriteOnly)) {
            f.write(reply->readAll());
            f.close();
        }
        
        QProcess::execute("tar", {"-xzf", tarPath, "-C", rulesDirPath()});

        int total = countRules(rulesDirPath() + "/emerging-all.rules");
        {
            QMutexLocker lk(&m_mutex);
            m_totalRules = total;
            m_lastUpdate = QDateTime::currentDateTime();
        }

        reloadSuricata();
        emit updateComplete(total, 0);
        emit logMessage("INFO", QString("[SigUpdater] ET Open: %1 rules loaded").arg(total));
    });
}

void SignatureUpdater::updateSSLBL()
{
    QNetworkRequest req{QUrl(SSLBL_URL)};
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/5.0");
    QNetworkReply* reply = m_nam->get(req);

    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) return;
        writeRulesFile(rulesDirPath() + "/sslbl-ja3.rules", reply->readAll());
        emit logMessage("INFO", "[SigUpdater] SSLBL JA3 rules updated");
    });
}

void SignatureUpdater::updateFeodoTracker()
{
    QNetworkRequest req{QUrl(FEODO_URL)};
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) return;
        writeRulesFile(rulesDirPath() + "/feodo-c2.rules", reply->readAll());
        emit logMessage("INFO", "[SigUpdater] Feodo Tracker C2 rules updated");
    });
}

QString SignatureUpdater::generateCVERule(const QString& cveId, const QString& description,
                                           double cvss, const QString& product,
                                           const QString& exploitPayload)
{
    QMutexLocker lk(&m_mutex);
    int sid = m_autoRulesSid++;
    lk.unlock();

    QString action = (cvss >= 9.0) ? "alert" : "alert";

    QString contentMatch;
    if (!exploitPayload.isEmpty()) {
        
        QString safe = exploitPayload;
        safe.replace("\"", "\\\"").replace(";","\\;").replace("|","\\|");
        contentMatch = QString("content:\"%1\"; ").arg(safe.left(80));
    } else {
        
        contentMatch = QString("content:\"%1\"; ").arg(cveId);
    }

    QString rule = QString(
        "%1 any any -> any any ("
        "msg:\"SentinelFW %2 CVSS=%.1f %3\"; "
        "%4"
        "reference:cve,%5; "
        "classtype:attempted-admin; "
        "sid:%6; rev:1; "
        "metadata:affected_product %7, cvss_score %.1f, sentinel_auto_generated 1;"
        ")"
    ).arg(action, cveId).arg(cvss).arg(description.left(60).replace('"','\''))
     .arg(contentMatch, cveId.section("CVE-", 1)).arg(sid)
     .arg(product.left(30)).arg(cvss);

    emit logMessage("INFO", QString("[SigUpdater] Auto-rule generated for %1 (CVSS=%.1f)")
                    .arg(cveId).arg(cvss));
    return rule;
}

bool SignatureUpdater::deployRule(const QString& rule)
{
    QFile f(CUSTOM_RULES);
    if (!f.open(QFile::Append | QFile::Text)) {
        emit logMessage("WARN", "[SigUpdater] Cannot write to " + QString(CUSTOM_RULES));
        return false;
    }
    QTextStream ts(&f);
    ts << "# Auto-generated " << QDateTime::currentDateTime().toString(Qt::ISODate) << "\n";
    ts << rule << "\n\n";
    f.close();

    bool ok = reloadSuricata();
    if (ok) emit ruleDeployed(rule);
    return ok;
}

bool SignatureUpdater::reloadSuricata()
{
    
    QProcess sc;
    sc.start("suricatasc", {"-c", "reload-rules"});
    if (sc.waitForFinished(10000) && sc.exitCode() == 0) {
        emit logMessage("INFO", "[SigUpdater] Suricata hot-reload successful");
        return true;
    } else if (sc.state() != QProcess::NotRunning) {
        sc.kill();
        sc.waitForFinished(1000);
    }
    
    QFile pidFile("/var/run/suricata/suricata.pid");
    if (pidFile.open(QFile::ReadOnly)) {
        int pid = pidFile.readAll().trimmed().toInt();
        if (pid > 0) QProcess::execute("kill", {"-SIGUSR2", QString::number(pid)});
        emit logMessage("INFO", "[SigUpdater] Suricata SIGUSR2 sent (pid=" + QString::number(pid) + ")");
        return true;
    }
    emit logMessage("WARN", "[SigUpdater] Suricata reload failed — rules will load on next restart");
    return false;
}

void SignatureUpdater::writeRulesFile(const QString& path, const QByteArray& data)
{
    QFile f(path);
    if (f.open(QFile::WriteOnly)) {
        f.write(data);
        f.close();
    }
}

int SignatureUpdater::countRules(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return 0;
    int count = 0;
    QTextStream ts(&f);
    while (!ts.atEnd()) {
        QString line = ts.readLine();
        if (!line.startsWith('#') && !line.trimmed().isEmpty()) count++;
    }
    return count;
}

void SignatureUpdater::purgeOldRules(int retentionDays)
{
    
    QDir dir(rulesDirPath());
    QDateTime cutoff = QDateTime::currentDateTime().addDays(-retentionDays);
    for (const QFileInfo& fi : dir.entryInfoList({"*.tar.gz","*.tar.bz2"}, QDir::Files)) {
        if (fi.lastModified() < cutoff) {
            QFile::remove(fi.absoluteFilePath());
            emit logMessage("DEBUG", "[SigUpdater] Purged: " + fi.fileName());
        }
    }
}

int SignatureUpdater::totalRulesLoaded() const
{
    QMutexLocker lk(&m_mutex);
    return m_totalRules;
}

QVariantMap SignatureUpdater::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_rules",      m_totalRules},
        {"last_update",      m_lastUpdate.toString(Qt::ISODate)},
        {"auto_rules_sid",   m_autoRulesSid - 9000000},
        {"rules_dir",        rulesDirPath()},
    };
}

void SignatureUpdater::onETOpenReply()
{
    
}
