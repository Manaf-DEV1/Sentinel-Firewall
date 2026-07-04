#include "EmailDLP.h"
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QFileInfo>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>
#include <QEventLoop>
#include <QTimer>

EmailDLP::EmailDLP(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_dlpPatterns = {
        R"(\b(?:\d[ -]*?){13,16}\b)",
        R"(\b\d{3}-\d{2}-\d{4}\b)",
        R"((?i)password\s*[:=]\s*\S{8,})",
        R"((?i)api[_\s-]?key\s*[:=]\s*[\w-]{20,})",
        R"((?i)bearer\s+[A-Za-z0-9\-_\.]{20,})",
        R"(-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----)",
        R"((?i)classified|confidential|secret|internal\s+only|restricted)"
    };
}

EmailDLP::~EmailDLP() { stop(); }

void EmailDLP::setRspamdEndpoint(const QString& u) { m_rspamdUrl = u; }
void EmailDLP::setDLPPatterns(const QStringList& p) { m_dlpPatterns = p; }
void EmailDLP::setBlockThreshold(double t) { m_blockThreshold = t; }

bool EmailDLP::probeRspamd()
{
    QNetworkRequest req{QUrl(m_rspamdUrl.split("/check")[0] + "/ping")};
    QNetworkReply* reply = m_nam->get(req);
    QEventLoop loop;
    QTimer t;
    t.setSingleShot(true);
    connect(&t, &QTimer::timeout, &loop, &QEventLoop::quit);
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    t.start(2000);
    loop.exec();
    bool ok = reply->error() == QNetworkReply::NoError;
    reply->deleteLater();
    return ok;
}

void EmailDLP::start()
{
    if (m_running) return;
    m_running = true;
    m_rspamdOk = probeRspamd();
    emit logMessage("INFO",
        QString("[EmailDLP] Started rspamd=%1 endpoint=%2 dlp_patterns=%3 threshold=%4")
            .arg(m_rspamdOk ? "yes" : "no").arg(m_rspamdUrl)
            .arg(m_dlpPatterns.size()).arg(m_blockThreshold));
    if (!m_rspamdOk) {
        emit logMessage("WARN", "[EmailDLP] rspamd not reachable - install: apt install rspamd; systemctl start rspamd");
    }
}

void EmailDLP::stop() { m_running = false; }
bool EmailDLP::isRunning() const { return m_running; }

QStringList EmailDLP::scanForDLPPatterns(const QString& content)
{
    QStringList matches;
    for (const QString& pattern : m_dlpPatterns) {
        QRegularExpression re(pattern);
        auto it = re.globalMatch(content);
        int count = 0;
        while (it.hasNext() && count < 5) {
            auto m = it.next();
            QString matched = m.captured(0);
            QString redacted = matched.left(8) + "***";
            matches.append(QString("Pattern '%1' matched: %2")
                .arg(pattern.left(40)).arg(redacted));
            count++;
        }
    }
    return matches;
}

EmailDLPVerdict EmailDLP::scanRawEmail(const QByteArray& rfc822, const QString& from, const QStringList& to)
{
    EmailDLPVerdict v;
    v.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    v.fromAddr = from;
    v.toAddrs = to;
    v.processedAt = QDateTime::currentDateTimeUtc();

    QString content = QString::fromUtf8(rfc822);
    int subjIdx = content.indexOf("Subject:", 0, Qt::CaseInsensitive);
    if (subjIdx >= 0) {
        int eol = content.indexOf('\n', subjIdx);
        v.subject = content.mid(subjIdx + 8, eol - subjIdx - 8).trimmed();
    }

    v.dlpMatches = scanForDLPPatterns(content);

    if (m_rspamdOk) {
        QNetworkRequest req{QUrl(m_rspamdUrl)};
        req.setHeader(QNetworkRequest::ContentTypeHeader, "application/octet-stream");
        req.setRawHeader("From", from.toUtf8());
        req.setRawHeader("Rcpt", to.join(",").toUtf8());
        QNetworkReply* reply = m_nam->post(req, rfc822);
        QEventLoop loop;
        QTimer t;
        t.setSingleShot(true);
        connect(&t, &QTimer::timeout, &loop, &QEventLoop::quit);
        connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
        t.start(8000);
        loop.exec();
        if (reply->error() == QNetworkReply::NoError) {
            QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
            QJsonObject o = doc.object();
            v.rspamdScore = o.value("score").toDouble();
            QJsonObject symbols = o.value("symbols").toObject();
            for (auto it = symbols.begin(); it != symbols.end(); ++it) {
                v.rspamdSymbols.append(it.key());
            }
        }
        reply->deleteLater();
    }

    if (v.rspamdScore >= m_blockThreshold || !v.dlpMatches.isEmpty()) {
        v.action = "BLOCK";
        v.reason = !v.dlpMatches.isEmpty() ?
            QString("DLP: %1 sensitive patterns matched").arg(v.dlpMatches.size()) :
            QString("Rspamd score %1 >= threshold %2").arg(v.rspamdScore).arg(m_blockThreshold);
    } else if (v.rspamdScore >= m_blockThreshold * 0.5) {
        v.action = "QUARANTINE";
        v.reason = QString("Suspicious score %1").arg(v.rspamdScore);
    } else {
        v.action = "ALLOW";
    }

    {
        QMutexLocker lk(&m_mutex);
        m_verdicts.append(v);
        while (m_verdicts.size() > 500) m_verdicts.removeFirst();
        m_total++;
        if (v.action == "BLOCK") m_blocked++;
    }
    emit newVerdict(v);
    if (v.action == "BLOCK") {
        emit blocked(v);
        emit logMessage("WARN",
            QString("[EmailDLP] BLOCKED from=%1 subj=%2 reason=%3")
                .arg(from).arg(v.subject.left(60)).arg(v.reason));
    }
    return v;
}

EmailDLPVerdict EmailDLP::scanAttachment(const QString& filePath, const QString& fromCtx)
{
    EmailDLPVerdict v;
    v.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    v.fromAddr = fromCtx;
    v.attachmentNames.append(QFileInfo(filePath).fileName());
    v.processedAt = QDateTime::currentDateTimeUtc();
    QFile f(filePath);
    if (f.open(QFile::ReadOnly)) {
        QByteArray data = f.read(2 * 1024 * 1024);
        f.close();
        v.dlpMatches = scanForDLPPatterns(QString::fromUtf8(data));
    }
    if (!v.dlpMatches.isEmpty()) {
        v.action = "BLOCK";
        v.reason = QString("Attachment contains %1 DLP-flagged patterns").arg(v.dlpMatches.size());
    } else {
        v.action = "ALLOW";
    }
    {
        QMutexLocker lk(&m_mutex);
        m_verdicts.append(v);
        while (m_verdicts.size() > 500) m_verdicts.removeFirst();
        m_total++;
        if (v.action == "BLOCK") m_blocked++;
    }
    emit newVerdict(v);
    if (v.action == "BLOCK") emit blocked(v);
    return v;
}

QList<EmailDLPVerdict> EmailDLP::recentVerdicts(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_verdicts.size() <= limit) return m_verdicts;
    return m_verdicts.mid(m_verdicts.size() - limit);
}

QVariantMap EmailDLP::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_processed"] = (qulonglong)m_total;
    m["blocked"]         = (qulonglong)m_blocked;
    m["rspamd_available"]= m_rspamdOk;
    m["dlp_patterns"]    = m_dlpPatterns.size();
    m["block_threshold"] = m_blockThreshold;
    return m;
}
