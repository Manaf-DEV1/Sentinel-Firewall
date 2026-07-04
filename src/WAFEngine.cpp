#include "WAFEngine.h"
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>

WAFEngine::WAFEngine(QObject* parent) : QObject(parent) {}
WAFEngine::~WAFEngine() { stop(); }

void WAFEngine::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO",
        QString("[WAF] Started - blocking=%1 threshold=%2 (OWASP CRS-style scoring)")
            .arg(m_blocking ? "yes" : "no").arg(m_blockThreshold));
}

void WAFEngine::stop() { m_running = false; }
bool WAFEngine::isRunning() const { return m_running; }
void WAFEngine::setBlockingMode(bool b) { m_blocking = b; }
void WAFEngine::setBlockThreshold(int t) { m_blockThreshold = t; }

int WAFEngine::scoreSQLi(const QString& s) const
{
    int score = 0;
    QString lower = s.toLower();
    static QRegularExpression unionRe(R"((?:union(?:\s|/\*.*?\*/)+(?:all\s+)?select))", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression orRe(R"((?:\s|^)(or|and)\s+\d+\s*(?:=|<|>)\s*\d+)", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression sleepRe(R"((sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\()", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression infoSchemaRe(R"(information_schema\.|sysobjects|sys\.tables)", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression commentRe(R"(--\s|#\s|/\*.*?\*/)");
    static QRegularExpression unionVar(R"(unhex|char\(\s*\d+\s*\)|0x[0-9a-fA-F]{8,})");
    if (unionRe.match(s).hasMatch()) score += 5;
    if (orRe.match(s).hasMatch())    score += 3;
    if (sleepRe.match(s).hasMatch()) score += 5;
    if (infoSchemaRe.match(s).hasMatch()) score += 4;
    if (commentRe.match(s).hasMatch()) score += 2;
    if (unionVar.match(s).hasMatch()) score += 3;
    if (lower.contains("' or '1'='1") || lower.contains("\" or \"1\"=\"1")) score += 5;
    if (lower.contains("union select null") || lower.contains("union all select")) score += 5;
    return score;
}

int WAFEngine::scoreXSS(const QString& s) const
{
    int score = 0;
    QString lower = s.toLower();
    static QRegularExpression scriptRe(R"(<script[^>]*>|<\/script>)", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression eventRe(R"(\bon(?:click|load|error|mouse|focus|key)\s*=)", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression javaScriptUriRe(R"(javascript\s*:|data\s*:[^,]*base64)", QRegularExpression::CaseInsensitiveOption);
    static QRegularExpression iframeRe(R"(<iframe|<svg|<img[^>]+src\s*=\s*["']?javascript)", QRegularExpression::CaseInsensitiveOption);
    if (scriptRe.match(s).hasMatch())     score += 5;
    if (eventRe.match(s).hasMatch())      score += 4;
    if (javaScriptUriRe.match(s).hasMatch()) score += 4;
    if (iframeRe.match(s).hasMatch())     score += 4;
    if (lower.contains("alert(") || lower.contains("confirm(") || lower.contains("prompt(")) score += 3;
    if (lower.contains("document.cookie") || lower.contains("window.location")) score += 4;
    if (lower.contains("document.write") || lower.contains(".innerhtml")) score += 3;
    return score;
}

int WAFEngine::scoreLFI(const QString& s) const
{
    int score = 0;
    if (s.contains("../") || s.contains("..\\") || s.contains("%2e%2e")) score += 4;
    if (s.contains("/etc/passwd") || s.contains("/etc/shadow")) score += 5;
    if (s.contains("c:\\windows") || s.contains("\\boot.ini")) score += 4;
    if (s.contains("php://filter") || s.contains("php://input")) score += 5;
    if (s.contains("file://") || s.contains("expect://")) score += 4;
    if (s.contains("/proc/self/")) score += 4;
    return score;
}

int WAFEngine::scoreCommandInjection(const QString& s) const
{
    int score = 0;
    static QRegularExpression sepRe(R"((?:^|[\s'"`])(?:;|\|\||&&|\$\(|`)\s*(?:cat|wget|curl|nc|netcat|bash|sh|cmd\s|powershell|ping)\s)", QRegularExpression::CaseInsensitiveOption);
    if (sepRe.match(s).hasMatch()) score += 5;
    if (s.contains("$(", Qt::CaseInsensitive) || s.contains("$IFS")) score += 4;
    if (s.contains("|nc ") || s.contains("|wget ") || s.contains("|curl ")) score += 5;
    if (s.contains("/bin/sh") || s.contains("/bin/bash")) score += 4;
    return score;
}

int WAFEngine::scoreSSRF(const QString& s) const
{
    int score = 0;
    if (s.contains("169.254.169.254")) score += 5;
    if (s.contains("metadata.google.internal") || s.contains("metadata.aws")) score += 5;
    if (s.contains("127.0.0.1") || s.contains("localhost") || s.contains("0.0.0.0")) score += 3;
    if (s.contains("[::1]") || s.contains("0177.0.0.1")) score += 4;
    if (s.contains("file:///") || s.contains("gopher://") || s.contains("dict://")) score += 4;
    if (s.contains("internal-") || s.contains(".internal/")) score += 3;
    return score;
}

int WAFEngine::scoreSSTI(const QString& s) const
{
    int score = 0;
    if (s.contains("{{") && s.contains("}}")) score += 4;
    if (s.contains("${") && s.contains("}"))  score += 3;
    if (s.contains("<%=") || s.contains("%>")) score += 3;
    if (s.contains("__class__") || s.contains("__mro__") || s.contains("__subclasses__")) score += 5;
    if (s.contains("Runtime.getRuntime") || s.contains("ProcessBuilder")) score += 5;
    return score;
}

int WAFEngine::scorePathTraversal(const QString& s) const
{
    int score = 0;
    int dotsCount = s.count("../") + s.count("..\\");
    if (dotsCount >= 1) score += 2;
    if (dotsCount >= 3) score += 3;
    if (dotsCount >= 5) score += 5;
    if (s.contains("%252e%252e") || s.contains("..%2f")) score += 4;
    return score;
}

int WAFEngine::scoreXXE(const QString& s) const
{
    int score = 0;
    if (s.contains("<!DOCTYPE", Qt::CaseInsensitive) && s.contains("<!ENTITY", Qt::CaseInsensitive)) score += 5;
    if (s.contains("SYSTEM \"file://", Qt::CaseInsensitive)) score += 5;
    if (s.contains("SYSTEM \"http://", Qt::CaseInsensitive)) score += 4;
    if (s.contains("&xxe;") || s.contains("&pe;")) score += 5;
    return score;
}

QList<WAFDetection> WAFEngine::inspectRequest(const WAFRequest& req)
{
    QList<WAFDetection> result;

    QStringList allInputs;
    allInputs.append(req.uri);
    allInputs.append(req.body);
    for (auto it = req.headers.constBegin(); it != req.headers.constEnd(); ++it)
        allInputs.append(it.value());
    for (auto it = req.params.constBegin(); it != req.params.constEnd(); ++it)
        allInputs.append(it.value());

    QString joined = allInputs.join(" ");

    auto add = [&](WAFAttackType t, const QString& name, int score, const QString& field) {
        if (score < 3) return;
        WAFDetection d;
        d.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        d.attack = t;
        d.attackName = name;
        d.severity = score >= 8 ? "CRITICAL" : (score >= 5 ? "HIGH" : "MEDIUM");
        d.matchedField = field;
        d.matchedPattern = joined.left(120);
        d.score = score;
        d.sourceIp = req.sourceIp;
        d.uri = req.uri;
        d.detectedAt = QDateTime::currentDateTimeUtc();
        d.blocked = m_blocking && score >= m_blockThreshold;
        result.append(d);
    };

    add(WAFAttackType::SQLI,              "SQLi",              scoreSQLi(joined), "all");
    add(WAFAttackType::XSS,               "XSS",               scoreXSS(joined),  "all");
    add(WAFAttackType::LFI,               "LFI",               scoreLFI(joined),  "all");
    add(WAFAttackType::COMMAND_INJECTION, "Command Injection", scoreCommandInjection(joined), "all");
    add(WAFAttackType::SSRF,              "SSRF",              scoreSSRF(joined), "all");
    add(WAFAttackType::SSTI,              "SSTI",              scoreSSTI(joined), "all");
    add(WAFAttackType::PATH_TRAVERSAL,    "Path Traversal",    scorePathTraversal(joined), "all");
    add(WAFAttackType::XXE,               "XXE",               scoreXXE(joined),  "all");

    {
        QMutexLocker lk(&m_mutex);
        for (const WAFDetection& d : result) {
            m_detections.append(d);
            while (m_detections.size() > 1000) m_detections.removeFirst();
            m_total++;
            if (d.blocked) m_blocked++;
        }
    }

    for (const WAFDetection& d : result) {
        emit attackDetected(d);
        if (d.blocked) emit requestBlocked(d);
        if (d.severity == "CRITICAL" || d.severity == "HIGH") {
            emit logMessage(d.severity == "CRITICAL" ? "CRIT" : "WARN",
                QString("[WAF] %1 attack from %2 score=%3 %4 uri=%5")
                    .arg(d.attackName, d.sourceIp).arg(d.score)
                    .arg(d.blocked ? "BLOCKED" : "logged")
                    .arg(d.uri.left(100)));
        }
    }
    return result;
}

QList<WAFDetection> WAFEngine::recentDetections(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_detections.size() <= limit) return m_detections;
    return m_detections.mid(m_detections.size() - limit);
}

QVariantMap WAFEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_detections"] = (qulonglong)m_total;
    m["blocked"]          = (qulonglong)m_blocked;
    m["blocking_mode"]    = m_blocking;
    m["block_threshold"]  = m_blockThreshold;
    return m;
}
