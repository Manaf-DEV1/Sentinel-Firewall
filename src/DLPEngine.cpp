// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "DLPEngine.h"
#include <QMutexLocker>
#include <QFile>
#include <QTextStream>
#include <QtMath>
#include <QFileInfo>
#include <QDateTime>

DLPEngine::DLPEngine(QObject* parent) : QObject(parent)
{
    loadBuiltinPatterns();
}

void DLPEngine::loadBuiltinPatterns()
{
    auto add = [&](const char* id, const char* name, const char* rx,
                   DLPSeverity sev, const char* cat, const char* mitre = "T1048") {
        DLPPattern p;
        p.id       = id;
        p.name     = name;
        p.regex    = QRegularExpression(rx);
        p.severity = sev;
        p.category = cat;
        p.mitreTechnique = mitre;
        m_patterns.append(p);
    };

    add("DLP001", "Email Address",
        R"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})",
        DLPSeverity::LOW, "PII");

    add("DLP002", "US Social Security Number",
        R"(\b(?!000|666|9\d{2})\d{3}[- ]\d{2}[- ]\d{4}\b)",
        DLPSeverity::CRITICAL, "PII");

    add("DLP003", "US Phone Number",
        R"(\b(\+1[\-\s]?)?\(?\d{3}\)?[\-\s]?\d{3}[\-\s]?\d{4}\b)",
        DLPSeverity::LOW, "PII");

    add("DLP004", "UK National Insurance Number",
        R"(\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b)",
        DLPSeverity::HIGH, "PII");

    add("DLP005", "Passport Number (generic)",
        R"(\b[A-Z]{1,2}[0-9]{6,9}\b)",
        DLPSeverity::MEDIUM, "PII");

    add("DLP010", "Qatar National ID (QID)",
        R"(\b[23]\d{10}\b)",
        DLPSeverity::CRITICAL, "Government", "T1048");

    add("DLP011", "Qatar IBAN",
        R"(\bQA\d{2}[A-Z]{4}[0-9A-Z]{21}\b)",
        DLPSeverity::HIGH, "Financial");

    add("DLP012", "Qatar Vehicle Registration",
        R"(\b[0-9]{1,6}[A-Z]{0,2}\s?QA\b)",
        DLPSeverity::MEDIUM, "Government");

    add("DLP020", "Visa Credit Card",
        R"(\b4[0-9]{12}(?:[0-9]{3})?\b)",
        DLPSeverity::CRITICAL, "Financial");

    add("DLP021", "Mastercard",
        R"(\b(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)[0-9]{12}\b)",
        DLPSeverity::CRITICAL, "Financial");

    add("DLP022", "American Express",
        R"(\b3[47][0-9]{13}\b)",
        DLPSeverity::CRITICAL, "Financial");

    add("DLP023", "Generic IBAN",
        R"(\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}(?:[A-Z0-9]?){0,16}\b)",
        DLPSeverity::HIGH, "Financial");

    add("DLP024", "SWIFT/BIC Code",
        R"(\b[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b)",
        DLPSeverity::MEDIUM, "Financial");

    add("DLP025", "Routing + Account Number pair",
        R"(routing[:\s]+\d{9}.*account[:\s]+\d{8,17})",
        DLPSeverity::CRITICAL, "Financial");

    add("DLP030", "AWS Access Key",
        R"(\bAKIA[0-9A-Z]{16}\b)",
        DLPSeverity::CRITICAL, "Credential", "T1552.001");

    add("DLP031", "AWS Secret Key",
        R"(\b[0-9a-zA-Z/+]{40}\b)",
        DLPSeverity::HIGH, "Credential", "T1552.001");

    add("DLP032", "GitHub Personal Access Token",
        R"(\bghp_[0-9a-zA-Z]{36}\b)",
        DLPSeverity::CRITICAL, "Credential", "T1552.001");

    add("DLP033", "Generic API Key pattern",
        R"((?i)api[_\-]?key[:\s=]+['""]?[0-9a-zA-Z]{20,64})",
        DLPSeverity::HIGH, "Credential", "T1552.001");

    add("DLP034", "Password in cleartext",
        R"((?i)password[:\s=]+['""]?.{8,64})",
        DLPSeverity::HIGH, "Credential", "T1552");

    add("DLP035", "Private key header",
        R"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)",
        DLPSeverity::CRITICAL, "Credential", "T1552.004");

    add("DLP036", "JWT token",
        R"(\beyJ[A-Za-z0-9+/=]{10,}\.[A-Za-z0-9+/=]{10,}\.[A-Za-z0-9+/=\-_]{10,}\b)",
        DLPSeverity::HIGH, "Credential", "T1528");

    add("DLP037", "Bearer token",
        R"((?i)bearer\s+[a-zA-Z0-9._\-]{20,500})",
        DLPSeverity::HIGH, "Credential", "T1528");

    add("DLP040", "ICD-10 Medical Code",
        R"(\b[A-TV-Z][0-9][0-9AB]\.?[0-9A-TV-Z]{0,4}\b)",
        DLPSeverity::HIGH, "Health");

    add("DLP041", "Drug name with dosage",
        R"((?i)(metformin|warfarin|lisinopril|atorvastatin|amoxicillin)\s+\d+\s*mg)",
        DLPSeverity::MEDIUM, "Health");

    add("DLP050", "Database connection string",
        R"((?i)(mysql|postgresql|mongodb|redis|mssql):\/\/[^\s]{10,200})",
        DLPSeverity::CRITICAL, "Credential", "T1552");

    add("DLP051", "IPv4 private address bulk",
        R"((?:192\.168\.|10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)\d{1,3}\.\d{1,3})",
        DLPSeverity::LOW, "Network");

    add("DLP052", "Source code repository marker",
        R"((?i)(\.git|\.svn|node_modules|__pycache__|\.env)\/)",
        DLPSeverity::MEDIUM, "IP");

    add("DLP060", "Classified marking",
        R"((?i)(TOP SECRET|SECRET|CONFIDENTIAL|RESTRICTED|FOUO|NOFORN))",
        DLPSeverity::CRITICAL, "Government");

    add("DLP061", "EU VAT number",
        R"(\b[A-Z]{2}[0-9A-Z]{8,12}\b)",
        DLPSeverity::MEDIUM, "Financial");

    add("DLP062", "Tax ID / EIN",
        R"(\b\d{2}-\d{7}\b)",
        DLPSeverity::HIGH, "Government");

    add("DLP070", "Bitcoin address",
        R"(\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b)",
        DLPSeverity::MEDIUM, "Financial");

    add("DLP071", "Ethereum address",
        R"(\b0x[a-fA-F0-9]{40}\b)",
        DLPSeverity::MEDIUM, "Financial");

    add("DLP072", "Crypto private key (hex)",
        R"(\b[a-fA-F0-9]{64}\b)",
        DLPSeverity::CRITICAL, "Credential");

    emit logMessage("INFO", QString("[DLP] %1 patterns loaded").arg(m_patterns.size()));
}

bool DLPEngine::inspectPayload(const QByteArray& payload,
                                const QString& srcIP, const QString& dstIP,
                                int dstPort, const QString& proto)
{
    if (payload.isEmpty() || isExcluded(srcIP)) return false;

    QMutexLocker lk(&m_mutex);
    m_inspected++;
    bool violated = false;

    QString text = QString::fromUtf8(payload);
    
    if (text.contains(QChar::ReplacementCharacter))
        text = QString::fromLatin1(payload);

    QString decoded;
    QRegularExpression b64rx("[A-Za-z0-9+/]{40,}={0,2}");
    auto b64it = b64rx.globalMatch(text);
    while (b64it.hasNext()) {
        QString b64 = b64it.next().captured();
        QByteArray dec = QByteArray::fromBase64(b64.toLatin1());
        if (!dec.isEmpty()) decoded += QString::fromLatin1(dec) + " ";
    }
    QString combined = text + " " + decoded;

    if (payload.size() > 4096) {
        double entropy = calculateEntropy(payload);
        if (entropy > 7.2) {  
            DLPAlert alert;
            alert.patternId   = "DLP_ENTROPY";
            alert.patternName = "High-entropy data exfiltration";
            alert.category    = "Exfiltration";
            alert.severity    = DLPSeverity::HIGH;
            alert.srcIP       = srcIP;
            alert.dstIP       = dstIP;
            alert.dstPort     = dstPort;
            alert.protocol    = proto;
            alert.matchedData = QString("entropy=%.2f size=%1").arg(payload.size()).arg(entropy);
            alert.matchCount  = 1;
            alert.timestamp   = QDateTime::currentDateTime();
            m_alerts.prepend(alert);
            while (m_alerts.size() > MAX_ALERTS) m_alerts.removeLast();
            m_violations++;
            violated = true;
            lk.unlock();
            emit dlpViolation(alert);
            lk.relock();
        }
    }

    for (auto& pattern : m_patterns) {
        if (!pattern.enabled) continue;
        auto match = pattern.regex.match(combined);
        if (!match.hasMatch()) continue;

        pattern.matchCount++;
        m_violations++;
        violated = true;

        DLPAlert alert;
        alert.patternId   = pattern.id;
        alert.patternName = pattern.name;
        alert.category    = pattern.category;
        alert.severity    = pattern.severity;
        alert.srcIP       = srcIP;
        alert.dstIP       = dstIP;
        alert.dstPort     = dstPort;
        alert.protocol    = proto;
        alert.matchedData = redact(match.captured(0));
        alert.matchCount  = (int)pattern.matchCount;
        alert.timestamp   = QDateTime::currentDateTime();

        m_alerts.prepend(alert);
        while (m_alerts.size() > MAX_ALERTS) m_alerts.removeLast();
        lk.unlock();

        emit dlpViolation(alert);
        if (pattern.severity == DLPSeverity::CRITICAL)
            emit criticalDataExfil(srcIP, pattern.name, redact(match.captured(0)));

        lk.relock();
    }

    return violated;
}

bool DLPEngine::inspectFile(const QString& path, const QString& owner)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;

    QByteArray payload = f.read(10 * 1024 * 1024);
    return inspectPayload(payload, owner, "filesystem", 0, "FILE");
}

QString DLPEngine::redact(const QString& match) const
{
    
    const int n = match.length();
    if (n <= 8) return QString("*").repeated(n);
    // Reveal at most the first 2 + last 2 chars (never more than ~25% of the
    // secret) so the DLP alert/log itself doesn't leak most of a detected secret.
    const int head = qMin(2, n / 4);
    const int tail = qMin(2, n / 4);
    return match.left(head) + QString("*").repeated(n - head - tail) + match.right(tail);
}

bool DLPEngine::isExcluded(const QString& ip) const
{
    return m_exclusionIPs.contains(ip);
}

double DLPEngine::calculateEntropy(const QByteArray& data) const
{
    int freq[256] = {};
    for (unsigned char c : data) freq[(int)c]++;
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / data.size();
        entropy -= p * qLn(p) / qLn(2.0);
    }
    return entropy;
}

void DLPEngine::addPattern(const DLPPattern& p)
{
    QMutexLocker lk(&m_mutex);
    m_patterns.append(p);
}

void DLPEngine::removePattern(const QString& id)
{
    QMutexLocker lk(&m_mutex);
    m_patterns.erase(std::remove_if(m_patterns.begin(), m_patterns.end(),
        [&](const DLPPattern& p){ return p.id == id; }), m_patterns.end());
}

void DLPEngine::enablePattern(const QString& id, bool on)
{
    QMutexLocker lk(&m_mutex);
    for (auto& p : m_patterns) if (p.id == id) { p.enabled = on; break; }
}

void DLPEngine::addExclusionIP(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    m_exclusionIPs.insert(ip);
}

QList<DLPPattern> DLPEngine::allPatterns() const
{
    QMutexLocker lk(&m_mutex);
    return m_patterns;
}

QVariantList DLPEngine::recentAlerts(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_alerts.size()); i++) {
        const DLPAlert& a = m_alerts[i];
        out.append(QVariantMap{
            {"pattern_id",   a.patternId},
            {"name",         a.patternName},
            {"category",     a.category},
            {"severity",     (int)a.severity},
            {"src_ip",       a.srcIP},
            {"dst_ip",       a.dstIP},
            {"data",         a.matchedData},
            {"timestamp",    a.timestamp.toString(Qt::ISODate)},
        });
    }
    return out;
}

QVariantMap DLPEngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"patterns",    (int)m_patterns.size()},
        {"inspected",   m_inspected},
        {"violations",  m_violations},
        {"alerts",      (int)m_alerts.size()},
    };
}
