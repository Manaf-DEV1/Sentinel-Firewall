// ============================================================================
//  SentinelFirewall v9.14
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DarkwebMonitor.h"
#include "FirewallEngine.h"
#include "XDREngine.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "SecretStore.h"

#include <QNetworkRequest>
#include <QNetworkReply>
#include <QNetworkProxy>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QJsonValue>
#include <QMutexLocker>
#include <QUuid>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QTextStream>
#include <QHostAddress>


DarkwebMonitor::DarkwebMonitor(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);
    m_torNam = new QNetworkAccessManager(this);

    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &DarkwebMonitor::onPollTimer);

    m_cleanupTimer = new QTimer(this);
    connect(m_cleanupTimer, &QTimer::timeout, this, &DarkwebMonitor::onCleanupTimer);

    m_feeds = {
        {"Pastebin Archive",      "https://pastebin.com/archive",                       DarkwebSource::PASTEBIN, false, 60, {}},
        {"PSBDMP last dumps",     "https://psbdmp.ws/api/dump/last",                    DarkwebSource::PSBDMP,   false, 30, {}},
        {"Ghostbin recent",        "https://ghostbin.com/recent",                         DarkwebSource::GHOSTBIN, false, 120, {}}
    };
}

DarkwebMonitor::~DarkwebMonitor() { stop(); }

void DarkwebMonitor::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void DarkwebMonitor::setXDREngine(XDREngine* x)                    { m_xdr = x; }
void DarkwebMonitor::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void DarkwebMonitor::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void DarkwebMonitor::setSecretStore(SecretStore* s)                { m_secrets = s; }

void DarkwebMonitor::setHIBPApiKey(const QString& k)               { m_hibpKey = k; }
void DarkwebMonitor::setTelegramBotToken(const QString& t)          { m_telegramToken = t; }
void DarkwebMonitor::setTorProxy(const QString& host, int port)
{
    m_torHost = host;
    m_torPort = port;
    QNetworkProxy proxy(QNetworkProxy::Socks5Proxy, host, port);
    m_torNam->setProxy(proxy);
}
void DarkwebMonitor::enableTor(bool on)                              { m_torEnabled = on; }
void DarkwebMonitor::enableTelegram(bool on)                          { m_telegramEnabled = on; }

void DarkwebMonitor::setMonitoredDomains(const QStringList& d)         { m_domains = d; }
void DarkwebMonitor::setMonitoredKeywords(const QStringList& k)        { m_keywords = k; }
void DarkwebMonitor::setMonitoredEmailPatterns(const QStringList& p)   { m_emailPatterns = p; }
void DarkwebMonitor::setMonitoredIPRanges(const QStringList& c)        { m_ipRanges = c; }
void DarkwebMonitor::setTelegramChannels(const QStringList& c)         { m_telegramChannels = c; }
void DarkwebMonitor::setStealerLogPatterns(const QStringList& p)       { m_stealerPatterns = p; }
void DarkwebMonitor::addFeed(const DarkwebFeed& f)                      { m_feeds.append(f); }
void DarkwebMonitor::setPollIntervalMinutes(int min)                    { m_pollMinutes = min; }
void DarkwebMonitor::setPersistencePath(const QString& p)               { m_persistencePath = p; }
void DarkwebMonitor::setMaxHits(int n)                                   { m_maxHits = n; }
void DarkwebMonitor::setMaxHitAgeDays(int d)                             { m_maxHitAgeDays = d; }

bool DarkwebMonitor::isRunning() const                                   { return m_running; }


QString DarkwebMonitor::sourceToString(DarkwebSource s) const
{
    switch (s) {
        case DarkwebSource::HIBP:             return "HIBP";
        case DarkwebSource::PASTEBIN:         return "PASTEBIN";
        case DarkwebSource::GHOSTBIN:         return "GHOSTBIN";
        case DarkwebSource::PSBDMP:           return "PSBDMP";
        case DarkwebSource::TOR_ONION:        return "TOR_ONION";
        case DarkwebSource::TELEGRAM_CHANNEL: return "TELEGRAM";
        case DarkwebSource::STEALER_LOG:      return "STEALER_LOG";
        case DarkwebSource::BREACH_FORUM:     return "BREACH_FORUM";
        case DarkwebSource::DOXBIN:           return "DOXBIN";
        case DarkwebSource::LEAK_SITE:        return "LEAK_SITE";
        default:                                return "UNKNOWN";
    }
}


DarkwebSource DarkwebMonitor::stringToSource(const QString& s) const
{
    if (s == "HIBP")             return DarkwebSource::HIBP;
    if (s == "PASTEBIN")         return DarkwebSource::PASTEBIN;
    if (s == "GHOSTBIN")         return DarkwebSource::GHOSTBIN;
    if (s == "PSBDMP")           return DarkwebSource::PSBDMP;
    if (s == "TOR_ONION")        return DarkwebSource::TOR_ONION;
    if (s == "TELEGRAM")         return DarkwebSource::TELEGRAM_CHANNEL;
    if (s == "STEALER_LOG")      return DarkwebSource::STEALER_LOG;
    if (s == "BREACH_FORUM")     return DarkwebSource::BREACH_FORUM;
    if (s == "DOXBIN")           return DarkwebSource::DOXBIN;
    if (s == "LEAK_SITE")        return DarkwebSource::LEAK_SITE;
    return DarkwebSource::UNKNOWN_SOURCE;
}


QString DarkwebMonitor::severityToString(DarkwebSeverity s) const
{
    switch (s) {
        case DarkwebSeverity::CRITICAL: return "CRITICAL";
        case DarkwebSeverity::HIGH:     return "HIGH";
        case DarkwebSeverity::MEDIUM:   return "MEDIUM";
        case DarkwebSeverity::LOW:      return "LOW";
        case DarkwebSeverity::INFO:     return "INFO";
    }
    return "INFO";
}


DarkwebSeverity DarkwebMonitor::stringToSeverity(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "CRITICAL") return DarkwebSeverity::CRITICAL;
    if (u == "HIGH")     return DarkwebSeverity::HIGH;
    if (u == "MEDIUM")   return DarkwebSeverity::MEDIUM;
    if (u == "LOW")      return DarkwebSeverity::LOW;
    return DarkwebSeverity::INFO;
}


QString DarkwebMonitor::hashContext(const QString& s) const
{
    return QString::fromUtf8(
        QCryptographicHash::hash(s.toUtf8(), QCryptographicHash::Sha256).toHex().left(20));
}


bool DarkwebMonitor::ipInCidr(const QString& ip, const QString& cidr) const
{
    int slash = cidr.indexOf('/');
    if (slash < 0) return ip == cidr;
    QHostAddress net(cidr.left(slash));
    int prefix = cidr.mid(slash + 1).toInt();
    QHostAddress addr(ip);
    if (net.isNull() || addr.isNull()) return false;
    quint32 mask = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix));
    return (addr.toIPv4Address() & mask) == (net.toIPv4Address() & mask);
}


QStringList DarkwebMonitor::extractEmails(const QString& body) const
{
    QRegularExpression re("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}");
    QStringList out;
    auto it = re.globalMatch(body);
    while (it.hasNext()) {
        auto m = it.next();
        QString e = m.captured(0).toLower();
        if (!out.contains(e)) out.append(e);
    }
    return out;
}


QStringList DarkwebMonitor::extractIPs(const QString& body) const
{
    QRegularExpression re("\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b");
    QStringList out;
    auto it = re.globalMatch(body);
    while (it.hasNext()) {
        auto m = it.next();
        QString ip = m.captured(0);
        QHostAddress addr(ip);
        if (!addr.isNull() && !out.contains(ip)) out.append(ip);
    }
    return out;
}


QStringList DarkwebMonitor::extractDomains(const QString& body) const
{
    QRegularExpression re("\\b([a-z0-9-]+(?:\\.[a-z0-9-]+)+\\.[a-z]{2,})\\b",
                            QRegularExpression::CaseInsensitiveOption);
    QStringList out;
    auto it = re.globalMatch(body);
    while (it.hasNext()) {
        auto m = it.next();
        QString d = m.captured(1).toLower();
        if (!out.contains(d)) out.append(d);
    }
    return out;
}


void DarkwebMonitor::recordHit(DarkwebHit h)
{
    if (h.id.isEmpty()) h.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    if (!h.detectedAt.isValid()) h.detectedAt = QDateTime::currentDateTimeUtc();
    if (!h.firstSeenAt.isValid()) h.firstSeenAt = h.detectedAt;
    h.contextHash = hashContext(h.matchedTerm + "|" + h.sourceUrl + "|" + h.context);

    bool isNew = false;
    DarkwebHit snap;
    {
        QMutexLocker lk(&m_mutex);
        if (m_seenHashes.contains(h.contextHash)) {
            for (DarkwebHit& existing : m_hits) {
                if (existing.contextHash == h.contextHash) {
                    existing.occurrenceCount++;
                    existing.detectedAt = h.detectedAt;
                    snap = existing;
                    break;
                }
            }
        } else {
            m_seenHashes.insert(h.contextHash);
            m_hits.append(h);
            while (m_hits.size() > m_maxHits) {
                m_seenHashes.remove(m_hits.first().contextHash);
                m_hits.removeFirst();
            }
            m_totalHits++;
            if (h.source == DarkwebSource::HIBP)        m_breachesFound++;
            if (h.source == DarkwebSource::STEALER_LOG) m_stealersFound++;
            QString domain;
            QRegularExpression re("@([a-z0-9.-]+\\.[a-z]{2,})", QRegularExpression::CaseInsensitiveOption);
            auto mm = re.match(h.matchedTerm.toLower());
            if (mm.hasMatch()) domain = mm.captured(1);
            else if (m_domains.contains(h.matchedTerm)) domain = h.matchedTerm;
            if (!domain.isEmpty()) m_domainExposure[domain]++;
            isNew = true;
            snap = h;
        }
    }
    if (isNew) {
        emit newHit(snap);
        if (snap.severity == "CRITICAL") emit criticalHit(snap);
        emit logMessage(
            snap.severity == "CRITICAL" ? "CRIT" :
            snap.severity == "HIGH"     ? "WARN" : "INFO",
            QString("[Darkweb] %1 hit: term='%2' source=%3 url=%4")
                .arg(snap.severity, snap.matchedTerm, sourceToString(snap.source), snap.sourceUrl));
        forwardHit(snap);
    }
}


void DarkwebMonitor::forwardHit(const DarkwebHit& h)
{
    if (m_timeline) {
        QHash<QString, QString> meta;
        meta["source"]       = sourceToString(h.source);
        meta["source_url"]   = h.sourceUrl;
        meta["match_type"]   = h.matchType;
        meta["occurrences"]  = QString::number(h.occurrenceCount);
        m_timeline->recordEvent("DarkwebMonitor", "darkweb_hit",
            h.severity, "darkweb", h.matchedTerm,
            QString("[%1] %2 mentioned at %3: %4")
                .arg(sourceToString(h.source), h.matchedTerm, h.sourceUrl, h.context.left(200)),
            meta);
    }
    if (m_xdr && (h.severity == "CRITICAL" || h.severity == "HIGH")) {
        XDREvent e;
        e.id = "dw-" + h.id;
        e.sourceEngine = "DarkwebMonitor";
        e.eventType    = "darkweb_mention";
        e.severity     = h.severity;
        e.hostname     = h.matchedTerm;
        e.domain       = h.matchedTerm.contains('@') ? h.matchedTerm.section('@', 1, 1) : h.matchedTerm;
        e.mitreTactics    = QStringList() << "Reconnaissance" << "ResourceDevelopment";
        e.mitreTechniques = h.mitreTechniques;
        e.phase = KillChainPhase::RECON;
        e.description = QString("Darkweb mention of '%1' at %2: %3")
            .arg(h.matchedTerm, h.sourceUrl, h.context.left(200));
        e.ts = h.detectedAt;
        m_xdr->ingestStructuredEvent(e);
    }
    if (m_postExploit && h.severity == "CRITICAL") {
        PostExploitFinding pe;
        pe.id = "dw-" + h.id;
        pe.title = QString("Darkweb mention: %1").arg(h.matchedTerm);
        pe.severity = "CRITICAL";
        pe.phase = "Reconnaissance";
        pe.affectedComponent = h.matchedTerm;
        pe.attackChain = QString("Sensitive value (%1) leaked to darkweb at %2 (source=%3). "
                                   "Attackers may already be planning to use this for credential stuffing, "
                                   "OSINT-driven phishing, or supply-chain attack staging")
            .arg(h.matchedTerm, h.sourceUrl, sourceToString(h.source));
        pe.postExploitProof = h.context.left(500);
        pe.recommendedFix = "Rotate any credentials matching the leaked value; "
                              "monitor for credential stuffing against the leaked accounts; "
                              "review supply-chain partners exposed in the same dataset";
        pe.discoveredBy = "DarkwebMonitor";
        pe.mitreTactics = QStringList() << "Reconnaissance" << "ResourceDevelopment";
        pe.mitreTechniques = QStringList() << "T1589" << "T1593";
        pe.iocs = QStringList() << ("source:" + h.sourceUrl);
        if (h.matchedTerm.contains('@')) pe.iocs.append("email:" + h.matchedTerm);
        pe.discoveredAt = QDateTime::currentDateTimeUtc();
        m_postExploit->recordFinding(pe);
    }
}


void DarkwebMonitor::queryHIBPDomain(const QString& domain)
{
    QNetworkRequest req{QUrl(QString("https://haveibeenpwned.com/api/v3/breaches?domain=%1").arg(domain))};
    req.setRawHeader("hibp-api-key", m_hibpKey.toUtf8());
    req.setRawHeader("user-agent", "SentinelFirewall/v9.14");
    QNetworkReply* reply = m_nam->get(req);
    QString d = domain;
    connect(reply, &QNetworkReply::finished, this, [this, reply, d]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            emit logMessage("WARN",
                QString("[Darkweb] HIBP query failed for %1: %2").arg(d, reply->errorString()));
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray breaches = doc.array();
        for (const QJsonValue& v : breaches) {
            QJsonObject b = v.toObject();
            DarkwebHit h;
            h.sourceType = "HIBP";
            h.source = DarkwebSource::HIBP;
            h.sourceUrl = "https://haveibeenpwned.com/";
            h.matchedTerm = d;
            h.matchType = "DomainBreach";
            qint64 count = (qint64)b.value("PwnCount").toDouble();
            QString name = b.value("Name").toString();
            QString date = b.value("BreachDate").toString();
            h.context = QString("Breach: %1 (date=%2 affected_accounts=%3)").arg(name, date, QString::number(count));
            h.metadata["breach_name"]  = name;
            h.metadata["breach_date"]  = date;
            h.metadata["affected"]      = QString::number(count);
            h.metadata["is_sensitive"] = b.value("IsSensitive").toBool() ? "yes" : "no";
            if (count > 10000000)        { h.severity = "CRITICAL"; h.severityEnum = DarkwebSeverity::CRITICAL; h.severityScore = 95; }
            else if (count > 1000000)    { h.severity = "CRITICAL"; h.severityEnum = DarkwebSeverity::CRITICAL; h.severityScore = 85; }
            else if (count > 100000)     { h.severity = "HIGH";     h.severityEnum = DarkwebSeverity::HIGH;     h.severityScore = 70; }
            else                          { h.severity = "MEDIUM";   h.severityEnum = DarkwebSeverity::MEDIUM;   h.severityScore = 50; }
            h.mitreTechniques = QStringList() << "T1589.001" << "T1589.002";
            recordHit(h);
            emit breachDetected(d, name, count);
        }
        reply->deleteLater();
    });
}


void DarkwebMonitor::queryHIBPBreachedEmails(const QString& domain)
{
    QNetworkRequest req{QUrl(QString("https://haveibeenpwned.com/api/v3/breacheddomain/%1").arg(domain))};
    req.setRawHeader("hibp-api-key", m_hibpKey.toUtf8());
    req.setRawHeader("user-agent", "SentinelFirewall/v9.14");
    QNetworkReply* reply = m_nam->get(req);
    QString d = domain;
    connect(reply, &QNetworkReply::finished, this, [this, reply, d]() {
        if (reply->error() != QNetworkReply::NoError) {
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonObject obj = doc.object();
        int totalEmails = 0;
        for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
            QString account = it.key();
            QJsonArray breaches = it.value().toArray();
            DarkwebHit h;
            h.sourceType = "HIBP";
            h.source = DarkwebSource::HIBP;
            h.sourceUrl = "https://haveibeenpwned.com/breached-domain/" + d;
            h.matchedTerm = account + "@" + d;
            h.matchType = "BreachedEmail";
            QStringList breachNames;
            for (const QJsonValue& v : breaches) breachNames.append(v.toString());
            h.context = QString("Account %1@%2 in %3 breaches: %4")
                .arg(account, d).arg(breaches.size()).arg(breachNames.join(", "));
            h.severity = breaches.size() >= 3 ? "HIGH" : "MEDIUM";
            h.severityEnum = breaches.size() >= 3 ? DarkwebSeverity::HIGH : DarkwebSeverity::MEDIUM;
            h.severityScore = qMin(40 + breaches.size() * 10, 90);
            h.mitreTechniques = QStringList() << "T1589.001";
            h.metadata["breach_count"] = QString::number(breaches.size());
            h.metadata["breaches"]      = breachNames.join(";");
            recordHit(h);
            totalEmails++;
        }
        if (totalEmails > 0) {
            emit logMessage("WARN",
                QString("[Darkweb] HIBP found %1 breached emails on domain %2")
                    .arg(totalEmails).arg(d));
        }
        reply->deleteLater();
    });
}


bool DarkwebMonitor::matchAndRecord(const QString& body, DarkwebSource src,
                                      const QString& sourceUrl, const QString& matchedTerm,
                                      const QString& matchType, DarkwebSeverity severity)
{
    int idx = body.indexOf(matchedTerm, 0, Qt::CaseInsensitive);
    if (idx < 0) return false;
    DarkwebHit h;
    h.sourceType = sourceToString(src);
    h.source = src;
    h.sourceUrl = sourceUrl;
    h.matchedTerm = matchedTerm;
    h.matchType = matchType;
    h.context = body.mid(qMax(0, idx - 80), 260);
    h.severity = severityToString(severity);
    h.severityEnum = severity;
    switch (severity) {
        case DarkwebSeverity::CRITICAL: h.severityScore = 90; break;
        case DarkwebSeverity::HIGH:     h.severityScore = 70; break;
        case DarkwebSeverity::MEDIUM:   h.severityScore = 50; break;
        case DarkwebSeverity::LOW:      h.severityScore = 25; break;
        default:                          h.severityScore = 10;
    }
    h.mitreTechniques = QStringList() << "T1593" << "T1589";
    recordHit(h);
    return true;
}


void DarkwebMonitor::processFeedBody(const QString& body, DarkwebSource src, const QString& sourceUrl)
{
    for (const QString& d : m_domains) {
        matchAndRecord(body, src, sourceUrl, d, "DomainMention", DarkwebSeverity::HIGH);
    }
    for (const QString& kw : m_keywords) {
        matchAndRecord(body, src, sourceUrl, kw, "KeywordMatch", DarkwebSeverity::MEDIUM);
    }
    for (const QString& patternStr : m_emailPatterns) {
        QRegularExpression re(patternStr, QRegularExpression::CaseInsensitiveOption);
        auto it = re.globalMatch(body);
        while (it.hasNext()) {
            auto m = it.next();
            QString email = m.captured(0);
            DarkwebHit h;
            h.sourceType = sourceToString(src);
            h.source = src;
            h.sourceUrl = sourceUrl;
            h.matchedTerm = email;
            h.matchType = "EmailPattern";
            int idx = body.indexOf(email);
            h.context = body.mid(qMax(0, idx - 80), 260);
            h.severity = "HIGH";
            h.severityEnum = DarkwebSeverity::HIGH;
            h.severityScore = 75;
            h.mitreTechniques = QStringList() << "T1589.002";
            recordHit(h);
        }
    }
    if (!m_ipRanges.isEmpty()) {
        for (const QString& ip : extractIPs(body)) {
            for (const QString& cidr : m_ipRanges) {
                if (ipInCidr(ip, cidr)) {
                    DarkwebHit h;
                    h.sourceType = sourceToString(src);
                    h.source = src;
                    h.sourceUrl = sourceUrl;
                    h.matchedTerm = ip;
                    h.matchType = "IPRangeMatch";
                    int idx = body.indexOf(ip);
                    h.context = body.mid(qMax(0, idx - 80), 260);
                    h.metadata["cidr"] = cidr;
                    h.severity = "HIGH";
                    h.severityEnum = DarkwebSeverity::HIGH;
                    h.severityScore = 75;
                    h.mitreTechniques = QStringList() << "T1590";
                    recordHit(h);
                }
            }
        }
    }
    if (src == DarkwebSource::STEALER_LOG || src == DarkwebSource::TOR_ONION) {
        for (const QString& sp : m_stealerPatterns) {
            if (body.contains(sp, Qt::CaseInsensitive)) {
                matchAndRecord(body, DarkwebSource::STEALER_LOG, sourceUrl,
                                sp, "StealerLog", DarkwebSeverity::CRITICAL);
            }
        }
    }
}


void DarkwebMonitor::queryGenericFeed(const QNetworkRequest& reqIn, DarkwebSource src,
                                        const QString& sourceUrl, bool useTor)
{
    QNetworkRequest req = reqIn;
    if (!req.hasRawHeader("user-agent")) {
        req.setRawHeader("user-agent",
            "Mozilla/5.0 (compatible; SentinelFirewall/9.14; +https://sentinel)");
    }
    QNetworkAccessManager* nam = useTor ? m_torNam : m_nam;
    QNetworkReply* reply = nam->get(req);
    QString u = sourceUrl;
    connect(reply, &QNetworkReply::finished, this, [this, reply, src, u]() {
        if (reply->error() != QNetworkReply::NoError) {
            {
                QMutexLocker lk(&m_mutex);
                m_apiErrors++;
            }
            reply->deleteLater();
            return;
        }
        QString body = QString::fromUtf8(reply->readAll());
        processFeedBody(body, src, u);
        reply->deleteLater();
    });
}


void DarkwebMonitor::checkHIBPNow()
{
    if (m_hibpKey.isEmpty()) {
        emit logMessage("DEBUG", "[Darkweb] HIBP API key not configured - skipping breach check");
        return;
    }
    for (const QString& d : m_domains) {
        queryHIBPDomain(d);
        queryHIBPBreachedEmails(d);
    }
}


void DarkwebMonitor::checkPasteSitesNow()
{
    QDateTime now = QDateTime::currentDateTimeUtc();
    QList<DarkwebFeed> snapshot;
    {
        QMutexLocker lk(&m_mutex);
        snapshot = m_feeds;
    }
    for (DarkwebFeed& f : snapshot) {
        if (f.requiresTor && !m_torEnabled) continue;
        if (f.lastPolled.isValid() && f.lastPolled.secsTo(now) < f.pollMinutes * 60) continue;
        if (f.source == DarkwebSource::HIBP) continue;
        QNetworkRequest req{QUrl(f.url)};
        queryGenericFeed(req, f.source, f.url, f.requiresTor);
        f.lastPolled = now;
    }
    QMutexLocker lk(&m_mutex);
    m_feeds = snapshot;
}


void DarkwebMonitor::checkTorSourcesNow()
{
    if (!m_torEnabled) return;
    QList<DarkwebFeed> snapshot;
    {
        QMutexLocker lk(&m_mutex);
        snapshot = m_feeds;
    }
    QDateTime now = QDateTime::currentDateTimeUtc();
    int issued = 0;
    for (DarkwebFeed& f : snapshot) {
        if (!f.requiresTor) continue;
        if (f.lastPolled.isValid() && f.lastPolled.secsTo(now) < f.pollMinutes * 60) continue;
        QNetworkRequest req{QUrl(f.url)};
        queryGenericFeed(req, f.source, f.url, true);
        f.lastPolled = now;
        issued++;
    }
    QMutexLocker lk(&m_mutex);
    m_feeds = snapshot;
    if (issued > 0) {
        emit logMessage("INFO",
            QString("[Darkweb] Issued %1 Tor queries via %2:%3")
                .arg(issued).arg(m_torHost).arg(m_torPort));
    }
}


void DarkwebMonitor::queryTelegramChannel(const QString& channel)
{
    if (m_telegramToken.isEmpty()) return;
    QString url = QString("https://api.telegram.org/bot%1/getUpdates").arg(m_telegramToken);
    QNetworkRequest req{QUrl(url)};
    QNetworkReply* reply = m_nam->get(req);
    QString ch = channel;
    connect(reply, &QNetworkReply::finished, this, [this, reply, ch]() {
        if (reply->error() != QNetworkReply::NoError) {
            reply->deleteLater();
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        QJsonArray updates = doc.object().value("result").toArray();
        for (const QJsonValue& v : updates) {
            QJsonObject upd = v.toObject();
            QJsonObject msg = upd.value("channel_post").toObject();
            if (msg.isEmpty()) msg = upd.value("message").toObject();
            QString chatTitle = msg.value("chat").toObject().value("title").toString();
            if (!chatTitle.isEmpty() && chatTitle != ch) continue;
            QString text = msg.value("text").toString();
            if (text.isEmpty()) continue;
            processFeedBody(text, DarkwebSource::TELEGRAM_CHANNEL,
                              "https://t.me/" + ch);
        }
        reply->deleteLater();
    });
}


void DarkwebMonitor::checkTelegramNow()
{
    if (!m_telegramEnabled || m_telegramToken.isEmpty()) return;
    for (const QString& ch : m_telegramChannels) {
        queryTelegramChannel(ch);
    }
}


void DarkwebMonitor::queryStealerSource(const QString& url)
{
    bool isOnion = url.contains(".onion");
    QNetworkRequest req{QUrl(url)};
    queryGenericFeed(req, DarkwebSource::STEALER_LOG, url, isOnion);
}


void DarkwebMonitor::checkStealerDumpsNow()
{
    QList<DarkwebFeed> snapshot;
    {
        QMutexLocker lk(&m_mutex);
        snapshot = m_feeds;
    }
    for (const DarkwebFeed& f : snapshot) {
        if (f.source == DarkwebSource::STEALER_LOG) {
            queryStealerSource(f.url);
        }
    }
}


void DarkwebMonitor::checkAllNow()
{
    checkHIBPNow();
    checkPasteSitesNow();
    if (m_torEnabled) checkTorSourcesNow();
    if (m_telegramEnabled) checkTelegramNow();
    checkStealerDumpsNow();
}


void DarkwebMonitor::onPollTimer()
{
    if (!m_running) return;
    checkAllNow();
    QMutexLocker lk(&m_mutex);
    m_pollsCompleted++;
}


void DarkwebMonitor::onCleanupTimer()
{
    if (!m_running) return;
    QDateTime cutoff = QDateTime::currentDateTimeUtc().addDays(-m_maxHitAgeDays);
    int pruned = 0;
    {
        QMutexLocker lk(&m_mutex);
        for (int i = m_hits.size() - 1; i >= 0; --i) {
            if (m_hits[i].detectedAt < cutoff) {
                m_seenHashes.remove(m_hits[i].contextHash);
                m_hits.removeAt(i);
                pruned++;
            }
        }
    }
    if (pruned > 0) {
        emit logMessage("INFO",
            QString("[Darkweb] Pruned %1 hits older than %2 days")
                .arg(pruned).arg(m_maxHitAgeDays));
    }
    savePersistence();
}


bool DarkwebMonitor::savePersistence()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_persistencePath + ".tmp");
    if (!f.open(QFile::WriteOnly | QFile::Truncate | QFile::Text)) return false;
    QMutexLocker lk(&m_mutex);
    for (const DarkwebHit& h : m_hits) {
        QJsonObject o;
        o["id"]              = h.id;
        o["source_type"]     = h.sourceType;
        o["source_url"]      = h.sourceUrl;
        o["matched_term"]    = h.matchedTerm;
        o["match_type"]      = h.matchType;
        o["context"]         = h.context;
        o["context_hash"]    = h.contextHash;
        o["severity"]        = h.severity;
        o["severity_score"]  = h.severityScore;
        o["occurrences"]     = h.occurrenceCount;
        o["mitre"]           = QJsonArray::fromStringList(h.mitreTechniques);
        o["detected_at"]     = h.detectedAt.toString(Qt::ISODate);
        o["first_seen_at"]   = h.firstSeenAt.toString(Qt::ISODate);
        QJsonObject meta;
        for (auto it = h.metadata.constBegin(); it != h.metadata.constEnd(); ++it) {
            meta[it.key()] = it.value();
        }
        o["metadata"] = meta;
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
        f.write("\n");
    }
    f.flush();
    f.close();
    QFile::remove(m_persistencePath);
    QFile::rename(m_persistencePath + ".tmp", m_persistencePath);
    return true;
}


bool DarkwebMonitor::loadPersistence()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return false;
    int loaded = 0;
    QMutexLocker lk(&m_mutex);
    while (!f.atEnd()) {
        QByteArray line = f.readLine().trimmed();
        if (line.isEmpty()) continue;
        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QJsonObject o = doc.object();
        DarkwebHit h;
        h.id              = o.value("id").toString();
        h.sourceType      = o.value("source_type").toString();
        h.source          = stringToSource(h.sourceType);
        h.sourceUrl       = o.value("source_url").toString();
        h.matchedTerm     = o.value("matched_term").toString();
        h.matchType       = o.value("match_type").toString();
        h.context         = o.value("context").toString();
        h.contextHash     = o.value("context_hash").toString();
        h.severity        = o.value("severity").toString();
        h.severityEnum    = stringToSeverity(h.severity);
        h.severityScore   = o.value("severity_score").toInt();
        h.occurrenceCount = o.value("occurrences").toInt(1);
        for (const QJsonValue& v : o.value("mitre").toArray()) {
            h.mitreTechniques.append(v.toString());
        }
        h.detectedAt   = QDateTime::fromString(o.value("detected_at").toString(), Qt::ISODate);
        h.firstSeenAt  = QDateTime::fromString(o.value("first_seen_at").toString(), Qt::ISODate);
        QJsonObject meta = o.value("metadata").toObject();
        for (auto it = meta.begin(); it != meta.end(); ++it) {
            h.metadata.insert(it.key(), it.value().toString());
        }
        m_hits.append(h);
        m_seenHashes.insert(h.contextHash);
        loaded++;
    }
    f.close();
    if (loaded > 0) {
        emit logMessage("INFO",
            QString("[Darkweb] Loaded %1 persistent hits from %2")
                .arg(loaded).arg(m_persistencePath));
    }
    return loaded > 0;
}


void DarkwebMonitor::start()
{
    if (m_running) return;
    m_running = true;
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    loadPersistence();
    m_timer->start(m_pollMinutes * 60 * 1000);
    m_cleanupTimer->start(24 * 60 * 60 * 1000);
    emit logMessage("INFO",
        QString("[Darkweb] Started - %1 domains, %2 keywords, %3 email_patterns, "
                "%4 ip_ranges, %5 telegram_channels, poll=%6min, hibp=%7, tor=%8, "
                "telegram=%9, feeds=%10")
            .arg(m_domains.size()).arg(m_keywords.size()).arg(m_emailPatterns.size())
            .arg(m_ipRanges.size()).arg(m_telegramChannels.size()).arg(m_pollMinutes)
            .arg(m_hibpKey.isEmpty() ? "missing" : "present")
            .arg(m_torEnabled ? "enabled" : "disabled")
            .arg(m_telegramEnabled ? "enabled" : "disabled")
            .arg(m_feeds.size()));
    QTimer::singleShot(30000, this, &DarkwebMonitor::onPollTimer);
}


void DarkwebMonitor::stop()
{
    if (!m_running) return;
    m_running = false;
    if (m_timer)        m_timer->stop();
    if (m_cleanupTimer) m_cleanupTimer->stop();
    savePersistence();
}


QList<DarkwebHit> DarkwebMonitor::recentHits(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_hits.size() <= limit) return m_hits;
    return m_hits.mid(m_hits.size() - limit);
}


QList<DarkwebHit> DarkwebMonitor::hitsBySource(DarkwebSource src, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<DarkwebHit> out;
    for (int i = m_hits.size() - 1; i >= 0 && out.size() < limit; --i) {
        if (m_hits[i].source == src) out.prepend(m_hits[i]);
    }
    return out;
}


QList<DarkwebHit> DarkwebMonitor::hitsBySeverity(const QString& sev, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<DarkwebHit> out;
    for (int i = m_hits.size() - 1; i >= 0 && out.size() < limit; --i) {
        if (m_hits[i].severity == sev) out.prepend(m_hits[i]);
    }
    return out;
}


QList<DarkwebFeed> DarkwebMonitor::feeds() const
{
    QMutexLocker lk(&m_mutex);
    return m_feeds;
}


QStringList DarkwebMonitor::domainsByExposure() const
{
    QMutexLocker lk(&m_mutex);
    QList<QPair<int, QString>> sorted;
    for (auto it = m_domainExposure.constBegin(); it != m_domainExposure.constEnd(); ++it) {
        sorted.append({it.value(), it.key()});
    }
    std::sort(sorted.begin(), sorted.end(),
              [](const QPair<int,QString>& a, const QPair<int,QString>& b){ return a.first > b.first; });
    QStringList out;
    for (const auto& p : sorted) out.append(QString("%1 (%2)").arg(p.second).arg(p.first));
    return out;
}


bool DarkwebMonitor::exportHitsToCSV(const QString& path) const
{
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QTextStream ts(&f);
    ts << "id,source,source_url,matched_term,match_type,severity,severity_score,"
          "occurrences,detected_at,first_seen,mitre_techniques\n";
    QMutexLocker lk(&m_mutex);
    auto esc = [](const QString& s) {
        QString o = s; o.replace('"', "\"\""); o.replace('\n', ' '); return o;
    };
    for (const DarkwebHit& h : m_hits) {
        ts << QString("%1,%2,%3,\"%4\",%5,%6,%7,%8,%9,%10,\"%11\"\n")
            .arg(h.id, sourceToString(h.source), h.sourceUrl,
                  esc(h.matchedTerm), h.matchType, h.severity)
            .arg(h.severityScore).arg(h.occurrenceCount)
            .arg(h.detectedAt.toString(Qt::ISODate))
            .arg(h.firstSeenAt.toString(Qt::ISODate))
            .arg(h.mitreTechniques.join(";"));
    }
    f.close();
    return true;
}


bool DarkwebMonitor::exportHitsToJSONL(const QString& path) const
{
    QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QMutexLocker lk(&m_mutex);
    for (const DarkwebHit& h : m_hits) {
        QJsonObject o;
        o["id"]            = h.id;
        o["source"]        = sourceToString(h.source);
        o["source_url"]    = h.sourceUrl;
        o["matched_term"]  = h.matchedTerm;
        o["match_type"]    = h.matchType;
        o["context"]       = h.context;
        o["severity"]      = h.severity;
        o["severity_score"] = h.severityScore;
        o["occurrences"]   = h.occurrenceCount;
        o["detected_at"]   = h.detectedAt.toString(Qt::ISODate);
        o["mitre"]         = QJsonArray::fromStringList(h.mitreTechniques);
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
        f.write("\n");
    }
    f.close();
    return true;
}


QVariantMap DarkwebMonitor::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_hits"]        = m_hits.size();
    m["total_hits_recorded"] = (qulonglong)m_totalHits;
    m["polls_completed"]   = (qulonglong)m_pollsCompleted;
    m["api_errors"]        = (qulonglong)m_apiErrors;
    m["breaches_found"]    = (qulonglong)m_breachesFound;
    m["stealers_found"]    = (qulonglong)m_stealersFound;
    m["domains_watched"]   = m_domains.size();
    m["keywords_watched"]  = m_keywords.size();
    m["email_patterns"]    = m_emailPatterns.size();
    m["ip_ranges"]         = m_ipRanges.size();
    m["telegram_channels"] = m_telegramChannels.size();
    m["feeds"]             = m_feeds.size();
    m["hibp_configured"]   = !m_hibpKey.isEmpty();
    m["tor_enabled"]       = m_torEnabled;
    m["telegram_enabled"]  = m_telegramEnabled;
    m["poll_interval"]     = m_pollMinutes;
    m["persistence_path"]  = m_persistencePath;

    QHash<QString, int> bySource, bySev;
    for (const DarkwebHit& h : m_hits) {
        bySource[sourceToString(h.source)]++;
        bySev[h.severity]++;
    }
    QVariantMap ps, pv;
    for (auto it = bySource.constBegin(); it != bySource.constEnd(); ++it) ps[it.key()] = it.value();
    for (auto it = bySev.constBegin(); it != bySev.constEnd(); ++it)        pv[it.key()] = it.value();
    m["hits_by_source"]   = ps;
    m["hits_by_severity"] = pv;
    return m;
}
