// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "RuleEngine.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QMutexLocker>
#include <QHostAddress>
#include <QDateTime>
#include <QTime>
#include <QCryptographicHash>
#include <QThread>
#include <QRegularExpression>

struct TrieNode {
    TrieNode* children[2] = {nullptr, nullptr};
    int       ruleIndex   = -1;  
    ~TrieNode() { delete children[0]; delete children[1]; }
};

RuleEngine::RuleEngine(QObject* parent) : QObject(parent)
{
    m_ipv4Trie = new TrieNode();
    m_ipv6Trie = new TrieNode();

    m_cacheTimer = new QTimer(this);
    m_cacheTimer->setInterval(60000);  
    connect(m_cacheTimer, &QTimer::timeout, this, [this]{
        QMutexLocker lk(&m_mutex);
        m_decisionCache.clear();
    });
    m_cacheTimer->start();

    FirewallRule defaultDeny;
    defaultDeny.id       = "default-deny";
    defaultDeny.name     = "Default Deny";
    defaultDeny.priority = 65535;
    defaultDeny.src      = "any";
    defaultDeny.dst      = "any";
    defaultDeny.port     = "any";
    defaultDeny.proto    = "any";
    defaultDeny.action   = "DENY";
    defaultDeny.log      = true;
    addRule(defaultDeny);
}

RuleEngine::~RuleEngine()
{
    delete m_ipv4Trie;
    delete m_ipv6Trie;
}

void RuleEngine::insertIPv4Prefix(TrieNode* root, quint32 network, int prefixLen, int ruleIdx)
{
    TrieNode* node = root;
    for (int bit = 31; bit >= (32 - prefixLen); bit--) {
        int b = (network >> bit) & 1;
        if (!node->children[b]) node->children[b] = new TrieNode();
        node = node->children[b];
    }
    node->ruleIndex = ruleIdx;
}

int RuleEngine::lookupIPv4Prefix(TrieNode* root, quint32 ip) const
{
    TrieNode* node    = root;
    int bestRuleIdx   = -1;
    for (int bit = 31; bit >= 0; bit--) {
        int b = (ip >> bit) & 1;
        if (!node->children[b]) break;
        node = node->children[b];
        if (node->ruleIndex >= 0) bestRuleIdx = node->ruleIndex;  
    }
    return bestRuleIdx;
}

QString RuleEngine::addRule(const FirewallRule& rule)
{
    QMutexLocker lk(&m_mutex);

    FirewallRule r = rule;
    if (r.id.isEmpty())
        r.id = QCryptographicHash::hash(
            (r.src+r.dst+r.port+r.proto+r.action+QString::number(r.priority)).toUtf8(),
            QCryptographicHash::Sha1).toHex().left(16);
    r.createdAt = QDateTime::currentDateTime();

    int insertPos = 0;
    while (insertPos < m_orderedRules.size() &&
           m_orderedRules[insertPos].priority <= r.priority)
        insertPos++;
    m_orderedRules.insert(insertPos, r);
    m_ruleIndex[r.id] = insertPos;

    if (r.src != "any" && r.src.contains('/')) {
        QHostAddress network(r.src.section('/',0,0));
        int prefix = r.src.section('/',1).toInt();
        if (network.protocol() == QAbstractSocket::IPv4Protocol)
            insertIPv4Prefix(m_ipv4Trie, network.toIPv4Address(), prefix, insertPos);
    }

    m_decisionCache.clear();
    m_totalRules = m_orderedRules.size();

    emit logMessage("INFO", QString("[Rule] Added: [%1] %2 src=%3 dst=%4 port=%5 → %6")
                    .arg(r.priority).arg(r.name, r.src, r.dst, r.port, r.action));
    return r.id;
}

bool RuleEngine::removeRule(const QString& ruleId)
{
    QMutexLocker lk(&m_mutex);
    for (int i = 0; i < m_orderedRules.size(); i++) {
        if (m_orderedRules[i].id == ruleId) {
            m_orderedRules.removeAt(i);
            m_ruleIndex.remove(ruleId);
            m_decisionCache.clear();
            rebuildTrie();
            emit logMessage("INFO", "[Rule] Removed: " + ruleId);
            return true;
        }
    }
    return false;
}

bool RuleEngine::updateRule(const QString& ruleId, const FirewallRule& updated)
{
    removeRule(ruleId);
    FirewallRule r = updated;
    r.id = ruleId;
    addRule(r);
    return true;
}

void RuleEngine::rebuildTrie()
{
    delete m_ipv4Trie;
    delete m_ipv6Trie;
    m_ipv4Trie = new TrieNode();
    m_ipv6Trie = new TrieNode();
    for (int i = 0; i < m_orderedRules.size(); i++) {
        const FirewallRule& r = m_orderedRules[i];
        if (r.src != "any" && r.src.contains('/')) {
            QHostAddress network(r.src.section('/',0,0));
            int prefix = r.src.section('/',1).toInt();
            if (network.protocol() == QAbstractSocket::IPv4Protocol)
                insertIPv4Prefix(m_ipv4Trie, network.toIPv4Address(), prefix, i);
        }
    }
}

void RuleEngine::clearRules()
{
    QMutexLocker lk(&m_mutex);
    m_orderedRules.clear();
    m_ruleIndex.clear();
    m_decisionCache.clear();
    rebuildTrie();
}

RuleDecision RuleEngine::evaluate(const QString& srcIP, const QString& dstIP,
                                   int dstPort, const QString& proto)
{
    
    QString cacheKey = srcIP + "|" + dstIP + "|" + QString::number(dstPort) + "|" + proto;
    {
        QMutexLocker lk(&m_mutex);
        if (m_decisionCache.contains(cacheKey)) {
            m_cacheHits++;
            return m_decisionCache[cacheKey];
        }
    }

    QHostAddress src(srcIP), dst(dstIP);

    {
        QMutexLocker lk(&m_mutex);
        qint64 now = QDateTime::currentMSecsSinceEpoch();
        // DoS GUARD: srcIP is attacker-spoofable; without a cap the rate-limit state
        // map grows unbounded under a spoofed-source flood and OOM-kills the engine.
        // Past the cap, new sources skip rate-limit accounting (they still go through
        // the full ordered rule evaluation below).
        static const int kMaxRateKeys = 200000;
        if (!(m_rateLimits.size() >= kMaxRateKeys && !m_rateLimits.contains(srcIP))) {
            auto& rc = m_rateLimits[srcIP];
            if (rc.windowStart == 0) rc.windowStart = now;
            if (now - rc.windowStart > 1000) {
                rc.packetCount = 0;
                rc.windowStart = now;
            }
            rc.packetCount++;
            for (const RateLimitRule& rl : m_rateLimitRules) {
                if (ipInCIDR(src, rl.srcCIDR) && rc.packetCount > rl.maxPPS) {
                    m_rateDropped++;
                    RuleDecision rd{"rate-limit", "DENY", "Rate limit exceeded", 0};
                    return rd;
                }
            }
        }
    }

    if (src.protocol() == QAbstractSocket::IPv4Protocol) {
        QMutexLocker lk(&m_mutex);
        int trieIdx = lookupIPv4Prefix(m_ipv4Trie, src.toIPv4Address());
        if (trieIdx >= 0 && trieIdx < m_orderedRules.size()) {
            const FirewallRule& r = m_orderedRules[trieIdx];
            // CORRECTNESS / FAIL-OPEN: the trie indexes by SOURCE prefix only. The
            // fast path MUST apply the same gates as the full evaluation below —
            // enabled, DST CIDR, port, proto AND the day/time schedule — otherwise it
            // returns a decision for a rule that does not actually match (a disabled,
            // dst-scoped, or after-hours rule wrongly ALLOWs/DENYs). If any gate
            // fails, fall through to the ordered scan instead of short-circuiting.
            bool scheduleOk = true;
            if (!r.activeDays.isEmpty() &&
                !r.activeDays.contains(QDate::currentDate().dayOfWeek())) scheduleOk = false;
            if (scheduleOk && r.activeFrom.isValid() && r.activeTo.isValid()) {
                QTime tnow = QTime::currentTime();
                if (tnow < r.activeFrom || tnow > r.activeTo) scheduleOk = false;
            }
            if (r.enabled && scheduleOk &&
                ipInCIDR(dst, r.dst) && portMatches(r.port, dstPort) && protoMatches(r.proto, proto)) {
                m_orderedRules[trieIdx].hitCount++;
                m_orderedRules[trieIdx].lastHit = QDateTime::currentDateTime();
                RuleDecision rd{r.id, r.action, r.name, r.priority};
                if (m_decisionCache.size() < MAX_CACHE_SIZE)
                    m_decisionCache[cacheKey] = rd;
                updateStats(r.action);
                return rd;
            }
        }
    }

    QMutexLocker lk(&m_mutex);
    for (auto& rule : m_orderedRules) {
        if (!rule.enabled) continue;

        if (!rule.activeDays.isEmpty()) {
            int dow = QDate::currentDate().dayOfWeek();  
            if (!rule.activeDays.contains(dow)) continue;
        }
        if (rule.activeFrom.isValid() && rule.activeTo.isValid()) {
            QTime now = QTime::currentTime();
            if (now < rule.activeFrom || now > rule.activeTo) continue;
        }

        if (!ipInCIDR(src, rule.src)) continue;
        if (!ipInCIDR(dst, rule.dst)) continue;
        if (!portMatches(rule.port, dstPort)) continue;
        if (!protoMatches(rule.proto, proto)) continue;

        rule.hitCount++;
        rule.lastHit = QDateTime::currentDateTime();
        RuleDecision rd{rule.id, rule.action, rule.name, rule.priority};

        if (m_decisionCache.size() < MAX_CACHE_SIZE)
            m_decisionCache[cacheKey] = rd;

        m_cacheMisses++;
        updateStats(rule.action);
        return rd;
    }

    RuleDecision rd{"implicit-deny", "DENY", "Implicit deny", 65535};
    m_totalDenied++;
    return rd;
}

void RuleEngine::updateStats(const QString& action)
{
    if      (action == "ALLOW")  m_totalAllowed++;
    else if (action == "DENY")   m_totalDenied++;
    else if (action == "ALERT")  m_totalAlerted++;
    m_totalEvaluations++;
}

bool RuleEngine::ipInCIDR(const QHostAddress& ip, const QString& cidr) const
{
    if (cidr == "any" || cidr.isEmpty()) return true;
    if (!cidr.contains('/'))              return ip == QHostAddress(cidr);
    int prefix = cidr.section('/', 1).toInt();
    return ip.isInSubnet(QHostAddress(cidr.section('/', 0)), prefix);
}

bool RuleEngine::portMatches(const QString& spec, int port) const
{
    if (spec == "any" || spec.isEmpty()) return true;
    if (spec.contains('-')) {
        int lo = spec.section('-', 0, 0).toInt();
        int hi = spec.section('-', 1, 1).toInt();
        return port >= lo && port <= hi;
    }
    if (spec.contains(',')) {
        for (const QString& p : spec.split(','))
            if (p.trimmed().toInt() == port) return true;
        return false;
    }
    return spec.toInt() == port;
}

bool RuleEngine::protoMatches(const QString& spec, const QString& proto) const
{
    if (spec == "any" || spec.isEmpty()) return true;
    return spec.compare(proto, Qt::CaseInsensitive) == 0;
}

void RuleEngine::addRateLimitRule(const QString& srcCIDR, int maxPPS, const QString& name)
{
    QMutexLocker lk(&m_mutex);
    m_rateLimitRules.append({srcCIDR, maxPPS, name});
    emit logMessage("INFO", QString("[Rule] Rate limit: %1 → %2 pps").arg(srcCIDR).arg(maxPPS));
}

bool RuleEngine::loadFromFile(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isArray()) return false;

    clearRules();
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        FirewallRule r;
        r.id       = o["id"].toString();
        r.name     = o["name"].toString();
        r.priority = o["priority"].toInt(100);
        r.src      = o["src"].toString("any");
        r.dst      = o["dst"].toString("any");
        r.port     = o["port"].toString("any");
        r.proto    = o["proto"].toString("any");
        r.action   = o["action"].toString("DENY");
        r.enabled  = o["enabled"].toBool(true);
        r.log      = o["log"].toBool(true);
        r.comment  = o["comment"].toString();
        addRule(r);
    }
    emit logMessage("INFO", QString("[Rule] Loaded %1 rules from %2").arg(m_orderedRules.size()).arg(path));
    return true;
}

bool RuleEngine::saveToFile(const QString& path) const
{
    QMutexLocker lk(&m_mutex);
    QJsonArray arr;
    for (const FirewallRule& r : m_orderedRules) {
        arr.append(QJsonObject{
            {"id",       r.id},     {"name",    r.name},
            {"priority", r.priority},{"src",     r.src},
            {"dst",      r.dst},    {"port",    r.port},
            {"proto",    r.proto},  {"action",  r.action},
            {"enabled",  r.enabled},{"log",     r.log},
            {"comment",  r.comment},{"hits",    r.hitCount},
        });
    }
    QFile f(path);
    if (!f.open(QFile::WriteOnly)) return false;
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
    return true;
}

QList<FirewallRule> RuleEngine::allRules() const
{
    QMutexLocker lk(&m_mutex);
    return m_orderedRules;
}

FirewallRule RuleEngine::ruleById(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    for (const FirewallRule& r : m_orderedRules)
        if (r.id == id) return r;
    return {};
}

QVariantMap RuleEngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_rules",       m_totalRules},
        {"total_evaluations", m_totalEvaluations},
        {"total_allowed",     m_totalAllowed},
        {"total_denied",      m_totalDenied},
        {"total_alerted",     m_totalAlerted},
        {"rate_dropped",      m_rateDropped},
        {"cache_hits",        m_cacheHits},
        {"cache_misses",      m_cacheMisses},
        {"cache_size",        m_decisionCache.size()},
        {"cache_hit_ratio",   m_cacheHits+m_cacheMisses>0
                               ? (double)m_cacheHits/(m_cacheHits+m_cacheMisses) : 0.0},
    };
}

bool RuleEngine::installCVERule(const QString& cveId, const QString& ruleSpec, const QString& tier)
{

    FirewallRule r;
    r.id        = QString("cve-%1").arg(cveId);
    r.name      = QString("Auto-CVE %1 (%2)").arg(cveId, tier);
    r.priority  = (tier == "T1-KEV") ? 10 : 50;   
    r.action    = ruleSpec.startsWith("BLOCK") ? "DENY" :
                  ruleSpec.startsWith("ALERT") ? "ALERT" : "LOG";
    r.enabled   = true;
    r.log       = true;
    r.comment   = QString("[%1] %2").arg(tier, ruleSpec.left(200));
    r.createdBy = "vulnfeed-auto";
    r.createdAt = QDateTime::currentDateTimeUtc();

    QRegularExpression reProto(R"(proto=(\w+))");
    QRegularExpression rePort(R"(dst_port=(\d+))");
    auto m1 = reProto.match(ruleSpec);
    if (m1.hasMatch()) r.proto = m1.captured(1).toUpper();
    auto m2 = rePort.match(ruleSpec);
    if (m2.hasMatch()) r.port = m2.captured(1);

    if (ruleSpec.contains("external_src=true")) {
        r.src = "any";   
        r.comment += " [external sources only]";
    }

    QString newId = addRule(r);
    if (!newId.isEmpty()) {
        emit logMessage("CRIT", QString("[RuleEngine] Installed live CVE rule %1 (%2)").arg(cveId, tier));
        return true;
    }
    return false;
}
