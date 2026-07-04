// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QList>
#include <QMap>
#include <QDateTime>
#include <QTime>
#include <QHostAddress>

struct TrieNode;

struct FirewallRule {
    QString     id;
    QString     name;
    int         priority    = 100;
    QString     src         = "any";   
    QString     dst         = "any";
    QString     port        = "any";   
    QString     proto       = "any";   
    QString     action      = "DENY";  
    bool        enabled     = true;
    bool        log         = true;
    QString     comment;
    QString     country;               
    QList<int>  activeDays;            
    QTime       activeFrom;            
    QTime       activeTo;
    QString     createdBy   = "admin";
    QDateTime   createdAt;
    QDateTime   lastHit;
    qint64      hitCount    = 0;
};

struct RuleDecision {
    QString ruleId;
    QString action;
    QString ruleName;
    int     priority;
};

struct RateLimitRule {
    QString srcCIDR;
    int     maxPPS;     
    QString name;
};

struct RateCounter {
    qint64 windowStart  = 0;
    int    packetCount  = 0;
};

class RuleEngine : public QObject {
    Q_OBJECT
public:
    explicit RuleEngine(QObject* parent = nullptr);
    ~RuleEngine();

    QString     addRule(const FirewallRule& rule);
    bool        removeRule(const QString& ruleId);
    bool        updateRule(const QString& ruleId, const FirewallRule& updated);
    void        clearRules();
    FirewallRule ruleById(const QString& id) const;
    QList<FirewallRule> allRules() const;

    void        addRateLimitRule(const QString& srcCIDR, int maxPPS, const QString& name="");

    bool        installCVERule(const QString& cveId, const QString& ruleSpec, const QString& tier);

    RuleDecision evaluate(const QString& srcIP, const QString& dstIP,
                          int dstPort, const QString& proto);

    bool        loadFromFile(const QString& path);
    bool        saveToFile(const QString& path) const;

    QVariantMap statistics() const;

signals:
    void ruleAdded(const FirewallRule& rule);
    void ruleRemoved(const QString& ruleId);
    void logMessage(const QString& level, const QString& msg);

private:
    void insertIPv4Prefix(TrieNode* root, quint32 network, int prefixLen, int ruleIdx);
    int  lookupIPv4Prefix(TrieNode* root, quint32 ip) const;
    void rebuildTrie();
    bool ipInCIDR(const QHostAddress& ip, const QString& cidr) const;
    bool portMatches(const QString& spec, int port) const;
    bool protoMatches(const QString& spec, const QString& proto) const;
    void updateStats(const QString& action);

    mutable QMutex              m_mutex;
    QList<FirewallRule>         m_orderedRules;
    QMap<QString,int>           m_ruleIndex;       

    TrieNode*                   m_ipv4Trie = nullptr;
    TrieNode*                   m_ipv6Trie = nullptr;

    QMap<QString,RuleDecision>  m_decisionCache;   
    QList<RateLimitRule>        m_rateLimitRules;
    QMap<QString,RateCounter>   m_rateLimits;

    QTimer*                     m_cacheTimer = nullptr;

    qint64  m_totalRules        = 0;
    qint64  m_totalEvaluations  = 0;
    qint64  m_totalAllowed      = 0;
    qint64  m_totalDenied       = 0;
    qint64  m_totalAlerted      = 0;
    qint64  m_rateDropped       = 0;
    qint64  m_cacheHits         = 0;
    qint64  m_cacheMisses       = 0;

    static constexpr int MAX_CACHE_SIZE = 65536;
};
