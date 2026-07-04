// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once
#include <QObject>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>
#include <QJsonDocument>
#include <QFile>
#include <QTimer>
#include <QTextStream>

enum class KBCategory {
    AI_DECISION,        
    THREAT_INTEL,       
    VULNERABILITY,      
    INCIDENT,           
    FIREWALL_RULE,      
    PROMPT_TEMPLATE,    
    DEVICE_PROFILE,     
    UEBA_ANOMALY,       
    VPN_TOR_EVENT,      
    MALWARE_SAMPLE,     
    IMPROVEMENT,        
};

struct KBEntry {
    QString      id;
    KBCategory   category;
    QString      title;
    QString      content;        
    QStringList  tags;
    QVariantMap  metadata;       
    QDateTime    timestamp;
    int          useCount        = 0;
    double       effectiveness   = 0.0; 
    bool         pinned          = false; 
    QString      sourceAgent;    
};

class KnowledgeBase : public QObject {
    Q_OBJECT
public:
    explicit KnowledgeBase(const QString& storagePath, QObject* parent = nullptr);
    ~KnowledgeBase();

    QString     store(const KBEntry& entry);
    void        update(const QString& id, const KBEntry& updated);
    void        remove(const QString& id);
    void        pin(const QString& id, bool pinned = true);
    void        updateEffectiveness(const QString& id, bool effective);

    KBEntry     get(const QString& id) const;
    QList<KBEntry> search(const QString& query, int limit = 20) const;
    QList<KBEntry> byCategory(KBCategory cat, int limit = 50) const;
    QList<KBEntry> pinned() const;
    QList<KBEntry> recent(int n = 100) const;
    QList<KBEntry> mostEffective(int n = 20) const;

    QString     buildContextFor(const QString& queryType, int maxEntries = 10) const;

    void        exportToFile(const QString& path) const;
    bool        importFromFile(const QString& path);
    void        exportMarkdownReport(const QString& path) const;

    int         totalEntries() const;
    QVariantMap statistics() const;

signals:
    void entryAdded(const QString& id, KBCategory category);
    void entryUpdated(const QString& id);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void persistToDisk();

private:
    QString generateId() const;
    void    loadFromDisk();
    bool    matchesQuery(const KBEntry& e, const QString& q) const;

    mutable QMutex         m_mutex;
    QMap<QString,KBEntry>  m_entries;
    QString                m_storagePath;
    QTimer*                m_saveTimer = nullptr;
    bool                   m_dirty     = false;
};
