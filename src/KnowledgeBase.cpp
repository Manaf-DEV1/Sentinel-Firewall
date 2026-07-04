// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "KnowledgeBase.h"
#include <QUuid>
#include <QMutexLocker>
#include <QJsonArray>
#include <QJsonObject>
#include <QTextStream>
#include <algorithm>

KnowledgeBase::KnowledgeBase(const QString& storagePath, QObject* parent)
    : QObject(parent), m_storagePath(storagePath)
{
    m_saveTimer = new QTimer(this);
    m_saveTimer->setInterval(30000); 
    connect(m_saveTimer, &QTimer::timeout, this, &KnowledgeBase::persistToDisk);
    m_saveTimer->start();
    loadFromDisk();
}

KnowledgeBase::~KnowledgeBase()
{
    m_saveTimer->stop();
    persistToDisk();
}

QString KnowledgeBase::generateId() const
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).left(16);
}

QString KnowledgeBase::store(const KBEntry& entry)
{
    KBEntry e = entry;
    if (e.id.isEmpty())         e.id        = generateId();
    if (!e.timestamp.isValid()) e.timestamp = QDateTime::currentDateTime();

    QMutexLocker lk(&m_mutex);
    m_entries[e.id] = e;
    m_dirty = true;
    lk.unlock();

    emit entryAdded(e.id, e.category);
    return e.id;
}

void KnowledgeBase::update(const QString& id, const KBEntry& updated)
{
    QMutexLocker lk(&m_mutex);
    if (m_entries.contains(id)) {
        m_entries[id] = updated;
        m_dirty = true;
        lk.unlock();
        emit entryUpdated(id);
    }
}

void KnowledgeBase::remove(const QString& id)
{
    QMutexLocker lk(&m_mutex);
    m_entries.remove(id);
    m_dirty = true;
}

void KnowledgeBase::pin(const QString& id, bool p)
{
    QMutexLocker lk(&m_mutex);
    if (m_entries.contains(id)) { m_entries[id].pinned = p; m_dirty = true; }
}

void KnowledgeBase::updateEffectiveness(const QString& id, bool effective)
{
    QMutexLocker lk(&m_mutex);
    if (!m_entries.contains(id)) return;
    auto& e = m_entries[id];
    
    double alpha = 0.2;
    e.effectiveness = e.effectiveness * (1-alpha) + (effective ? 1.0 : 0.0) * alpha;
    e.useCount++;
    m_dirty = true;
}

KBEntry KnowledgeBase::get(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_entries.value(id);
}

bool KnowledgeBase::matchesQuery(const KBEntry& e, const QString& q) const
{
    return e.title.contains(q, Qt::CaseInsensitive)   ||
           e.content.contains(q, Qt::CaseInsensitive) ||
           e.tags.join(" ").contains(q, Qt::CaseInsensitive);
}

QList<KBEntry> KnowledgeBase::search(const QString& query, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<KBEntry> results;
    for (const KBEntry& e : m_entries) {
        if (matchesQuery(e, query)) results.append(e);
        if (results.size() >= limit) break;
    }
    return results;
}

QList<KBEntry> KnowledgeBase::byCategory(KBCategory cat, int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<KBEntry> results;
    for (const KBEntry& e : m_entries) {
        if (e.category == cat) results.append(e);
        if (results.size() >= limit) break;
    }
    
    std::sort(results.begin(), results.end(),
              [](const KBEntry& a, const KBEntry& b){ return a.timestamp > b.timestamp; });
    return results.mid(0, limit);
}

QList<KBEntry> KnowledgeBase::pinned() const
{
    QMutexLocker lk(&m_mutex);
    QList<KBEntry> results;
    for (const KBEntry& e : m_entries)
        if (e.pinned) results.append(e);
    return results;
}

QList<KBEntry> KnowledgeBase::recent(int n) const
{
    QMutexLocker lk(&m_mutex);
    QList<KBEntry> all = m_entries.values();
    std::sort(all.begin(), all.end(),
              [](const KBEntry& a, const KBEntry& b){ return a.timestamp > b.timestamp; });
    return all.mid(0, n);
}

QList<KBEntry> KnowledgeBase::mostEffective(int n) const
{
    QMutexLocker lk(&m_mutex);
    QList<KBEntry> all = m_entries.values();
    std::sort(all.begin(), all.end(),
              [](const KBEntry& a, const KBEntry& b){ return a.effectiveness > b.effectiveness; });
    return all.mid(0, n);
}

QString KnowledgeBase::buildContextFor(const QString& queryType, int maxEntries) const
{
    QString ctx;

    auto pins = pinned();
    if (!pins.isEmpty()) {
        ctx += "=== PINNED KNOWLEDGE ===\n";
        for (const KBEntry& e : pins)
            ctx += "[" + e.title + "]\n" + e.content.left(400) + "\n\n";
    }

    auto relevant = search(queryType, maxEntries);
    if (!relevant.isEmpty()) {
        ctx += "=== RELEVANT HISTORY (" + queryType + ") ===\n";
        for (const KBEntry& e : relevant) {
            ctx += "[" + e.timestamp.toString("yyyy-MM-dd") + "] " + e.title + "\n";
            ctx += e.content.left(300) + "\n\n";
        }
    }

    auto effective = mostEffective(5);
    if (!effective.isEmpty()) {
        ctx += "=== MOST EFFECTIVE PAST ACTIONS ===\n";
        for (const KBEntry& e : effective) {
            if (e.effectiveness > 0.7)
                ctx += "• " + e.title + " [score:" +
                       QString::number(e.effectiveness,'f',2) + "]\n";
        }
    }

    return ctx.isEmpty() ? "(Knowledge base building — no entries yet)" : ctx;
}

void KnowledgeBase::persistToDisk()
{
    QMutexLocker lk(&m_mutex);
    if (!m_dirty) return;

    QJsonArray arr;
    for (const KBEntry& e : m_entries) {
        arr.append(QJsonObject{
            {"id",            e.id},
            {"category",      static_cast<int>(e.category)},
            {"title",         e.title},
            {"content",       e.content},
            {"tags",          QJsonArray::fromStringList(e.tags)},
            {"source_agent",  e.sourceAgent},
            {"timestamp",     e.timestamp.toString(Qt::ISODate)},
            {"use_count",     e.useCount},
            {"effectiveness", e.effectiveness},
            {"pinned",        e.pinned},
            {"metadata",      QJsonObject::fromVariantMap(e.metadata)},
        });
    }

    QFile f(m_storagePath);
    if (f.open(QFile::WriteOnly)) {
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
        m_dirty = false;
    }
    lk.unlock();
    emit logMessage("DEBUG", QString("[KB] Saved %1 entries to disk").arg(m_entries.size()));
}

bool KnowledgeBase::importFromFile(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isArray()) return false;

    QMutexLocker lk(&m_mutex);
    int added = 0;
    for (const QJsonValue& v : doc.array()) {
        QJsonObject o = v.toObject();
        KBEntry e;
        e.id            = o["id"].toString();
        e.category      = static_cast<KBCategory>(o["category"].toInt());
        e.title         = o["title"].toString();
        e.content       = o["content"].toString();
        e.sourceAgent   = o["source_agent"].toString();
        e.timestamp     = QDateTime::fromString(o["timestamp"].toString(), Qt::ISODate);
        e.useCount      = o["use_count"].toInt();
        e.effectiveness = o["effectiveness"].toDouble();
        e.pinned        = o["pinned"].toBool();
        e.metadata      = o["metadata"].toObject().toVariantMap();
        for (const QJsonValue& t : o["tags"].toArray())
            e.tags.append(t.toString());
        if (!e.id.isEmpty()) {
            m_entries[e.id] = e;
            added++;
        }
    }
    m_dirty = false;
    lk.unlock();
    emit logMessage("INFO", QString("[KB] Imported %1 entries from %2").arg(added).arg(path));
    return true;
}

void KnowledgeBase::loadFromDisk()
{
    if (m_storagePath.isEmpty() || !QFile::exists(m_storagePath)) return;
    importFromFile(m_storagePath);
}

void KnowledgeBase::exportToFile(const QString& path) const
{
    QMutexLocker lk(&m_mutex);
    QFile f(path);
    if (!f.open(QFile::WriteOnly)) return;
    QJsonArray arr;
    for (const KBEntry& e : m_entries)
        arr.append(QJsonObject{{"id",e.id},{"title",e.title},{"content",e.content},
                               {"category",(int)e.category},{"timestamp",e.timestamp.toString(Qt::ISODate)}});
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
}

void KnowledgeBase::exportMarkdownReport(const QString& path) const
{
    QMutexLocker lk(&m_mutex);
    QFile f(path);
    if (!f.open(QFile::WriteOnly)) return;
    QTextStream ts(&f);

    ts << "# SentinelFirewall v4 — Knowledge Base Report\n";
    ts << "Generated: " << QDateTime::currentDateTime().toString() << "\n";
    ts << "Total entries: " << m_entries.size() << "\n\n";

    QMap<KBCategory, QString> catNames = {
        {KBCategory::AI_DECISION,    "AI Decisions"},
        {KBCategory::THREAT_INTEL,   "Threat Intelligence"},
        {KBCategory::VULNERABILITY,  "Vulnerabilities"},
        {KBCategory::INCIDENT,       "Incidents"},
        {KBCategory::FIREWALL_RULE,  "Firewall Rules"},
        {KBCategory::DEVICE_PROFILE, "Device Profiles"},
        {KBCategory::VPN_TOR_EVENT,  "VPN/Tor Events"},
        {KBCategory::MALWARE_SAMPLE, "Malware Samples"},
        {KBCategory::IMPROVEMENT,    "Improvements"},
    };

    for (auto it = catNames.constBegin(); it != catNames.constEnd(); ++it) {
        QList<KBEntry> catEntries;
        for (const KBEntry& e : m_entries)
            if (e.category == it.key()) catEntries.append(e);
        if (catEntries.isEmpty()) continue;

        ts << "## " << it.value() << " (" << catEntries.size() << ")\n\n";
        for (const KBEntry& e : catEntries) {
            ts << "### " << e.title << "\n";
            ts << "- **Date:** " << e.timestamp.toString("yyyy-MM-dd HH:mm") << "\n";
            ts << "- **Agent:** " << e.sourceAgent << "\n";
            ts << "- **Effectiveness:** " << QString::number(e.effectiveness,'f',2) << "\n";
            ts << "\n" << e.content.left(800) << "\n\n---\n\n";
        }
    }
}

int KnowledgeBase::totalEntries() const
{
    QMutexLocker lk(&m_mutex);
    return m_entries.size();
}

QVariantMap KnowledgeBase::statistics() const
{
    QMutexLocker lk(&m_mutex);
    QMap<int,int> catCounts;
    double totalEff = 0;
    for (const KBEntry& e : m_entries) {
        catCounts[static_cast<int>(e.category)]++;
        totalEff += e.effectiveness;
    }
    double avgEff = m_entries.isEmpty() ? 0 : totalEff / m_entries.size();
    return {
        {"total_entries",        (int)m_entries.size()},
        {"avg_effectiveness",    avgEff},
        {"storage_path",         m_storagePath},
        {"ai_decisions",         catCounts.value((int)KBCategory::AI_DECISION,0)},
        {"threat_intel",         catCounts.value((int)KBCategory::THREAT_INTEL,0)},
        {"vulnerabilities",      catCounts.value((int)KBCategory::VULNERABILITY,0)},
        {"incidents",            catCounts.value((int)KBCategory::INCIDENT,0)},
        {"firewall_rules",       catCounts.value((int)KBCategory::FIREWALL_RULE,0)},
        {"device_profiles",      catCounts.value((int)KBCategory::DEVICE_PROFILE,0)},
    };
}
