// ============================================================================
//  SentinelFirewall v9.10
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "ForensicTimeline.h"
#include "FirewallEngine.h"
#include "XDREngine.h"
#include "PostExploitLogger.h"

#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QMutexLocker>
#include <QUuid>
#include <QTextStream>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QRegularExpression>
#include <queue>
#include <algorithm>


ForensicTimeline::ForensicTimeline(QObject* parent) : QObject(parent)
{
    m_persistenceTimer = new QTimer(this);
    connect(m_persistenceTimer, &QTimer::timeout,
            this, &ForensicTimeline::onPersistenceTimer);

    m_rateCheckTimer = new QTimer(this);
    m_rateCheckTimer->setInterval(60 * 1000);
    connect(m_rateCheckTimer, &QTimer::timeout,
            this, &ForensicTimeline::onRateCheckTimer);
}

ForensicTimeline::~ForensicTimeline() { stop(); }

void ForensicTimeline::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void ForensicTimeline::setXDREngine(XDREngine* x)                    { m_xdr = x; }
void ForensicTimeline::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }

void ForensicTimeline::setPersistencePath(const QString& p)          { m_persistencePath = p; }
void ForensicTimeline::setPersistenceIntervalSec(int sec)             { m_persistenceIntervalSec = sec; }
void ForensicTimeline::setMaxEvents(int n)                             { m_maxEvents = n; }
void ForensicTimeline::setTimeSkewToleranceSec(int sec)                { m_skewToleranceSec = sec; }
void ForensicTimeline::setCorrelationWindowSec(int sec)                { m_correlationWindowSec = sec; }

bool ForensicTimeline::isRunning() const                               { return m_running; }


void ForensicTimeline::start()
{
    if (m_running) return;
    m_running = true;
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    loadPersistence();
    m_persistenceTimer->start(m_persistenceIntervalSec * 1000);
    m_rateCheckTimer->start();
    emit logMessage("INFO",
        QString("[ForensicTimeline] Started - max_events=%1 correlation_window=%2s "
                "skew_tolerance=%3s persistence=%4 events_loaded=%5")
            .arg(m_maxEvents).arg(m_correlationWindowSec).arg(m_skewToleranceSec)
            .arg(m_persistencePath).arg(m_events.size()));
}

void ForensicTimeline::stop()
{
    if (!m_running) return;
    m_running = false;
    if (m_persistenceTimer) m_persistenceTimer->stop();
    if (m_rateCheckTimer)   m_rateCheckTimer->stop();
    savePersistence();
}


int ForensicTimeline::severityScore(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "CRITICAL" || u == "CRIT") return 50;
    if (u == "HIGH")                      return 30;
    if (u == "MEDIUM" || u == "WARN")    return 15;
    if (u == "LOW")                       return 5;
    if (u == "INFO")                      return 1;
    return 0;
}

QString ForensicTimeline::severityRank(const QString& s) const
{
    QString u = s.toUpper();
    if (u == "CRITICAL" || u == "CRIT") return "CRITICAL";
    if (u == "HIGH" || u == "ERROR")    return "HIGH";
    if (u == "MEDIUM" || u == "WARN")   return "MEDIUM";
    if (u == "LOW")                       return "LOW";
    return "INFO";
}


QSet<QString> ForensicTimeline::extractEntities(const TimelineEvent& e) const
{
    QSet<QString> ents;
    if (!e.actor.isEmpty())         ents.insert("actor:" + e.actor);
    if (!e.target.isEmpty())        ents.insert("target:" + e.target);
    if (!e.correlationId.isEmpty()) ents.insert("cid:" + e.correlationId);

    for (auto it = e.metadata.constBegin(); it != e.metadata.constEnd(); ++it) {
        const QString& k = it.key();
        const QString& v = it.value();
        if (v.isEmpty()) continue;
        if (k == "src_ip" || k == "source_ip" || k == "ip")    ents.insert("ip:" + v);
        else if (k == "dst_ip" || k == "destination_ip")        ents.insert("ip:" + v);
        else if (k == "user" || k == "username")                ents.insert("user:" + v);
        else if (k == "hostname" || k == "host")                ents.insert("host:" + v);
        else if (k == "hash" || k == "sha256" || k == "file_hash") ents.insert("hash:" + v);
        else if (k == "file_path" || k == "path")               ents.insert("path:" + v);
        else if (k == "process" || k == "process_name")          ents.insert("proc:" + v);
        else if (k == "domain")                                   ents.insert("dom:" + v);
        else if (k == "ja4")                                       ents.insert("ja4:" + v);
        else if (k == "ja3")                                       ents.insert("ja3:" + v);
        else if (k == "incident_id")                              ents.insert("inc:" + v);
        else if (k == "container_id")                              ents.insert("container:" + v);
    }

    QHostAddress addrA(e.actor);
    if (!addrA.isNull())   ents.insert("ip:" + e.actor);
    QHostAddress addrT(e.target);
    if (!addrT.isNull())   ents.insert("ip:" + e.target);

    return ents;
}


void ForensicTimeline::recordEvent(const TimelineEvent& e)
{
    TimelineEvent ev = e;
    if (ev.id.isEmpty()) ev.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    if (!ev.ingestTimestamp.isValid()) ev.ingestTimestamp = QDateTime::currentDateTimeUtc();
    if (!ev.timestamp.isValid())        ev.timestamp = ev.ingestTimestamp;

    qint64 skew = ev.timestamp.msecsTo(ev.ingestTimestamp);
    ev.skewMs = skew;
    ev.entitiesCache = extractEntities(ev);

    QMutexLocker lk(&m_mutex);
    m_events.append(ev);
    while (m_events.size() > m_maxEvents) m_events.removeFirst();
    m_eventsRecorded++;

    qint64 now = QDateTime::currentMSecsSinceEpoch();
    m_engineRecentEventTimes[ev.sourceEngine].append(now);
    QList<qint64>& times = m_engineRecentEventTimes[ev.sourceEngine];
    while (!times.isEmpty() && times.first() < now - 60000) times.removeFirst();

    if (qAbs(skew) > qint64(m_skewToleranceSec) * 1000) {
        m_engineSkewMs[ev.sourceEngine] = skew;
        m_skewDetected++;
        QString eng = ev.sourceEngine; qint64 skewSec = skew / 1000;
        lk.unlock();
        emit logMessage("WARN",
            QString("[ForensicTimeline] Clock skew detected for engine %1: %2s")
                .arg(eng).arg(skewSec));
    }
}


void ForensicTimeline::recordEvent(const QString& sourceEngine, const QString& eventType,
                                     const QString& severity, const QString& actor,
                                     const QString& target, const QString& description,
                                     const QHash<QString, QString>& metadata)
{
    TimelineEvent e;
    e.timestamp     = QDateTime::currentDateTimeUtc();
    e.ingestTimestamp = e.timestamp;
    e.sourceEngine  = sourceEngine;
    e.eventType     = eventType;
    e.severity      = severityRank(severity);
    e.actor         = actor;
    e.target        = target;
    e.description   = description;
    e.metadata      = metadata;
    if (metadata.contains("incident_id")) e.correlationId = metadata.value("incident_id");
    else if (metadata.contains("correlation_id")) e.correlationId = metadata.value("correlation_id");
    recordEvent(e);
}


QList<TimelineEvent> ForensicTimeline::events(const QDateTime& from, const QDateTime& to) const
{
    QMutexLocker lk(&m_mutex);
    QList<TimelineEvent> out;
    for (const TimelineEvent& e : m_events) {
        if (e.timestamp >= from && e.timestamp <= to) out.append(e);
    }
    return out;
}


QList<TimelineEvent> ForensicTimeline::query(const TimelineQuery& q) const
{
    QMutexLocker lk(&m_mutex);
    QList<TimelineEvent> out;
    for (int i = m_events.size() - 1; i >= 0 && out.size() < q.limit; --i) {
        const TimelineEvent& e = m_events[i];
        if (q.from.isValid() && e.timestamp < q.from) continue;
        if (q.to.isValid() && e.timestamp > q.to) continue;
        if (!q.actor.isEmpty() && e.actor != q.actor) continue;
        if (!q.target.isEmpty() && e.target != q.target) continue;
        if (!q.sourceEngine.isEmpty() && e.sourceEngine != q.sourceEngine) continue;
        if (!q.severity.isEmpty() && e.severity != q.severity) continue;
        if (!q.eventType.isEmpty() && e.eventType != q.eventType) continue;
        if (!q.textContains.isEmpty() &&
            !e.description.contains(q.textContains, Qt::CaseInsensitive)) continue;
        out.append(e);
    }
    return out;
}


QList<TimelineEvent> ForensicTimeline::eventsByActor(const QString& actor, int limit) const
{
    TimelineQuery q; q.actor = actor; q.limit = limit;
    return query(q);
}

QList<TimelineEvent> ForensicTimeline::eventsByTarget(const QString& target, int limit) const
{
    TimelineQuery q; q.target = target; q.limit = limit;
    return query(q);
}

QList<TimelineEvent> ForensicTimeline::eventsByEngine(const QString& engine, int limit) const
{
    TimelineQuery q; q.sourceEngine = engine; q.limit = limit;
    return query(q);
}

QList<TimelineEvent> ForensicTimeline::eventsByCorrelationId(const QString& cid) const
{
    QMutexLocker lk(&m_mutex);
    QList<TimelineEvent> out;
    for (const TimelineEvent& e : m_events) {
        if (e.correlationId == cid) out.append(e);
    }
    return out;
}

QList<TimelineEvent> ForensicTimeline::eventsContaining(const QString& text, int limit) const
{
    TimelineQuery q; q.textContains = text; q.limit = limit;
    return query(q);
}


QList<IncidentChain> ForensicTimeline::reconstructIncidentsByGraph(int windowSec, int minEvents)
{
    QList<IncidentChain> chains;
    QList<TimelineEvent> events;
    {
        QMutexLocker lk(&m_mutex);
        QDateTime windowStart = QDateTime::currentDateTimeUtc().addSecs(-windowSec);
        for (const TimelineEvent& e : m_events) {
            if (e.timestamp >= windowStart) events.append(e);
        }
    }
    if (events.size() < minEvents) return chains;

    QHash<QString, QList<int>> entityToEvents;
    for (int i = 0; i < events.size(); ++i) {
        QSet<QString> ents = events[i].entitiesCache;
        if (ents.isEmpty()) ents = extractEntities(events[i]);
        for (const QString& ent : ents) entityToEvents[ent].append(i);
    }

    QHash<int, QSet<int>> adj;
    for (auto it = entityToEvents.constBegin(); it != entityToEvents.constEnd(); ++it) {
        const QList<int>& list = it.value();
        if (list.size() < 2) continue;
        for (int i = 0; i < list.size(); ++i) {
            for (int j = i + 1; j < list.size(); ++j) {
                adj[list[i]].insert(list[j]);
                adj[list[j]].insert(list[i]);
            }
        }
    }

    QSet<int> visited;
    for (int i = 0; i < events.size(); ++i) {
        if (visited.contains(i)) continue;
        QList<int> component;
        std::queue<int> bfsQ;
        bfsQ.push(i);
        visited.insert(i);
        while (!bfsQ.empty()) {
            int cur = bfsQ.front(); bfsQ.pop();
            component.append(cur);
            for (int n : adj.value(cur)) {
                if (!visited.contains(n)) { visited.insert(n); bfsQ.push(n); }
            }
        }
        if (component.size() < minEvents) continue;

        IncidentChain chain;
        QDateTime minTs, maxTs;
        QSet<QString> actors, targets, engines, ents;
        for (int idx : component) {
            const TimelineEvent& e = events[idx];
            chain.events.append(e);
            if (!minTs.isValid() || e.timestamp < minTs) minTs = e.timestamp;
            if (!maxTs.isValid() || e.timestamp > maxTs) maxTs = e.timestamp;
            if (!e.actor.isEmpty())   actors.insert(e.actor);
            if (!e.target.isEmpty())  targets.insert(e.target);
            engines.insert(e.sourceEngine);
            ents.unite(e.entitiesCache.isEmpty() ? extractEntities(e) : e.entitiesCache);
        }
        chain.startTime = minTs;
        chain.endTime = maxTs;
        chain.durationSec = minTs.secsTo(maxTs);
        chain.involvedActors = QStringList(actors.values());
        chain.involvedTargets = QStringList(targets.values());
        chain.engineSources = QStringList(engines.values());
        chain.entities = ents;
        chain.incidentId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
        recomputeIncidentScore(chain);
        chain.narrativeMITRE = incidentMITRENarrative(chain);
        chain.summary = QString("%1 events over %2s; entities=%3 engines=%4 sev=%5")
            .arg(chain.events.size()).arg(chain.durationSec)
            .arg(ents.size()).arg(engines.size()).arg(chain.severity);
        chains.append(chain);
        emit incidentDetected(chain);
    }

    {
        QMutexLocker lk(&m_mutex);
        m_incidents = chains;
        m_incidentsBuilt += chains.size();
    }
    return chains;
}


void ForensicTimeline::recomputeIncidentScore(IncidentChain& c) const
{
    int sevSum = 0;
    int maxSev = 0;
    for (const TimelineEvent& e : c.events) {
        int s = severityScore(e.severity);
        sevSum += s;
        if (s > maxSev) maxSev = s;
    }
    c.severity = maxSev;
    int score = qMin(sevSum, 100);
    score += c.engineSources.size() * 5;
    score += c.involvedActors.size() * 3;
    score += c.entities.size();
    if (c.durationSec > 0) {
        c.eventDensity = double(c.events.size()) / c.durationSec;
        if (c.eventDensity > 0.5) score += 20;
        else if (c.eventDensity > 0.1) score += 10;
    }
    c.compositeScore = qMin(score, 100);
}


QString ForensicTimeline::incidentMITRENarrative(const IncidentChain& c) const
{
    QSet<QString> techniques;
    for (const TimelineEvent& e : c.events) {
        QString meta = e.metadata.value("techniques");
        if (!meta.isEmpty()) {
            for (const QString& t : meta.split(',', Qt::SkipEmptyParts)) techniques.insert(t.trimmed());
        }
    }
    if (techniques.isEmpty()) return "MITRE techniques not annotated";
    QStringList sorted = techniques.values();
    std::sort(sorted.begin(), sorted.end());
    return sorted.join(" + ");
}


QList<IncidentChain> ForensicTimeline::reconstructIncidents(int withinSeconds, int minEvents)
{
    QList<IncidentChain> chains;
    QMutexLocker lk(&m_mutex);
    if (m_events.isEmpty()) return chains;

    QHash<QString, QList<TimelineEvent>> byActor;
    for (const TimelineEvent& e : m_events) {
        if (!e.actor.isEmpty()) byActor[e.actor].append(e);
    }

    for (auto it = byActor.constBegin(); it != byActor.constEnd(); ++it) {
        QList<TimelineEvent> evs = it.value();
        if (evs.size() < minEvents) continue;
        std::sort(evs.begin(), evs.end(), [](const TimelineEvent& a, const TimelineEvent& b){
            return a.timestamp < b.timestamp;
        });

        IncidentChain chain;
        chain.events.append(evs.first());
        chain.startTime = evs.first().timestamp;
        chain.endTime   = evs.first().timestamp;
        chain.involvedActors.append(it.key());
        QSet<QString> engines;
        engines.insert(evs.first().sourceEngine);

        for (int i = 1; i < evs.size(); ++i) {
            qint64 gap = chain.endTime.secsTo(evs[i].timestamp);
            if (gap <= withinSeconds) {
                chain.events.append(evs[i]);
                chain.endTime = evs[i].timestamp;
                if (!chain.involvedTargets.contains(evs[i].target) && !evs[i].target.isEmpty())
                    chain.involvedTargets.append(evs[i].target);
                engines.insert(evs[i].sourceEngine);
            } else {
                if (chain.events.size() >= minEvents) {
                    chain.engineSources = QStringList(engines.values());
                    chain.durationSec = chain.startTime.secsTo(chain.endTime);
                    recomputeIncidentScore(chain);
                    chain.incidentId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
                    chain.summary = QString("%1 events over %2s involving %3 (engines: %4)")
                        .arg(chain.events.size()).arg(chain.durationSec)
                        .arg(it.key(), chain.engineSources.join(","));
                    chains.append(chain);
                }
                chain = IncidentChain();
                chain.events.append(evs[i]);
                chain.startTime = evs[i].timestamp;
                chain.endTime   = evs[i].timestamp;
                chain.involvedActors.append(it.key());
                engines.clear();
                engines.insert(evs[i].sourceEngine);
            }
        }
        if (chain.events.size() >= minEvents) {
            chain.engineSources = QStringList(engines.values());
            chain.durationSec = chain.startTime.secsTo(chain.endTime);
            recomputeIncidentScore(chain);
            chain.incidentId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
            chain.summary = QString("%1 events involving %2 (engines: %3)")
                .arg(chain.events.size()).arg(it.key(), chain.engineSources.join(","));
            chains.append(chain);
        }
    }
    m_incidents = chains;
    m_incidentsBuilt += chains.size();
    return chains;
}


QList<IncidentChain> ForensicTimeline::recentIncidents(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_incidents.size() <= limit) return m_incidents;
    return m_incidents.mid(m_incidents.size() - limit);
}


int ForensicTimeline::importFromPlasoCSV(const QString& filePath)
{
    QFile f(filePath);
    if (!f.open(QFile::ReadOnly | QFile::Text)) {
        emit logMessage("WARN",
            QString("[ForensicTimeline] Could not open Plaso CSV %1").arg(filePath));
        return 0;
    }
    int imported = 0;
    QString header = QString::fromUtf8(f.readLine());
    Q_UNUSED(header);
    while (!f.atEnd()) {
        QString line = QString::fromUtf8(f.readLine()).trimmed();
        if (line.isEmpty()) continue;

        QStringList cols;
        QString cur;
        bool inQuote = false;
        for (QChar c : line) {
            if (c == '"') { inQuote = !inQuote; continue; }
            if (c == ',' && !inQuote) { cols.append(cur); cur.clear(); continue; }
            cur.append(c);
        }
        cols.append(cur);
        if (cols.size() < 5) continue;

        TimelineEvent e;
        e.timestamp = QDateTime::fromString(cols[0], Qt::ISODate);
        if (!e.timestamp.isValid()) {
            e.timestamp = QDateTime::fromString(cols[0], "yyyy-MM-dd HH:mm:ss");
        }
        if (!e.timestamp.isValid()) continue;
        e.ingestTimestamp = QDateTime::currentDateTimeUtc();
        e.eventType = cols.size() > 1 ? cols[1] : "plaso_import";
        e.sourceEngine = QString("Plaso/%1").arg(cols.size() > 2 ? cols[2] : "unknown");
        e.description = cols.size() > 4 ? cols[4] : line;
        e.target = cols.size() > 6 ? cols[6] : "";
        e.severity = cols.size() > 7 ? severityRank(cols[7]) : "INFO";
        e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
        e.entitiesCache = extractEntities(e);
        {
            QMutexLocker lk(&m_mutex);
            m_events.append(e);
            while (m_events.size() > m_maxEvents) m_events.removeFirst();
            m_eventsRecorded++;
        }
        imported++;
    }
    f.close();
    emit logMessage("INFO",
        QString("[ForensicTimeline] Imported %1 events from Plaso CSV %2")
            .arg(imported).arg(filePath));
    return imported;
}


bool ForensicTimeline::exportToPlasoCSV(const QString& filePath) const
{
    QMutexLocker lk(&m_mutex);
    QFileInfo fi(filePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(filePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QTextStream ts(&f);
    ts << "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag\n";
    for (const TimelineEvent& e : m_events) {
        QString msg = e.description;
        msg.replace('"', QStringLiteral("\"\""));
        msg.replace('\n', ' ');
        ts << QString("%1,Event Time,%2,%3,\"%4\",sentinel,%5,%6\n")
            .arg(e.timestamp.toString(Qt::ISODate),
                 e.sourceEngine, e.sourceEngine, msg, e.target, e.severity);
    }
    f.close();
    return true;
}


bool ForensicTimeline::exportToJSONL(const QString& filePath) const
{
    QMutexLocker lk(&m_mutex);
    QFileInfo fi(filePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(filePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    for (const TimelineEvent& e : m_events) {
        QJsonObject o;
        o["id"] = e.id;
        o["timestamp"] = e.timestamp.toString(Qt::ISODate);
        o["ingest_ts"] = e.ingestTimestamp.toString(Qt::ISODate);
        o["engine"] = e.sourceEngine;
        o["event_type"] = e.eventType;
        o["severity"] = e.severity;
        o["actor"] = e.actor;
        o["target"] = e.target;
        o["description"] = e.description;
        o["correlation_id"] = e.correlationId;
        QJsonObject meta;
        for (auto it = e.metadata.constBegin(); it != e.metadata.constEnd(); ++it) {
            meta[it.key()] = it.value();
        }
        o["metadata"] = meta;
        o["skew_ms"] = e.skewMs;
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
        f.write("\n");
    }
    f.close();
    return true;
}


QString ForensicTimeline::stixPatternForEntity(const QString& entity) const
{
    if (entity.startsWith("ip:"))      return QString("[ipv4-addr:value = '%1']").arg(entity.mid(3));
    if (entity.startsWith("dom:"))     return QString("[domain-name:value = '%1']").arg(entity.mid(4));
    if (entity.startsWith("hash:"))    return QString("[file:hashes.'SHA-256' = '%1']").arg(entity.mid(5));
    if (entity.startsWith("user:"))    return QString("[user-account:user_id = '%1']").arg(entity.mid(5));
    if (entity.startsWith("path:"))    return QString("[file:name = '%1']").arg(entity.mid(5));
    if (entity.startsWith("proc:"))    return QString("[process:name = '%1']").arg(entity.mid(5));
    if (entity.startsWith("host:"))    return QString("[hostname:value = '%1']").arg(entity.mid(5));
    if (entity.startsWith("ja4:"))     return QString("[network-traffic:extensions.'tls-ext'.ja4 = '%1']").arg(entity.mid(4));
    if (entity.startsWith("ja3:"))     return QString("[network-traffic:extensions.'tls-ext'.ja3 = '%1']").arg(entity.mid(4));
    return "";
}


bool ForensicTimeline::exportToSTIX21(const QString& filePath) const
{
    QMutexLocker lk(&m_mutex);
    QFileInfo fi(filePath);
    QDir().mkpath(fi.absolutePath());

    QJsonObject bundle;
    bundle["type"] = "bundle";
    bundle["id"] = "bundle--" + QUuid::createUuid().toString(QUuid::WithoutBraces);
    QJsonArray objects;

    QHash<QString, QPair<int, QPair<QDateTime, QDateTime>>> entityStats;
    QHash<QString, QString> entityFirstSeverity;
    for (const TimelineEvent& e : m_events) {
        QSet<QString> ents = e.entitiesCache.isEmpty() ? extractEntities(e) : e.entitiesCache;
        for (const QString& ent : ents) {
            auto& es = entityStats[ent];
            es.first++;
            if (!es.second.first.isValid() || e.timestamp < es.second.first) es.second.first = e.timestamp;
            if (!es.second.second.isValid() || e.timestamp > es.second.second) es.second.second = e.timestamp;
            if (!entityFirstSeverity.contains(ent)) entityFirstSeverity[ent] = e.severity;
        }
    }

    QJsonObject identity;
    identity["type"] = "identity";
    identity["spec_version"] = "2.1";
    QString idId = "identity--" + QUuid::createUuid().toString(QUuid::WithoutBraces);
    identity["id"] = idId;
    identity["name"] = "SentinelFirewall";
    identity["identity_class"] = "system";
    identity["created"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    identity["modified"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    objects.append(identity);

    for (auto it = entityStats.constBegin(); it != entityStats.constEnd(); ++it) {
        QString pattern = stixPatternForEntity(it.key());
        if (pattern.isEmpty()) continue;

        QJsonObject ind;
        ind["type"] = "indicator";
        ind["spec_version"] = "2.1";
        ind["id"] = "indicator--" + QUuid::createUuid().toString(QUuid::WithoutBraces);
        ind["created"] = it.value().second.first.toString(Qt::ISODate);
        ind["modified"] = it.value().second.second.toString(Qt::ISODate);
        ind["created_by_ref"] = idId;
        ind["name"] = QString("Sentinel-observed: %1").arg(it.key());
        ind["pattern_type"] = "stix";
        ind["pattern"] = pattern;
        ind["valid_from"] = it.value().second.first.toString(Qt::ISODate);
        QJsonArray labels;
        QString sev = entityFirstSeverity.value(it.key()).toLower();
        if (sev == "critical")    labels.append("malicious-activity");
        else if (sev == "high")   labels.append("malicious-activity");
        else if (sev == "medium") labels.append("anomalous-activity");
        else                       labels.append("benign");
        ind["indicator_types"] = labels;
        ind["x_sentinel_sighting_count"] = it.value().first;
        objects.append(ind);
    }

    bundle["objects"] = objects;
    QFile f(filePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    f.write(QJsonDocument(bundle).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}


QString ForensicTimeline::stripUnsafeXml(const QString& s) const
{
    QString out = s;
    out.replace('&', "&amp;");
    out.replace('<', "&lt;");
    out.replace('>', "&gt;");
    out.replace('"', "&quot;");
    out.replace('\'', "&apos;");
    return out;
}


bool ForensicTimeline::exportToOpenIOC(const QString& filePath, const QString& iocId) const
{
    QMutexLocker lk(&m_mutex);
    QFileInfo fi(filePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(filePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QTextStream ts(&f);
    QString id = iocId.isEmpty() ? QUuid::createUuid().toString(QUuid::WithoutBraces) : iocId;

    ts << "<?xml version=\"1.0\" encoding=\"us-ascii\"?>\n";
    ts << QString("<ioc xmlns=\"http://schemas.mandiant.com/2010/ioc\" id=\"%1\" "
                   "last-modified=\"%2\">\n")
        .arg(id, QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    ts << "  <short_description>SentinelFirewall forensic timeline export</short_description>\n";
    ts << QString("  <description>Auto-generated from %1 timeline events</description>\n")
        .arg(m_events.size());
    ts << "  <authored_by>SentinelFirewall</authored_by>\n";
    ts << QString("  <authored_date>%1</authored_date>\n")
        .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    ts << "  <links/>\n";
    ts << "  <definition>\n";
    ts << QString("    <Indicator operator=\"OR\" id=\"%1\">\n")
        .arg(QUuid::createUuid().toString(QUuid::WithoutBraces));

    QSet<QString> seen;
    for (const TimelineEvent& e : m_events) {
        QSet<QString> ents = e.entitiesCache.isEmpty() ? extractEntities(e) : e.entitiesCache;
        for (const QString& ent : ents) {
            if (seen.contains(ent)) continue;
            seen.insert(ent);
            QString iocType, value;
            if (ent.startsWith("ip:"))         { iocType = "Network/DNS"; value = ent.mid(3); }
            else if (ent.startsWith("dom:"))   { iocType = "Network/DNS"; value = ent.mid(4); }
            else if (ent.startsWith("hash:"))  { iocType = "FileItem/Sha256sum"; value = ent.mid(5); }
            else if (ent.startsWith("path:"))  { iocType = "FileItem/FullPath"; value = ent.mid(5); }
            else if (ent.startsWith("proc:"))  { iocType = "ProcessItem/name"; value = ent.mid(5); }
            else if (ent.startsWith("user:"))  { iocType = "UserItem/Username"; value = ent.mid(5); }
            else continue;
            ts << QString("      <IndicatorItem id=\"%1\" condition=\"is\">\n")
                .arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
            ts << QString("        <Context document=\"%1\" search=\"%1\" type=\"mir\"/>\n").arg(iocType);
            ts << QString("        <Content type=\"string\">%1</Content>\n").arg(stripUnsafeXml(value));
            ts << "      </IndicatorItem>\n";
        }
    }
    ts << "    </Indicator>\n";
    ts << "  </definition>\n";
    ts << "</ioc>\n";
    f.close();
    return true;
}


bool ForensicTimeline::exportToSyslogCEF(const QString& filePath) const
{
    QMutexLocker lk(&m_mutex);
    QFileInfo fi(filePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(filePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QTextStream ts(&f);
    for (const TimelineEvent& e : m_events) {
        int cefSev = severityScore(e.severity) / 5;
        if (cefSev > 10) cefSev = 10;
        QString cefName = e.eventType;
        cefName.replace('|', "\\|");
        QString sig = e.sourceEngine + ":" + e.eventType;
        QString msg = e.description; msg.replace('|', "\\|");
        ts << QString("%1 sentinel CEF:0|Anthropic|SentinelFirewall|v9.10|%2|%3|%4|src=%5 dst=%6 act=%7 msg=%8\n")
            .arg(e.timestamp.toString(Qt::ISODate), sig, cefName)
            .arg(cefSev)
            .arg(e.actor, e.target, e.eventType, msg.left(500));
    }
    f.close();
    return true;
}


bool ForensicTimeline::savePersistence()
{
    QFileInfo fi(m_persistencePath);
    QDir().mkpath(fi.absolutePath());
    QFile f(m_persistencePath);
    if (!f.open(QFile::WriteOnly | QFile::Text | QFile::Truncate)) return false;
    QList<TimelineEvent> snap;
    {
        QMutexLocker lk(&m_mutex);
        snap = m_events;
    }
    int saved = 0;
    for (const TimelineEvent& e : snap) {
        QJsonObject o;
        o["id"] = e.id;
        o["ts"] = e.timestamp.toString(Qt::ISODate);
        o["ingest"] = e.ingestTimestamp.toString(Qt::ISODate);
        o["engine"] = e.sourceEngine;
        o["event_type"] = e.eventType;
        o["severity"] = e.severity;
        o["actor"] = e.actor;
        o["target"] = e.target;
        o["desc"] = e.description;
        o["cid"] = e.correlationId;
        QJsonObject meta;
        for (auto it = e.metadata.constBegin(); it != e.metadata.constEnd(); ++it) {
            meta[it.key()] = it.value();
        }
        o["meta"] = meta;
        f.write(QJsonDocument(o).toJson(QJsonDocument::Compact));
        f.write("\n");
        saved++;
    }
    f.close();
    {
        QMutexLocker lk(&m_mutex);
        m_persistenceWrites++;
    }
    emit persistenceUpdated(saved);
    return true;
}


bool ForensicTimeline::loadPersistence()
{
    QFile f(m_persistencePath);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return false;
    int loaded = 0;
    QList<TimelineEvent> all;
    while (!f.atEnd()) {
        QByteArray line = f.readLine().trimmed();
        if (line.isEmpty()) continue;
        QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject()) continue;
        QJsonObject o = doc.object();
        TimelineEvent e;
        e.id = o.value("id").toString();
        e.timestamp = QDateTime::fromString(o.value("ts").toString(), Qt::ISODate);
        e.ingestTimestamp = QDateTime::fromString(o.value("ingest").toString(), Qt::ISODate);
        e.sourceEngine = o.value("engine").toString();
        e.eventType = o.value("event_type").toString();
        e.severity = o.value("severity").toString();
        e.actor = o.value("actor").toString();
        e.target = o.value("target").toString();
        e.description = o.value("desc").toString();
        e.correlationId = o.value("cid").toString();
        QJsonObject meta = o.value("meta").toObject();
        for (auto it = meta.begin(); it != meta.end(); ++it) {
            e.metadata.insert(it.key(), it.value().toString());
        }
        e.entitiesCache = extractEntities(e);
        all.append(e);
        loaded++;
    }
    f.close();
    {
        QMutexLocker lk(&m_mutex);
        m_events = all;
        while (m_events.size() > m_maxEvents) m_events.removeFirst();
    }
    return loaded > 0;
}


void ForensicTimeline::onPersistenceTimer()
{
    if (!m_running) return;
    savePersistence();
}


void ForensicTimeline::onRateCheckTimer()
{
    if (!m_running) return;
    QHash<QString, int> rates;
    {
        QMutexLocker lk(&m_mutex);
        for (auto it = m_engineRecentEventTimes.constBegin();
             it != m_engineRecentEventTimes.constEnd(); ++it) {
            rates[it.key()] = it.value().size();
        }
    }
    for (auto it = rates.constBegin(); it != rates.constEnd(); ++it) {
        if (it.value() > 100) {
            emit eventRateAnomaly(it.key(), it.value());
            emit logMessage("WARN",
                QString("[ForensicTimeline] Rate anomaly: engine %1 emitted %2 events in last 60s")
                    .arg(it.key()).arg(it.value()));
        }
    }
}


void ForensicTimeline::detectTimeSkew()
{
    QMutexLocker lk(&m_mutex);
    QHash<QString, qint64> skewByEngine;
    QHash<QString, int> countByEngine;
    for (const TimelineEvent& e : m_events) {
        skewByEngine[e.sourceEngine] += e.skewMs;
        countByEngine[e.sourceEngine]++;
    }
    for (auto it = skewByEngine.constBegin(); it != skewByEngine.constEnd(); ++it) {
        int n = countByEngine.value(it.key());
        if (n > 0) m_engineSkewMs[it.key()] = it.value() / n;
    }
}


void ForensicTimeline::clearEventsOlderThan(const QDateTime& cutoff)
{
    QMutexLocker lk(&m_mutex);
    int removed = 0;
    while (!m_events.isEmpty() && m_events.first().timestamp < cutoff) {
        m_events.removeFirst();
        removed++;
    }
    if (removed > 0) {
        emit logMessage("INFO",
            QString("[ForensicTimeline] Pruned %1 events older than %2")
                .arg(removed).arg(cutoff.toString(Qt::ISODate)));
    }
}


QVariantMap ForensicTimeline::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_events"]         = m_events.size();
    m["events_recorded"]      = (qulonglong)m_eventsRecorded;
    m["incidents_built"]      = (qulonglong)m_incidentsBuilt;
    m["incidents_cached"]     = m_incidents.size();
    m["persistence_writes"]   = (qulonglong)m_persistenceWrites;
    m["skew_detected"]        = (qulonglong)m_skewDetected;
    m["max_events"]           = m_maxEvents;
    m["correlation_window"]   = m_correlationWindowSec;
    m["skew_tolerance"]       = m_skewToleranceSec;
    m["persistence_interval"] = m_persistenceIntervalSec;
    m["persistence_path"]     = m_persistencePath;

    QHash<QString, int> byEngine, bySev, byEventType;
    for (const TimelineEvent& e : m_events) {
        byEngine[e.sourceEngine]++;
        bySev[e.severity]++;
        byEventType[e.eventType]++;
    }
    QVariantMap pe, ps, pt;
    for (auto it = byEngine.constBegin(); it != byEngine.constEnd(); ++it)    pe[it.key()] = it.value();
    for (auto it = bySev.constBegin(); it != bySev.constEnd(); ++it)          ps[it.key()] = it.value();
    for (auto it = byEventType.constBegin(); it != byEventType.constEnd(); ++it) {
        if (it.value() > 2) pt[it.key()] = it.value();
    }
    m["events_by_engine"]     = pe;
    m["events_by_severity"]   = ps;
    m["events_by_type_top"]   = pt;

    QVariantMap skews;
    for (auto it = m_engineSkewMs.constBegin(); it != m_engineSkewMs.constEnd(); ++it) {
        skews[it.key()] = (qlonglong)it.value();
    }
    m["engine_skew_ms"] = skews;
    return m;
}
