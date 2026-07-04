// ============================================================================
//  SentinelFirewall v9.4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "XDREngine.h"
#include "FirewallEngine.h"
#include "AutoIsolation.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "CheckpointEngine.h"
#include "SOAREngine.h"
#include "AlertManager.h"

#include <QUuid>
#include <QMutexLocker>
#include <QHostAddress>
#include <queue>


QSet<QString> XDREvent::entities() const
{
    QSet<QString> e;
    if (!srcIp.isEmpty())       e.insert("ip:" + srcIp);
    if (!dstIp.isEmpty())       e.insert("ip:" + dstIp);
    if (!user.isEmpty())        e.insert("user:" + user);
    if (!hostname.isEmpty())    e.insert("host:" + hostname);
    if (!fileHash.isEmpty())    e.insert("hash:" + fileHash);
    if (!filePath.isEmpty())    e.insert("path:" + filePath);
    if (!processName.isEmpty()) e.insert("proc:" + processName);
    if (!domain.isEmpty())      e.insert("dom:" + domain);
    if (!tlsJa4.isEmpty())      e.insert("ja4:" + tlsJa4);
    if (!tlsJa3.isEmpty())      e.insert("ja3:" + tlsJa3);
    if (dstPort > 0 && !dstIp.isEmpty()) {
        e.insert(QString("svc:%1:%2").arg(dstIp).arg(dstPort));
    }
    return e;
}


XDREngine::XDREngine(QObject* parent) : QObject(parent)
{
    m_corrTimer = new QTimer(this);
    m_corrTimer->setInterval(30000);
    connect(m_corrTimer, &QTimer::timeout, this, &XDREngine::correlationCycle);
}

XDREngine::~XDREngine() { stop(); }

void XDREngine::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void XDREngine::setAutoIsolation(AutoIsolation* a)            { m_isolation = a; }
void XDREngine::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void XDREngine::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void XDREngine::setCheckpointEngine(CheckpointEngine* c)      { m_checkpoint = c; }
void XDREngine::setSOAREngine(SOAREngine* s)                  { m_soar = s; }
void XDREngine::setAlertManager(AlertManager* a)              { m_alerts = a; }

void XDREngine::setCorrelationWindowSec(int s)   { m_correlationWindowSec = s; }
void XDREngine::setMinEventsForIncident(int n)   { m_minEventsForIncident = n; }
void XDREngine::setMinEnginesForIncident(int n)  { m_minEnginesForIncident = n; }
void XDREngine::setAutoResponseThreshold(int s)  { m_autoResponseThreshold = s; }
void XDREngine::enableAutoResponse(bool on)       { m_autoResponseEnabled = on; }
bool XDREngine::isRunning() const                 { return m_running; }


void XDREngine::start()
{
    if (m_running) return;
    m_running = true;
    if (!m_alreadyStarted) {
        m_corrTimer->start();
        m_alreadyStarted = true;
    }
    emit logMessage("INFO",
        QString("[XDR] Started - window=%1s min_events=%2 min_engines=%3 auto_response_at=%4 auto=%5")
            .arg(m_correlationWindowSec)
            .arg(m_minEventsForIncident).arg(m_minEnginesForIncident)
            .arg(m_autoResponseThreshold).arg(m_autoResponseEnabled));
}

void XDREngine::stop()
{
    m_running = false;
    if (m_corrTimer) m_corrTimer->stop();
}


int XDREngine::severityToScore(const QString& sev) const
{
    QString s = sev.toUpper();
    if (s == "CRITICAL" || s == "CRIT") return 50;
    if (s == "HIGH")                      return 30;
    if (s == "MEDIUM" || s == "MED" || s == "WARN") return 15;
    if (s == "LOW")                       return 5;
    if (s == "INFO")                      return 1;
    bool ok = false;
    int n = sev.toInt(&ok);
    if (ok) return n;
    return 0;
}

KillChainPhase XDREngine::phaseFromMitreTactic(const QString& tactic) const
{
    QString t = tactic.toLower().replace('-', '_').replace(' ', '_');
    if (t.contains("recon"))                  return KillChainPhase::RECON;
    if (t.contains("resource_dev"))           return KillChainPhase::RECON;
    if (t.contains("initial_access"))         return KillChainPhase::INITIAL_ACCESS;
    if (t.contains("execution"))              return KillChainPhase::EXECUTION;
    if (t.contains("persistence"))            return KillChainPhase::PERSISTENCE;
    if (t.contains("priv") || t.contains("escal")) return KillChainPhase::PRIVILEGE_ESCALATION;
    if (t.contains("evasion") || t.contains("defense")) return KillChainPhase::DEFENSE_EVASION;
    if (t.contains("credential"))             return KillChainPhase::CREDENTIAL_ACCESS;
    if (t.contains("discovery"))              return KillChainPhase::DISCOVERY;
    if (t.contains("lateral"))                return KillChainPhase::LATERAL_MOVEMENT;
    if (t.contains("collection"))             return KillChainPhase::COLLECTION;
    if (t.contains("c2") || t.contains("command_and_control")) return KillChainPhase::COMMAND_AND_CONTROL;
    if (t.contains("exfil"))                  return KillChainPhase::EXFILTRATION;
    if (t.contains("impact"))                 return KillChainPhase::IMPACT;
    return KillChainPhase::UNKNOWN;
}

QString XDREngine::phaseString(KillChainPhase p) const
{
    switch (p) {
        case KillChainPhase::RECON:                   return "Reconnaissance";
        case KillChainPhase::INITIAL_ACCESS:          return "Initial Access";
        case KillChainPhase::EXECUTION:               return "Execution";
        case KillChainPhase::PERSISTENCE:             return "Persistence";
        case KillChainPhase::PRIVILEGE_ESCALATION:    return "Privilege Escalation";
        case KillChainPhase::DEFENSE_EVASION:         return "Defense Evasion";
        case KillChainPhase::CREDENTIAL_ACCESS:       return "Credential Access";
        case KillChainPhase::DISCOVERY:               return "Discovery";
        case KillChainPhase::LATERAL_MOVEMENT:        return "Lateral Movement";
        case KillChainPhase::COLLECTION:              return "Collection";
        case KillChainPhase::COMMAND_AND_CONTROL:     return "Command & Control";
        case KillChainPhase::EXFILTRATION:            return "Exfiltration";
        case KillChainPhase::IMPACT:                  return "Impact";
        default:                                       return "Unknown";
    }
}

QString XDREngine::killChainStringFromPhases(const QSet<int>& phases) const
{
    QList<int> sorted = phases.values();
    std::sort(sorted.begin(), sorted.end());
    QStringList parts;
    for (int p : sorted) parts.append(phaseString(static_cast<KillChainPhase>(p)));
    return parts.join(" -> ");
}

QString XDREngine::incidentStatusString(XDRIncidentStatus s) const
{
    switch (s) {
        case XDRIncidentStatus::NEW:            return "NEW";
        case XDRIncidentStatus::INVESTIGATING:  return "INVESTIGATING";
        case XDRIncidentStatus::CONTAINED:      return "CONTAINED";
        case XDRIncidentStatus::RESOLVED:       return "RESOLVED";
        case XDRIncidentStatus::ARCHIVED:       return "ARCHIVED";
        case XDRIncidentStatus::FALSE_POSITIVE: return "FALSE_POSITIVE";
    }
    return "?";
}


XDREvent XDREngine::legacyMapToEvent(const QString& source, const QVariantMap& m) const
{
    XDREvent e;
    e.id = m.value("id", QUuid::createUuid().toString(QUuid::WithoutBraces).left(12)).toString();
    e.sourceEngine = source;
    e.eventType    = m.value("type", m.value("event_type", "")).toString();
    e.severity     = m.value("severity", "INFO").toString();

    e.srcIp        = m.value("src_ip", m.value("source_ip", m.value("ip", ""))).toString();
    e.dstIp        = m.value("dst_ip", m.value("destination_ip", "")).toString();
    e.dstPort      = m.value("dst_port", m.value("port", 0)).toInt();
    e.user         = m.value("user", m.value("username", "")).toString();
    e.hostname     = m.value("hostname", m.value("host", "")).toString();
    e.fileHash     = m.value("hash", m.value("sha256", m.value("file_hash", ""))).toString();
    e.filePath     = m.value("file_path", m.value("path", "")).toString();
    e.processName  = m.value("process", m.value("process_name", "")).toString();
    e.domain       = m.value("domain", "").toString();
    e.tlsJa4       = m.value("ja4", "").toString();
    e.tlsJa3       = m.value("ja3", "").toString();

    QStringList tactics  = m.value("mitre_tactics", QStringList()).toStringList();
    QStringList techs    = m.value("mitre_techniques", QStringList()).toStringList();
    e.mitreTactics       = tactics;
    e.mitreTechniques    = techs;

    KillChainPhase best = KillChainPhase::UNKNOWN;
    for (const QString& t : tactics) {
        KillChainPhase p = phaseFromMitreTactic(t);
        if (p != KillChainPhase::UNKNOWN) {
            if (best == KillChainPhase::UNKNOWN ||
                static_cast<int>(p) > static_cast<int>(best)) best = p;
        }
    }
    e.phase = best;

    e.description = m.value("description", m.value("message", "")).toString();
    e.ts = QDateTime::currentDateTimeUtc();
    return e;
}


void XDREngine::ingestEvent(const QString& source, const QVariantMap& event)
{
    XDREvent e = legacyMapToEvent(source, event);
    ingestStructuredEvent(e);
}

void XDREngine::ingestStructuredEvent(const XDREvent& e)
{
    QMutexLocker lk(&m_mutex);
    if (m_eventBuffer.size() >= MAX_BUFFER) m_eventBuffer.removeFirst();
    m_eventBuffer.append(e);
    m_eventsIngested++;
}

void XDREngine::correlate(const QVariantMap& contextSnapshot)
{
    ingestEvent("firewall_engine", contextSnapshot);
}

void XDREngine::correlationCycle()
{
    if (!m_running) return;
    correlateGraphBased();
    m_correlationCycles++;
}

void XDREngine::correlateNow() { correlateGraphBased(); }


QList<QList<int>> XDREngine::findConnectedComponents(const QList<XDREvent>& events)
{
    QHash<QString, QList<int>> entityToEvents;
    for (int i = 0; i < events.size(); ++i) {
        QSet<QString> ents = events[i].entities();
        for (const QString& ent : ents) entityToEvents[ent].append(i);
    }

    QHash<int, QSet<int>> adj;
    for (auto it = entityToEvents.constBegin(); it != entityToEvents.constEnd(); ++it) {
        const QList<int>& evtList = it.value();
        if (evtList.size() < 2) continue;
        for (int i = 0; i < evtList.size(); ++i) {
            for (int j = i + 1; j < evtList.size(); ++j) {
                adj[evtList[i]].insert(evtList[j]);
                adj[evtList[j]].insert(evtList[i]);
            }
        }
    }

    QList<QList<int>> components;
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
                if (!visited.contains(n)) {
                    visited.insert(n);
                    bfsQ.push(n);
                }
            }
        }
        if (!component.isEmpty()) components.append(component);
    }
    return components;
}


int XDREngine::scoreCandidate(const QList<XDREvent>& component, double& timeDensityOut, int& phasesOut) const
{
    if (component.isEmpty()) {
        timeDensityOut = 0; phasesOut = 0; return 0;
    }
    int sevSum = 0;
    QSet<QString> uniqueEngines;
    QSet<QString> uniqueTechniques;
    QSet<int> uniquePhases;
    qint64 minTs = LLONG_MAX, maxTs = 0;
    for (const XDREvent& e : component) {
        sevSum += severityToScore(e.severity);
        uniqueEngines.insert(e.sourceEngine);
        for (const QString& t : e.mitreTechniques) uniqueTechniques.insert(t);
        if (e.phase != KillChainPhase::UNKNOWN) uniquePhases.insert(static_cast<int>(e.phase));
        qint64 ts = e.ts.toMSecsSinceEpoch();
        if (ts < minTs) minTs = ts;
        if (ts > maxTs) maxTs = ts;
    }
    double timeSpanSec = qMax(qint64(1), (maxTs - minTs) / 1000);
    timeDensityOut = component.size() / timeSpanSec;
    phasesOut = uniquePhases.size();

    int score = 0;
    score += qMin(sevSum, 100);
    score += uniqueEngines.size() * 5;
    score += uniqueTechniques.size() * 3;
    score += uniquePhases.size() * 8;
    if (timeDensityOut > 0.5) score += 20;
    else if (timeDensityOut > 0.1) score += 10;

    return qMin(score, 100);
}


XDRIncident XDREngine::buildIncidentFromComponent(const QList<XDREvent>& component,
                                                     int score, double density, int phases)
{
    XDRIncident inc;
    inc.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    inc.severity = score;

    QSet<QString> entSet, engSet, srcSet, techSet, tactSet;
    QSet<int> phaseSet;
    qint64 minTs = LLONG_MAX, maxTs = 0;
    QStringList iocs;

    for (const XDREvent& e : component) {
        engSet.insert(e.sourceEngine);
        srcSet.insert(e.sourceEngine);
        for (const QString& t : e.mitreTactics)    tactSet.insert(t);
        for (const QString& t : e.mitreTechniques) techSet.insert(t);
        if (e.phase != KillChainPhase::UNKNOWN) phaseSet.insert(static_cast<int>(e.phase));
        for (const QString& ent : e.entities())    entSet.insert(ent);

        if (!e.srcIp.isEmpty())    iocs.append("ip:" + e.srcIp);
        if (!e.dstIp.isEmpty())    iocs.append("ip:" + e.dstIp);
        if (!e.fileHash.isEmpty()) iocs.append("hash:" + e.fileHash);
        if (!e.domain.isEmpty())   iocs.append("domain:" + e.domain);
        if (!e.tlsJa4.isEmpty())   iocs.append("ja4:" + e.tlsJa4);

        qint64 ts = e.ts.toMSecsSinceEpoch();
        if (ts < minTs) minTs = ts;
        if (ts > maxTs) maxTs = ts;
        inc.events.append(e);

        QVariantMap legacy;
        legacy["source"]   = e.sourceEngine;
        legacy["type"]     = e.eventType;
        legacy["severity"] = e.severity;
        legacy["src_ip"]   = e.srcIp;
        legacy["dst_ip"]   = e.dstIp;
        legacy["user"]     = e.user;
        legacy["hash"]     = e.fileHash;
        legacy["description"] = e.description;
        legacy["ts"]       = e.ts.toString(Qt::ISODate);
        inc.eventsLegacy.append(legacy);
    }

    inc.contributingEngines = QStringList(engSet.values());
    inc.sources             = QStringList(srcSet.values());
    inc.affectedEntities    = QStringList(entSet.values());
    inc.mitreTactics        = tactSet;
    inc.mitreTechniques     = techSet;
    inc.phasesObserved      = phaseSet;
    inc.killChainProgression = phases;
    inc.killChainNarrative  = killChainStringFromPhases(phaseSet);
    inc.iocs                = iocs;
    inc.iocs.removeDuplicates();
    inc.firstSeen           = QDateTime::fromMSecsSinceEpoch(minTs);
    inc.lastSeen            = QDateTime::fromMSecsSinceEpoch(maxTs);
    inc.timeSpanSec         = qMax(qint64(0), (maxTs - minTs) / 1000);
    inc.timeDensity         = density;

    QString primaryActor;
    for (const XDREvent& e : component) {
        if (!e.srcIp.isEmpty()) { primaryActor = e.srcIp; break; }
        if (!e.user.isEmpty())  { primaryActor = e.user; break; }
    }
    QString primaryTactic = tactSet.isEmpty() ? "Multi-tactic" : *tactSet.begin();
    inc.title = QString("%1 incident: %2 (%3 events from %4 engines)")
        .arg(primaryTactic, primaryActor.isEmpty() ? "multi-entity" : primaryActor)
        .arg(component.size()).arg(engSet.size());

    inc.summary = QString("Score=%1 engines=%2 techniques=%3 phases=%4/13 timespan=%5s density=%6/s")
        .arg(score).arg(engSet.size()).arg(techSet.size())
        .arg(phases).arg(inc.timeSpanSec)
        .arg(QString::number(density, 'f', 2));
    inc.rationale = QString("Graph correlation of events sharing entities; kill chain: %1")
        .arg(inc.killChainNarrative.isEmpty() ? "unknown" : inc.killChainNarrative);

    return inc;
}


void XDREngine::considerMergeOrCreate(const XDRIncident& candidate)
{
    int existingIdx = -1;
    QSet<QString> candEntities = QSet<QString>(candidate.affectedEntities.begin(),
                                                  candidate.affectedEntities.end());
    for (int i = 0; i < m_incidents.size(); ++i) {
        if (m_incidents[i].resolved) continue;
        if (m_incidents[i].status == XDRIncidentStatus::FALSE_POSITIVE) continue;
        QSet<QString> existingEnts = QSet<QString>(m_incidents[i].affectedEntities.begin(),
                                                     m_incidents[i].affectedEntities.end());
        QSet<QString> intersect = candEntities;
        intersect.intersect(existingEnts);
        double overlap = candEntities.isEmpty() ? 0 :
            double(intersect.size()) / qMin(candEntities.size(), existingEnts.size());
        if (overlap >= 0.5) { existingIdx = i; break; }
    }

    if (existingIdx >= 0) {
        XDRIncident& inc = m_incidents[existingIdx];
        QSet<QString> have;
        for (const XDREvent& e : inc.events) have.insert(e.id);
        for (const XDREvent& e : candidate.events) {
            if (!have.contains(e.id)) inc.events.append(e);
        }
        QSet<QString> ent(inc.affectedEntities.begin(), inc.affectedEntities.end());
        ent.unite(candEntities);
        inc.affectedEntities = QStringList(ent.values());
        QSet<QString> eng(inc.contributingEngines.begin(), inc.contributingEngines.end());
        eng.unite(QSet<QString>(candidate.contributingEngines.begin(),
                                  candidate.contributingEngines.end()));
        inc.contributingEngines = QStringList(eng.values());
        inc.sources = inc.contributingEngines;
        inc.mitreTactics.unite(candidate.mitreTactics);
        inc.mitreTechniques.unite(candidate.mitreTechniques);
        inc.phasesObserved.unite(candidate.phasesObserved);
        inc.killChainProgression = inc.phasesObserved.size();
        inc.killChainNarrative = killChainStringFromPhases(inc.phasesObserved);
        inc.severity = qMax(inc.severity, candidate.severity);
        inc.lastSeen = candidate.lastSeen > inc.lastSeen ? candidate.lastSeen : inc.lastSeen;
        inc.timeSpanSec = inc.firstSeen.secsTo(inc.lastSeen);
        QSet<QString> iocSet(inc.iocs.begin(), inc.iocs.end());
        for (const QString& ioc : candidate.iocs) iocSet.insert(ioc);
        inc.iocs = QStringList(iocSet.values());
        emit incidentUpdated(inc);
        emit logMessage("INFO",
            QString("[XDR] Updated incident %1 - now %2 events, %3 engines, sev=%4, kill_chain=%5")
                .arg(inc.id).arg(inc.events.size()).arg(eng.size()).arg(inc.severity)
                .arg(inc.killChainNarrative.isEmpty() ? "unknown" : inc.killChainNarrative));
        if (m_autoResponseEnabled && inc.severity >= m_autoResponseThreshold &&
            !inc.autoResponseTriggered) triggerAutoResponse(inc);
    } else {
        XDRIncident inc = candidate;
        inc.status = XDRIncidentStatus::NEW;
        if (m_incidents.size() >= MAX_HISTORY) m_incidents.removeFirst();
        m_incidents.append(inc);
        m_incidentsCreated++;

        emit incidentCreated(inc);
        emit logMessage("CRIT",
            QString("[XDR] NEW incident %1 - %2 events, engines=[%3], sev=%4, kill_chain=%5")
                .arg(inc.id).arg(inc.events.size())
                .arg(inc.contributingEngines.join(","))
                .arg(inc.severity)
                .arg(inc.killChainNarrative.isEmpty() ? "unknown" : inc.killChainNarrative));
        if (inc.killChainProgression >= 3) {
            emit killChainProgression(inc.id, inc.killChainProgression);
        }
        if (m_autoResponseEnabled && inc.severity >= m_autoResponseThreshold) {
            triggerAutoResponse(m_incidents.last());
        }
        recordToTimeline(m_incidents.last());
        if (inc.severity >= 80) reportPostExploit(m_incidents.last());
    }
}


void XDREngine::triggerAutoResponse(XDRIncident& inc)
{
    if (inc.autoResponseTriggered) return;
    inc.autoResponseTriggered = true;
    QStringList actions;

    if (m_isolation) {
        for (const QString& ent : inc.affectedEntities) {
            if (ent.startsWith("ip:")) {
                QString ip = ent.mid(3);
                QHostAddress addr(ip);
                if (!addr.isLoopback()) {
                    m_isolation->isolateDevice(ip,
                        IsolationMode::LAN_ONLY,
                        IsolationReason::OTHER,
                        "XDREngine",
                        "CRITICAL",
                        QString("XDR incident %1 sev=%2: %3")
                            .arg(inc.id).arg(inc.severity).arg(inc.title));
                    actions.append("isolate:" + ip);
                }
            }
        }
    }

    if (inc.mitreTechniques.contains("T1486") || inc.mitreTechniques.contains("T1490") ||
        inc.killChainProgression >= 5) {
        if (m_checkpoint) {
            actions.append("checkpoint_restore_recommended");
        }
    }

    actions.append(QString("audit_via_timeline"));
    actions.append(QString("alert_severity_%1").arg(inc.severity));
    inc.responseActions = actions;
    m_autoResponsesTriggered++;

    emit autoResponseTriggered(inc.id, actions);
    emit logMessage("CRIT",
        QString("[XDR] AUTO-RESPONSE on incident %1 (sev=%2) - %3")
            .arg(inc.id).arg(inc.severity).arg(actions.join(", ")));
}


void XDREngine::recordToTimeline(const XDRIncident& inc)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["incident_id"]   = inc.id;
    meta["severity"]      = QString::number(inc.severity);
    meta["engines"]       = inc.contributingEngines.join(",");
    meta["techniques"]    = QStringList(inc.mitreTechniques.values()).join(",");
    meta["kill_chain"]    = inc.killChainNarrative;
    meta["entities"]      = inc.affectedEntities.join(",");
    meta["events_count"]  = QString::number(inc.events.size());
    QString sev = inc.severity >= 80 ? "CRITICAL" :
                  inc.severity >= 60 ? "HIGH" :
                  inc.severity >= 30 ? "MEDIUM" : "LOW";
    QString actor = inc.affectedEntities.isEmpty() ? "system" : inc.affectedEntities.first();
    m_timeline->recordEvent("XDREngine", "incident_correlated",
        sev, actor,
        inc.contributingEngines.join("+"),
        QString("%1 [%2] - %3").arg(inc.title, incidentStatusString(inc.status), inc.summary),
        meta);
}

void XDREngine::reportPostExploit(const XDRIncident& inc)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = inc.id;
    f.title = inc.title;
    f.severity = inc.severity >= 90 ? "CRITICAL" : "HIGH";
    f.phase = inc.killChainNarrative.isEmpty() ? "Multi-phase" : inc.killChainNarrative;
    f.affectedComponent = inc.affectedEntities.join("; ");
    f.attackChain = QString("%1 events from engines [%2] over %3 seconds. Techniques: %4. Phases: %5/13.")
        .arg(inc.events.size()).arg(inc.contributingEngines.join(","))
        .arg(inc.timeSpanSec).arg(QStringList(inc.mitreTechniques.values()).join(","))
        .arg(inc.killChainProgression);
    f.postExploitProof = QString("XDR correlation score=%1, time_density=%2/s, IOCs=%3")
        .arg(inc.severity)
        .arg(QString::number(inc.timeDensity, 'f', 2))
        .arg(inc.iocs.size());
    f.recommendedFix = inc.responseActions.isEmpty() ?
        "Investigate affected entities; consider full network isolation; review CheckpointEngine for restore" :
        inc.responseActions.join("; ");
    f.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(f);
}


void XDREngine::correlateGraphBased()
{
    QList<XDREvent> recent;
    {
        QMutexLocker lk(&m_mutex);
        QDateTime windowStart = QDateTime::currentDateTimeUtc().addSecs(-m_correlationWindowSec);
        for (const XDREvent& e : m_eventBuffer) {
            if (e.ts >= windowStart) recent.append(e);
        }
    }
    if (recent.size() < m_minEventsForIncident) return;

    QList<QList<int>> components = findConnectedComponents(recent);

    for (const QList<int>& comp : components) {
        if (comp.size() < m_minEventsForIncident) continue;

        QList<XDREvent> compEvents;
        for (int idx : comp) compEvents.append(recent[idx]);

        QSet<QString> uniqueEngines;
        for (const XDREvent& e : compEvents) uniqueEngines.insert(e.sourceEngine);
        if (uniqueEngines.size() < m_minEnginesForIncident) continue;

        double density = 0;
        int phases = 0;
        int score = scoreCandidate(compEvents, density, phases);
        if (score < 25) continue;

        XDRIncident candidate = buildIncidentFromComponent(compEvents, score, density, phases);

        QMutexLocker lk(&m_mutex);
        considerMergeOrCreate(candidate);
    }
}


bool XDREngine::resolveIncident(const QString& id, const QString& by, const QString& note)
{
    QMutexLocker lk(&m_mutex);
    for (XDRIncident& inc : m_incidents) {
        if (inc.id == id && !inc.resolved) {
            inc.resolved = true;
            inc.status = XDRIncidentStatus::RESOLVED;
            inc.resolvedBy = by;
            inc.resolution = note;
            m_incidentsResolved++;
            lk.unlock();
            emit incidentResolved(inc);
            emit logMessage("INFO",
                QString("[XDR] Incident %1 resolved by %2 - %3").arg(id, by, note));
            return true;
        }
    }
    return false;
}

bool XDREngine::markFalsePositive(const QString& id, const QString& by)
{
    QMutexLocker lk(&m_mutex);
    for (XDRIncident& inc : m_incidents) {
        if (inc.id == id) {
            inc.resolved = true;
            inc.status = XDRIncidentStatus::FALSE_POSITIVE;
            inc.resolvedBy = by;
            inc.resolution = "false positive";
            lk.unlock();
            emit incidentResolved(inc);
            emit logMessage("INFO",
                QString("[XDR] Incident %1 marked false positive by %2").arg(id, by));
            return true;
        }
    }
    return false;
}


QList<XDRIncident> XDREngine::activeIncidents() const
{
    QMutexLocker lk(&m_mutex);
    QList<XDRIncident> out;
    for (const XDRIncident& inc : m_incidents) {
        if (!inc.resolved && inc.status != XDRIncidentStatus::FALSE_POSITIVE) {
            out.append(inc);
        }
    }
    return out;
}

QList<XDRIncident> XDREngine::recentIncidents(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_incidents.size() <= limit) return m_incidents;
    return m_incidents.mid(m_incidents.size() - limit);
}

XDRIncident XDREngine::findIncident(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    for (const XDRIncident& inc : m_incidents) if (inc.id == id) return inc;
    return XDRIncident();
}


QVariantMap XDREngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    int active = 0, resolved = 0, fps = 0;
    int sevSum = 0, sevMax = 0;
    for (const XDRIncident& inc : m_incidents) {
        if (inc.status == XDRIncidentStatus::FALSE_POSITIVE) { fps++; continue; }
        if (inc.resolved) resolved++;
        else active++;
        sevSum += inc.severity;
        sevMax = qMax(sevMax, inc.severity);
    }
    QVariantMap m;
    m["events_ingested"]            = (qulonglong)m_eventsIngested;
    m["incidents_created"]          = (qulonglong)m_incidentsCreated;
    m["incidents_resolved"]         = (qulonglong)m_incidentsResolved;
    m["active_incidents"]           = active;
    m["resolved_incidents"]         = resolved;
    m["false_positives"]            = fps;
    m["max_severity_seen"]          = sevMax;
    m["avg_severity"]               = (active + resolved) > 0 ?
        sevSum / qMax(1, (active + resolved)) : 0;
    m["auto_responses_triggered"]   = (qulonglong)m_autoResponsesTriggered;
    m["correlation_cycles"]         = (qulonglong)m_correlationCycles;
    m["buffer_size"]                = m_eventBuffer.size();
    m["correlation_window_sec"]     = m_correlationWindowSec;
    m["min_events_for_incident"]    = m_minEventsForIncident;
    m["min_engines_for_incident"]   = m_minEnginesForIncident;
    m["auto_response_threshold"]    = m_autoResponseThreshold;
    m["auto_response_enabled"]      = m_autoResponseEnabled;
    return m;
}
