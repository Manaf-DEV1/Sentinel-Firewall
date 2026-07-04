#include "SigmaHunter.h"
#include "ForensicTimeline.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>
#include <QTextStream>

SigmaHunter::SigmaHunter(QObject* parent) : QObject(parent) {}
SigmaHunter::~SigmaHunter() { stop(); }

void SigmaHunter::setForensicTimeline(ForensicTimeline* t) { m_timeline = t; }
void SigmaHunter::setRulesDirectory(const QString& path) { m_rulesDir = path; }

void SigmaHunter::loadDefaultRuleset()
{
    QList<SigmaRule> defaults;

    SigmaRule r1;
    r1.id = "sentinel-cs-beacon-strings";
    r1.title = "Cobalt Strike beacon strings in process";
    r1.level = "critical";
    r1.tags = {"attack.command_and_control", "attack.t1071"};
    r1.detectionYaml = "selection:\n  process_name|contains: cobalt\n  OR cmdline|contains: 'beacon.dll'";
    r1.status = "stable";
    defaults.append(r1);

    SigmaRule r2;
    r2.id = "sentinel-suspicious-powershell-encoded";
    r2.title = "Encoded PowerShell command execution";
    r2.level = "high";
    r2.tags = {"attack.execution", "attack.t1059.001"};
    r2.detectionYaml = "selection:\n  cmdline|contains: '-encodedcommand'\n  OR cmdline|contains: '-enc '";
    r2.status = "stable";
    defaults.append(r2);

    SigmaRule r3;
    r3.id = "sentinel-mimikatz-strings";
    r3.title = "Mimikatz known strings detected";
    r3.level = "critical";
    r3.tags = {"attack.credential_access", "attack.t1003"};
    r3.detectionYaml = "selection:\n  any_of: ['sekurlsa', 'mimikatz', 'logonpasswords', 'lsadump']";
    r3.status = "stable";
    defaults.append(r3);

    SigmaRule r4;
    r4.id = "sentinel-suspicious-lolbin";
    r4.title = "LOLBin executed with network arguments";
    r4.level = "high";
    r4.tags = {"attack.defense_evasion", "attack.t1218"};
    r4.detectionYaml = "selection:\n  process_name: 'certutil.exe'\n  cmdline|contains: 'urlcache'";
    r4.status = "stable";
    defaults.append(r4);

    SigmaRule r5;
    r5.id = "sentinel-persistence-registry-run";
    r5.title = "Persistence via registry Run key";
    r5.level = "medium";
    r5.tags = {"attack.persistence", "attack.t1547.001"};
    r5.detectionYaml = "selection:\n  registry_path|contains: '\\\\CurrentVersion\\\\Run'";
    r5.status = "stable";
    defaults.append(r5);

    SigmaRule r6;
    r6.id = "sentinel-byovd-driver-load";
    r6.title = "BYOVD known vulnerable driver load";
    r6.level = "critical";
    r6.tags = {"attack.privilege_escalation", "attack.t1068"};
    r6.detectionYaml = "selection:\n  driver_name: ['rtcore64.sys', 'gmer.sys', 'aswarpot.sys', 'appid.sys']";
    r6.status = "stable";
    defaults.append(r6);

    SigmaRule r7;
    r7.id = "sentinel-process-injection-api";
    r7.title = "Process injection API usage";
    r7.level = "high";
    r7.tags = {"attack.defense_evasion", "attack.t1055"};
    r7.detectionYaml = "selection:\n  api_call: ['CreateRemoteThread', 'NtMapViewOfSection', 'WriteProcessMemory']";
    r7.status = "stable";
    defaults.append(r7);

    QMutexLocker lk(&m_mutex);
    for (const SigmaRule& r : defaults) m_rules[r.id] = r;
    emit logMessage("INFO", QString("[Sigma] Loaded %1 default rules").arg(defaults.size()));
}

int SigmaHunter::loadRulesFromDirectory()
{
    int loaded = 0;
    QDir().mkpath(m_rulesDir);
    QDirIterator it(m_rulesDir, {"*.yml", "*.yaml"}, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        QString path = it.next();
        QFile f(path);
        if (!f.open(QFile::ReadOnly | QFile::Text)) continue;
        QString content = QString::fromUtf8(f.readAll());
        f.close();
        SigmaRule r;
        r.id = QFileInfo(path).baseName();
        QRegularExpression titleRe(R"(^title:\s*(.+)$)");
        QRegularExpression levelRe(R"(^level:\s*(\w+)$)");
        QRegularExpression descRe(R"(^description:\s*(.+)$)");
        for (const QString& line : content.split('\n')) {
            auto tm = titleRe.match(line); if (tm.hasMatch()) r.title = tm.captured(1).trimmed();
            auto lm = levelRe.match(line); if (lm.hasMatch()) r.level = lm.captured(1).trimmed();
            auto dm = descRe.match(line); if (dm.hasMatch()) r.description = dm.captured(1).trimmed();
        }
        int detIdx = content.indexOf("detection:");
        if (detIdx >= 0) {
            int next = content.indexOf("\nfields:", detIdx);
            if (next < 0) next = content.indexOf("\ntags:", detIdx);
            if (next < 0) next = content.size();
            r.detectionYaml = content.mid(detIdx + 11, next - detIdx - 11).trimmed();
        }
        r.status = "stable";
        QMutexLocker lk(&m_mutex);
        m_rules[r.id] = r;
        loaded++;
    }
    return loaded;
}

void SigmaHunter::start()
{
    if (m_running) return;
    m_running = true;
    if (m_rules.isEmpty()) {
        loadDefaultRuleset();
        loadRulesFromDirectory();
    }
    emit logMessage("INFO", QString("[Sigma] Started - %1 rules loaded").arg(m_rules.size()));
}

void SigmaHunter::stop() { m_running = false; }
bool SigmaHunter::isRunning() const { return m_running; }

bool SigmaHunter::matchSimpleSelection(const QString& detectionYaml, const QHash<QString, QString>& event, SigmaHit& hit) const
{
    QStringList lines = detectionYaml.split('\n');
    for (const QString& line : lines) {
        QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith('#')) continue;
        QRegularExpression containsRe(R"(^([a-z_]+)\|contains:\s*'?([^']+)'?$)");
        auto cm = containsRe.match(trimmed);
        if (cm.hasMatch()) {
            QString field = cm.captured(1);
            QString needle = cm.captured(2).toLower();
            if (event.contains(field) && event.value(field).toLower().contains(needle)) {
                hit.matchedField = field;
                hit.matchedValue = event.value(field);
                return true;
            }
        }
        QRegularExpression eqRe(R"(^([a-z_]+):\s*'?([^']+)'?$)");
        auto em = eqRe.match(trimmed);
        if (em.hasMatch()) {
            QString field = em.captured(1);
            QString val = em.captured(2);
            if (event.value(field) == val) {
                hit.matchedField = field;
                hit.matchedValue = val;
                return true;
            }
        }
        QRegularExpression listRe(R"(^([a-z_]+):\s*\[([^\]]+)\]$)");
        auto lm = listRe.match(trimmed);
        if (lm.hasMatch()) {
            QString field = lm.captured(1);
            QStringList vals = lm.captured(2).split(',');
            QString eventVal = event.value(field).toLower();
            for (const QString& v : vals) {
                QString cleanV = v.trimmed().remove('\'').remove('"').toLower();
                if (eventVal == cleanV) {
                    hit.matchedField = field;
                    hit.matchedValue = cleanV;
                    return true;
                }
            }
        }
    }
    return false;
}

QList<SigmaHit> SigmaHunter::hunt(const QHash<QString, QString>& event)
{
    QList<SigmaHit> hits;
    QMutexLocker lk(&m_mutex);
    for (auto it = m_rules.constBegin(); it != m_rules.constEnd(); ++it) {
        SigmaHit hit;
        hit.ruleId = it.key();
        hit.ruleTitle = it.value().title;
        hit.severity = it.value().level;
        hit.detectedAt = QDateTime::currentDateTimeUtc();
        hit.context = event;
        if (matchSimpleSelection(it.value().detectionYaml, event, hit)) {
            hits.append(hit);
            m_hits.append(hit);
            while (m_hits.size() > 1000) m_hits.removeFirst();
            if (m_timeline) {
                lk.unlock();
                TimelineEvent te;
                te.timestamp = hit.detectedAt;
                te.sourceEngine = "SigmaHunter";
                te.eventType = "sigma_hit";
                te.severity = hit.severity.toUpper();
                te.actor = event.value("user", event.value("source_ip"));
                te.target = event.value("host", event.value("destination_ip"));
                te.description = hit.ruleTitle;
                m_timeline->recordEvent(te);
                lk.relock();
            }
            emit newHit(hit);
        }
    }
    return hits;
}

QList<SigmaHit> SigmaHunter::huntInLogFile(const QString& path, int maxLines)
{
    QList<SigmaHit> all;
    QFile f(path);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return all;
    int n = 0;
    QTextStream ts(&f);
    while (!ts.atEnd() && n < maxLines) {
        QString line = ts.readLine();
        QHash<QString, QString> event;
        event["raw"] = line;
        QRegularExpression kvRe(R"((\w+)=\"?([^\"\s]+)\"?)");
        auto it = kvRe.globalMatch(line);
        while (it.hasNext()) {
            auto m = it.next();
            event[m.captured(1).toLower()] = m.captured(2);
        }
        QList<SigmaHit> hits = hunt(event);
        all.append(hits);
        n++;
    }
    f.close();
    return all;
}

QList<SigmaRule> SigmaHunter::rules() const
{
    QMutexLocker lk(&m_mutex);
    return m_rules.values();
}

QList<SigmaHit> SigmaHunter::recentHits(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_hits.size() <= limit) return m_hits;
    return m_hits.mid(m_hits.size() - limit);
}

QVariantMap SigmaHunter::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["rules_loaded"] = m_rules.size();
    m["total_hits"]   = m_hits.size();
    return m;
}
