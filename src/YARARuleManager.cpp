#include "YARARuleManager.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QProcess>
#include <QMutexLocker>
#include <QUuid>
#include <QTemporaryFile>
#include <QRegularExpression>

YARARuleManager::YARARuleManager(QObject* parent) : QObject(parent) {}
YARARuleManager::~YARARuleManager() { stop(); }

void YARARuleManager::setBenignCorpusPath(const QString& p) { m_benignCorpus = p; }
void YARARuleManager::setMalwareCorpusPath(const QString& p) { m_malwareCorpus = p; }
void YARARuleManager::setDeployTargetPath(const QString& p) { m_deployTarget = p; }

bool YARARuleManager::probeYara()
{
    QProcess p;
    p.start("yara", {"--version"});
    p.waitForFinished(2000);
    return p.exitCode() == 0;
}

void YARARuleManager::start()
{
    if (m_running) return;
    m_running = true;
    m_yaraOk = probeYara();
    QDir().mkpath(m_benignCorpus);
    QDir().mkpath(m_malwareCorpus);
    QDir().mkpath(QFileInfo(m_deployTarget).absolutePath());
    emit logMessage("INFO",
        QString("[YARA] Started yara=%1 benign_corpus=%2 deploy=%3")
            .arg(m_yaraOk ? "yes" : "no").arg(m_benignCorpus, m_deployTarget));
}

void YARARuleManager::stop() { m_running = false; }
bool YARARuleManager::isRunning() const { return m_running; }
bool YARARuleManager::isYaraAvailable() const { return m_yaraOk; }

QString YARARuleManager::submitRule(const QString& ruleText, const QString& sourceEngine,
                                     const QString& family, const QStringList& tags)
{
    YARARule r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    r.ruleText = ruleText;
    r.sourceEngine = sourceEngine;
    r.family = family;
    r.tags = tags;
    r.createdAt = QDateTime::currentDateTimeUtc();
    int nameStart = ruleText.indexOf("rule ");
    if (nameStart >= 0) {
        int nameEnd = ruleText.indexOf(QRegularExpression("[\\s{]"), nameStart + 5);
        if (nameEnd > nameStart) r.ruleName = ruleText.mid(nameStart + 5, nameEnd - nameStart - 5).trimmed();
    }
    if (r.ruleName.isEmpty()) r.ruleName = "unnamed_" + r.id;
    {
        QMutexLocker lk(&m_mutex);
        m_rules[r.id] = r;
    }
    emit logMessage("INFO", QString("[YARA] Rule submitted: %1 from %2 (family=%3)")
        .arg(r.ruleName, sourceEngine, family));
    return r.id;
}

int YARARuleManager::scanCorpus(const QString& corpusPath, const QString& tmpRulePath, int maxFiles)
{
    if (!m_yaraOk || !QFile::exists(corpusPath)) return 0;
    QStringList files;
    QDirIterator it(corpusPath, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext() && files.size() < maxFiles) files.append(it.next());
    if (files.isEmpty()) return 0;
    int hits = 0;
    for (const QString& f : files) {
        QProcess p;
        p.start("yara", {tmpRulePath, f});
        p.waitForFinished(5000);
        if (p.exitCode() == 0) {
            QString out = QString::fromUtf8(p.readAllStandardOutput());
            if (!out.isEmpty()) hits++;
        }
    }
    return hits;
}

bool YARARuleManager::validateRule(const QString& id)
{
    YARARule r;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_rules.contains(id)) return false;
        r = m_rules[id];
    }
    if (!m_yaraOk) {
        emit logMessage("WARN", "[YARA] Cannot validate - yara not available");
        return false;
    }
    QTemporaryFile tmpRule;
    tmpRule.setAutoRemove(false);
    if (!tmpRule.open()) return false;
    QString tmpPath = tmpRule.fileName();
    tmpRule.write(r.ruleText.toUtf8());
    tmpRule.close();

    QProcess syntaxCheck;
    syntaxCheck.start("yara", {"--fail-on-warnings", tmpPath, "/dev/null"});
    syntaxCheck.waitForFinished(5000);
    QString errOutput = QString::fromUtf8(syntaxCheck.readAllStandardError());
    if (!errOutput.isEmpty() && !errOutput.contains("0 file scanned")) {
        QMutexLocker lk(&m_mutex);
        r.validated = false;
        r.validationNotes = "Syntax error: " + errOutput.left(200);
        m_rules[id] = r;
        QFile::remove(tmpPath);
        emit ruleRejected(r);
        return false;
    }

    int fpHits = scanCorpus(m_benignCorpus, tmpPath, 200);
    int tpHits = scanCorpus(m_malwareCorpus, tmpPath, 100);
    QFile::remove(tmpPath);
    r.falsePositives = fpHits;
    r.truePositives = tpHits;
    if (fpHits > 0) {
        r.validated = false;
        r.validationNotes = QString("Failed: %1 false positives in benign corpus, %2 true positives in malware corpus")
            .arg(fpHits).arg(tpHits);
        QMutexLocker lk(&m_mutex);
        m_rules[id] = r;
        emit ruleRejected(r);
        emit logMessage("WARN", QString("[YARA] %1 REJECTED: %2 FP / %3 TP")
            .arg(r.ruleName).arg(fpHits).arg(tpHits));
        return false;
    }
    r.validated = true;
    r.validatedAt = QDateTime::currentDateTimeUtc();
    r.validationNotes = QString("Validated: 0 FP / %1 TP").arg(tpHits);
    {
        QMutexLocker lk(&m_mutex);
        m_rules[id] = r;
    }
    emit ruleValidated(r);
    emit logMessage("INFO", QString("[YARA] %1 VALIDATED: 0 FP / %2 TP")
        .arg(r.ruleName).arg(tpHits));
    return true;
}

bool YARARuleManager::deployRule(const QString& id)
{
    YARARule r;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_rules.contains(id)) return false;
        r = m_rules[id];
    }
    if (!r.validated || r.blocklisted) return false;
    QFile f(m_deployTarget);
    if (!f.open(QFile::Append | QFile::Text)) return false;
    QString header = QString("\n\n# %1 - family=%2 - deployed %3\n")
        .arg(r.ruleName, r.family, QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    f.write(header.toUtf8());
    f.write(r.ruleText.toUtf8());
    f.write("\n");
    f.close();
    {
        QMutexLocker lk(&m_mutex);
        r.deployed = true;
        m_rules[id] = r;
    }
    emit ruleDeployed(r);
    emit logMessage("INFO", QString("[YARA] Rule %1 deployed to %2").arg(r.ruleName, m_deployTarget));
    return true;
}

bool YARARuleManager::blocklistRule(const QString& id, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    if (!m_rules.contains(id)) return false;
    m_rules[id].blocklisted = true;
    m_rules[id].validationNotes = "Blocklisted: " + reason;
    return true;
}

QList<YARARule> YARARuleManager::allRules() const
{
    QMutexLocker lk(&m_mutex);
    return m_rules.values();
}

QList<YARARule> YARARuleManager::deployedRules() const
{
    QMutexLocker lk(&m_mutex);
    QList<YARARule> out;
    for (const YARARule& r : m_rules) if (r.deployed) out.append(r);
    return out;
}

QList<YARARule> YARARuleManager::failedRules() const
{
    QMutexLocker lk(&m_mutex);
    QList<YARARule> out;
    for (const YARARule& r : m_rules) if (!r.validated && !r.validationNotes.isEmpty()) out.append(r);
    return out;
}

QVariantMap YARARuleManager::stats() const
{
    QMutexLocker lk(&m_mutex);
    int total = m_rules.size();
    int validated = 0, deployed = 0, rejected = 0;
    for (const YARARule& r : m_rules) {
        if (r.validated) validated++;
        if (r.deployed) deployed++;
        if (!r.validated && !r.validationNotes.isEmpty()) rejected++;
    }
    QVariantMap m;
    m["total_rules"]     = total;
    m["validated"]       = validated;
    m["deployed"]        = deployed;
    m["rejected"]        = rejected;
    m["yara_available"]  = m_yaraOk;
    return m;
}
