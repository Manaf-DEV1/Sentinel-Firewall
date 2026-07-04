// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "UEBAEngine.h"
#include <QMutexLocker>
#include <QtMath>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>

static constexpr int BASELINE_MINUTES = 20160;

static constexpr int MIN_OBSERVATIONS = 100;

UEBAEngine::UEBAEngine(QObject* parent) : QObject(parent)
{
    m_analysisTimer = new QTimer(this);
    connect(m_analysisTimer, &QTimer::timeout, this, &UEBAEngine::analysisCycle);

    m_dailyResetTimer = new QTimer(this);
    m_dailyResetTimer->setInterval(24 * 60 * 60 * 1000);
    connect(m_dailyResetTimer, &QTimer::timeout, this, &UEBAEngine::dailyReset);
}

UEBAEngine::~UEBAEngine() { stop(); }

void UEBAEngine::start()
{
    m_running = true;
    m_analysisTimer->start(60000);      
    m_dailyResetTimer->start();
    emit logMessage("INFO", QString("[UEBA] Started — baseline period: %1 days (was 1 hour)")
                    .arg(BASELINE_MINUTES / 1440));
}

void UEBAEngine::stop()
{
    m_running = false;
    m_analysisTimer->stop();
    m_dailyResetTimer->stop();
}

EntityProfile& UEBAEngine::profileRefLocked(const QString& entity)
{
    // Caller MUST hold m_mutex. DoS GUARD: cap the entity map and evict the stalest
    // profile when full so a flood of distinct entity keys can't OOM the process.
    auto it = m_profiles.find(entity);
    if (it != m_profiles.end()) return it.value();
    static const int kMaxEntities = 100000;
    if (m_profiles.size() >= kMaxEntities) {
        QString stalest; QDateTime oldest;
        for (auto i = m_profiles.constBegin(); i != m_profiles.constEnd(); ++i) {
            if (oldest.isNull() || i.value().lastSeen < oldest) {
                oldest = i.value().lastSeen; stalest = i.key();
            }
        }
        if (!stalest.isEmpty()) m_profiles.remove(stalest);
    }
    return m_profiles[entity];
}

void UEBAEngine::recordNetworkEvent(const QString& entity, const QString& dstIP,
                                     int port, quint64 bytes)
{
    QMutexLocker lk(&m_mutex);
    auto& ep = profileRefLocked(entity);
    ep.entity   = entity;
    ep.lastSeen = QDateTime::currentDateTime();

    int hour = QDateTime::currentDateTime().time().hour();   
    int dow  = QDate::currentDate().dayOfWeek();              

    int timeBin = hour + (dow - 1) * 24;   
    ep.bytesPerTimeBin[timeBin]       += bytes;
    ep.connectionsPerTimeBin[timeBin] += 1;

    constexpr double alpha = 0.05;
    if (ep.avgBytesPerHour > 0) {
        ep.avgBytesPerHour = (1.0 - alpha) * ep.avgBytesPerHour + alpha * (double)bytes * 60.0;
    } else {
        ep.avgBytesPerHour = (double)bytes * 60.0;
    }

    ep.usualPorts.insert(port);
    ep.usualDstIPs.insert(dstIP);
    ep.observationMinutes++;
    m_eventsTotal++;

    if (ep.observationMinutes >= BASELINE_MINUTES && ep.totalEvents >= MIN_OBSERVATIONS)
        ep.baselineReady = true;
}

void UEBAEngine::recordAuthEvent(const QString& user, const QString& srcIP,
                                  bool success, const QString& method)
{
    QMutexLocker lk(&m_mutex);
    auto& ep = profileRefLocked(user);
    ep.entity   = user;
    ep.lastSeen = QDateTime::currentDateTime();

    int hour = QDateTime::currentDateTime().time().hour();
    int dow  = QDate::currentDate().dayOfWeek();

    if (success) {
        ep.authSuccessLast24h++;
        ep.usualLoginHours.insert(hour);
        ep.usualLoginDays.insert(dow);
        ep.usualLoginIPs.insert(srcIP);
    } else {
        ep.failedAuthLast24h++;
        
        ep.recentFailTimestamps.append(QDateTime::currentDateTime());
        
        QDateTime cutoff = QDateTime::currentDateTime().addSecs(-600);
        ep.recentFailTimestamps.erase(
            std::remove_if(ep.recentFailTimestamps.begin(), ep.recentFailTimestamps.end(),
                           [&](const QDateTime& t){ return t < cutoff; }),
            ep.recentFailTimestamps.end());
    }

    ep.observationMinutes++;
    ep.totalEvents++;
}

void UEBAEngine::recordFileEvent(const QString& entity, const QString& filePath,
                                  const QString& operation, quint64 bytes)
{
    QMutexLocker lk(&m_mutex);
    auto& ep = profileRefLocked(entity);
    ep.entity   = entity;
    ep.lastSeen = QDateTime::currentDateTime();
    ep.totalFileOps++;
    if (operation == "DELETE") ep.fileDeleteCount++;
    if (operation == "ENCRYPT") ep.fileEncryptCount++;  
    if (bytes > 100 * 1024 * 1024)
        ep.largeFileTransferCount++;  
    ep.totalEvents++;
}

void UEBAEngine::recordProcessEvent(const QString& entity, const QString& processName,
                                     const QString& cmdline, int pid)
{
    QMutexLocker lk(&m_mutex);
    auto& ep = profileRefLocked(entity);
    ep.entity = entity;
    
    static const QStringList suspiciousProcs = {
        "whoami","net user","net localgroup","nltest","mimikatz",
        "procdump","wce","fgdump","pwdump","gsecdump",
        "reg save","reg export","ntdsutil",
        "powershell -enc","powershell -e ","cmd /c echo",
        "certutil -decode","bitsadmin /transfer",
        "schtasks /create","at ","wmic","cscript","wscript",
    };
    for (const QString& sp : suspiciousProcs) {
        if (cmdline.contains(sp, Qt::CaseInsensitive)) {
            ep.suspiciousProcessLaunches++;
            emit anomalyDetected(entity, "SuspiciousProcess",
                0.75, "Suspicious cmdline: " + cmdline.left(120));
            break;
        }
    }
    ep.totalEvents++;
}

void UEBAEngine::analysisCycle()
{
    if (!m_running) return;
    QMutexLocker lk(&m_mutex);
    QDateTime now = QDateTime::currentDateTime();

    for (auto& ep : m_profiles) {
        if (!ep.baselineReady) continue;

        double maxScore = 0.0;
        QStringList reasons;

        int hour = now.time().hour();
        int dow  = now.date().dayOfWeek();
        if (!ep.usualLoginHours.contains(hour) && ep.authSuccessLast24h > 0) {
            double score = 0.6 + (0.3 * (1.0 - (double)ep.usualLoginHours.size() / 24.0));
            maxScore = qMax(maxScore, score);
            reasons.append(QString("Login at unusual hour %1:00").arg(hour));
        }

        if ((dow == 6 || dow == 7) && !ep.usualLoginDays.contains(dow) &&
             ep.connectionsPerTimeBin.value(hour + (dow-1)*24, 0) > 10) {
            maxScore = qMax(maxScore, 0.55);
            reasons.append("Activity on unusual day-of-week");
        }

        if (ep.recentFailTimestamps.size() > 10) {
            double score = qMin(1.0, 0.5 + ep.recentFailTimestamps.size() * 0.05);
            maxScore = qMax(maxScore, score);
            reasons.append(QString("%1 auth failures in 10min").arg(ep.recentFailTimestamps.size()));
        }

        if (ep.avgBytesPerHour > 0) {
            int timeBin = hour + (dow-1)*24;
            quint64 recentBytes = ep.bytesPerTimeBin.value(timeBin, 0);
            double sigma = qSqrt(ep.bytesVariance);
            if (sigma > 0 && recentBytes > ep.avgBytesPerHour + 3.0 * sigma) {
                double excess = (recentBytes - ep.avgBytesPerHour) / (3.0 * sigma);
                double score  = qMin(0.95, 0.6 + excess * 0.1);
                maxScore = qMax(maxScore, score);
                reasons.append(QString("Data volume %1 MB/hr (>3σ above baseline)")
                                .arg(recentBytes / 1048576));
            }
        }

        if (ep.usualDstIPs.size() > 0) {
            double entropy = qLn(ep.usualDstIPs.size()) / qLn(2.0);
            if (entropy > 8.0) {  
                maxScore = qMax(maxScore, qMin(0.9, 0.5 + (entropy - 8.0) * 0.1));
                reasons.append(QString("High destination entropy: %1 unique IPs").arg(ep.usualDstIPs.size()));
            }
        }

        if (ep.fileEncryptCount > 100 || ep.fileDeleteCount > 500) {
            maxScore = 0.99;
            reasons.append(QString("Ransomware IOC: %1 encryptions, %2 deletions")
                            .arg(ep.fileEncryptCount).arg(ep.fileDeleteCount));
        }

        if (ep.suspiciousProcessLaunches > 0) {
            double score = qMin(0.95, 0.5 + ep.suspiciousProcessLaunches * 0.1);
            maxScore = qMax(maxScore, score);
            reasons.append(QString("%1 suspicious process launches").arg(ep.suspiciousProcessLaunches));
        }

        for (const QString& ip : ep.usualLoginIPs) {
            if (!ep.knownLoginIPs.contains(ip)) {
                ep.knownLoginIPs.insert(ip);
                maxScore = qMax(maxScore, 0.5);
                reasons.append("First-time login from new IP: " + ip);
            }
        }

        if (maxScore >= ALERT_THRESHOLD) {
            ep.anomalyScore   = maxScore;
            ep.lastAnomalyAt  = now;
            ep.alertCount++;
            m_alertsTotal++;
            lk.unlock();
            emit anomalyDetected(ep.entity, reasons.join("; "), maxScore,
                                 buildAnomalyContext(ep, reasons));
            if (maxScore >= 0.85)
                emit highRiskEntityDetected(ep.entity, maxScore);
            lk.relock();
        } else {
            
            ep.anomalyScore = qMax(0.0, ep.anomalyScore * 0.9);
        }
    }
}

QString UEBAEngine::buildAnomalyContext(const EntityProfile& ep, const QStringList& reasons) const
{
    return QString("Entity: %1 | Score: %2 | Reasons: %3 | Auth failures: %4 | "
                   "File ops: %5 | Encrypt ops: %6 | Suspicious procs: %7")
        .arg(ep.entity).arg(ep.anomalyScore, 0, 'f', 2)
        .arg(reasons.join(", "))
        .arg(ep.failedAuthLast24h)
        .arg(ep.totalFileOps)
        .arg(ep.fileEncryptCount)
        .arg(ep.suspiciousProcessLaunches);
}

void UEBAEngine::dailyReset()
{
    QMutexLocker lk(&m_mutex);
    for (auto& ep : m_profiles) {
        ep.authSuccessLast24h = 0;
        ep.failedAuthLast24h  = 0;
        
        ep.fileEncryptCount   = qMax(0, ep.fileEncryptCount - 10);
        ep.fileDeleteCount    = qMax(0, ep.fileDeleteCount - 100);
    }
}

QVariantMap UEBAEngine::entityProfile(const QString& entity) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_profiles.contains(entity)) return {};
    const EntityProfile& ep = m_profiles[entity];
    return {
        {"entity",              ep.entity},
        {"last_seen",           ep.lastSeen.toString(Qt::ISODate)},
        {"anomaly_score",       ep.anomalyScore},
        {"alert_count",         ep.alertCount},
        {"baseline_ready",      ep.baselineReady},
        {"observation_minutes", ep.observationMinutes},
        {"total_events",        ep.totalEvents},
        {"avg_bytes_per_hour",  ep.avgBytesPerHour},
        {"unique_dst_ips",      ep.usualDstIPs.size()},
        {"auth_failures_24h",   ep.failedAuthLast24h},
        {"file_encrypt_count",  ep.fileEncryptCount},
        {"suspicious_procs",    ep.suspiciousProcessLaunches},
    };
}

QVariantList UEBAEngine::topRiskyEntities(int n) const
{
    QMutexLocker lk(&m_mutex);
    QList<QPair<double,QString>> scored;
    for (const EntityProfile& ep : m_profiles)
        scored.append({ep.anomalyScore, ep.entity});
    std::sort(scored.begin(), scored.end(),
              [](const auto& a, const auto& b){ return a.first > b.first; });

    QVariantList out;
    for (int i = 0; i < qMin(n, scored.size()); i++) {
        out.append(QVariantMap{
            {"entity", scored[i].second},
            {"score",  scored[i].first},
        });
    }
    return out;
}

QVariantMap UEBAEngine::featureVector(const QString& entity) const
{
    QMutexLocker lk(&m_mutex);
    if (!m_profiles.contains(entity)) return {};
    const EntityProfile& ep = m_profiles[entity];

    return {
        {"f_avg_bytes_per_hour",       ep.avgBytesPerHour},
        {"f_unique_dst_ips",           ep.usualDstIPs.size()},
        {"f_unique_ports",             ep.usualPorts.size()},
        {"f_auth_failures_24h",        ep.failedAuthLast24h},
        {"f_auth_success_24h",         ep.authSuccessLast24h},
        {"f_unique_login_hours",       ep.usualLoginHours.size()},
        {"f_file_encrypt_count",       ep.fileEncryptCount},
        {"f_file_delete_count",        ep.fileDeleteCount},
        {"f_large_transfers",          ep.largeFileTransferCount},
        {"f_suspicious_proc_launches", ep.suspiciousProcessLaunches},
        {"f_recent_fail_burst",        ep.recentFailTimestamps.size()},
        {"f_observation_days",         ep.observationMinutes / 1440},
        {"f_baseline_ready",           ep.baselineReady ? 1 : 0},
    };
}

QVariantMap UEBAEngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"tracked_entities",    m_profiles.size()},
        {"events_total",        m_eventsTotal},
        {"alerts_total",        m_alertsTotal},
        {"baseline_minutes",    BASELINE_MINUTES},
        {"alert_threshold",     ALERT_THRESHOLD},
    };
}

void UEBAEngine::exportProfiles(const QString& path) const
{
    QMutexLocker lk(&m_mutex);
    QJsonArray arr;
    for (const EntityProfile& ep : m_profiles) {
        arr.append(QJsonObject{
            {"entity",          ep.entity},
            {"observation_min", ep.observationMinutes},
            {"avg_bytes_hr",    ep.avgBytesPerHour},
            {"anomaly_score",   ep.anomalyScore},
            {"alert_count",     ep.alertCount},
            {"baseline_ready",  ep.baselineReady},
        });
    }
    QFile f(path);
    if (f.open(QFile::WriteOnly))
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
}
