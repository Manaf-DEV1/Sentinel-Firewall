#include "BeaconDetector.h"
#include "FirewallEngine.h"
#include "AutoIsolation.h"
#include "ForensicTimeline.h"
#include "RuleEngine.h"
#include "DNSFirewall.h"
#include "JA4Fingerprinter.h"
#include "PostExploitLogger.h"

#include <QMutexLocker>
#include <QtMath>
#include <QUuid>
#include <QProcess>
#include <QHostAddress>
#include <QRegularExpression>
#include <algorithm>


BeaconDetector::BeaconDetector(QObject* parent) : QObject(parent)
{
    m_analyzeTimer = new QTimer(this);
    connect(m_analyzeTimer, &QTimer::timeout, this, &BeaconDetector::onAnalyzeTick);
}
BeaconDetector::~BeaconDetector() { stop(); }

void BeaconDetector::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void BeaconDetector::setAutoIsolation(AutoIsolation* ai)           { m_isolation = ai; }
void BeaconDetector::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void BeaconDetector::setRuleEngine(RuleEngine* r)                  { m_rules = r; }
void BeaconDetector::setDNSFirewall(DNSFirewall* d)                { m_dnsFirewall = d; }
void BeaconDetector::setJA4Fingerprinter(JA4Fingerprinter* j)      { m_ja4 = j; }
void BeaconDetector::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }

void BeaconDetector::setBlockThreshold(double s)        { m_blockThreshold = s; }
void BeaconDetector::setMonitorThreshold(double s)      { m_monitorThreshold = s; }
void BeaconDetector::setMinSampleCount(int n)            { m_minSampleCount = n; }
void BeaconDetector::setAnalysisIntervalSec(int s)       { m_analysisIntervalSec = s; }
void BeaconDetector::enableAutoBlock(bool on)            { m_autoBlockEnabled = on; }
bool BeaconDetector::isRunning() const                   { return m_running; }


void BeaconDetector::recordPacket(const QString& src, const QString& dst, int port,
                                    const QString& proto, int size)
{
    recordPacketWithTLS(src, dst, port, proto, size, "", "", "");
}

void BeaconDetector::recordPacketWithTLS(const QString& src, const QString& dst, int port,
                                           const QString& proto, int size,
                                           const QString& ja3, const QString& ja4,
                                           const QString& sni)
{
    QString key = QString("%1->%2:%3/%4").arg(src, dst).arg(port).arg(proto);
    qint64 now = QDateTime::currentMSecsSinceEpoch();
    QMutexLocker lk(&m_mutex);
    // DoS GUARD: the key embeds the attacker-spoofable source IP + dst port, so a
    // spoofed-source / port-sweep flood would mint unbounded FlowMetadata entries
    // and OOM-kill the process. Refuse NEW flows past a hard cap (existing flows
    // still update); stale flows are aged out elsewhere.
    static const int kMaxFlows = 200000;
    if (m_flows.size() >= kMaxFlows && !m_flows.contains(key)) return;
    FlowMetadata& f = m_flows[key];
    if (f.firstSeen == 0) {
        f.firstSeen = now;
        f.srcIp = src;
        f.dstIp = dst;
        f.dstPort = port;
        f.proto = proto;
    } else {
        qint64 interval = now - f.lastSeen;
        // Allow long intervals so low-and-slow beacons (the highest-value APT
        // pattern) still accumulate. The old 10-min cap silently dropped any beacon
        // sleeping >= 600s, leaving the "very-low-and-slow" classifier dead code.
        if (interval > 0 && interval < 4 * 60 * 60 * 1000) {   // up to 4h
            f.packetIntervalsMs.append(interval);
            if (f.packetIntervalsMs.size() > 500) f.packetIntervalsMs.removeFirst();
        }
    }
    f.lastSeen = now;
    f.packetCount++;
    f.bytesTotal += size;
    f.packetSizes.append(size);
    if (f.packetSizes.size() > 500) f.packetSizes.removeFirst();
    if (!ja3.isEmpty()) f.tlsJa3 = ja3;
    if (!ja4.isEmpty()) f.tlsJa4 = ja4;
    if (!sni.isEmpty()) {
        f.sni = sni;
        f.domainsContacted.insert(sni);
    }
    m_packetsAnalyzed++;
}

void BeaconDetector::recordDnsQuery(const QString& srcIp, const QString& domain,
                                      const QString& recordType, int responseSize,
                                      bool wasNullResponse)
{
    QString lower = domain.toLower();
    QStringList parts = lower.split('.', Qt::SkipEmptyParts);
    if (parts.size() < 2) return;
    QString primary = parts[parts.size() - 2] + "." + parts.last();
    QString subdomain;
    if (parts.size() > 2) {
        QStringList sub = parts.mid(0, parts.size() - 2);
        subdomain = sub.join('.');
    }

    QString key = srcIp + "->" + primary;
    qint64 now = QDateTime::currentMSecsSinceEpoch();

    QMutexLocker lk(&m_mutex);
    // DoS GUARD: key embeds the attacker-chosen domain, so a flood of random
    // domains would mint unbounded candidates (OOM). Refuse new keys past a cap.
    static const int kMaxDnsCandidates = 200000;
    if (m_dnsCandidates.size() >= kMaxDnsCandidates && !m_dnsCandidates.contains(key)) return;
    DnsBeaconCandidate& c = m_dnsCandidates[key];
    if (c.firstSeen == 0) {
        c.firstSeen = now;
        c.srcIp = srcIp;
        c.primaryDomain = primary;
    } else {
        qint64 interval = now - c.lastSeen;
        if (interval > 0 && interval < 600000) {
            c.queryIntervalsMs.append(interval);
            if (c.queryIntervalsMs.size() > 500) c.queryIntervalsMs.removeFirst();
        }
    }
    c.lastSeen = now;
    c.queryCount++;
    // Cap the per-candidate subdomain set — DNS-tunnel/DGA traffic sends endless
    // unique subdomains, which would grow this QSet without bound (OOM).
    if (!subdomain.isEmpty() && (c.subdomains.size() < 2000 || c.subdomains.contains(subdomain))) {
        c.subdomains.insert(subdomain);
        c.maxSubdomainLength = qMax(c.maxSubdomainLength, subdomain.length());
        double avgRunning = c.avgSubdomainLength * (c.subdomains.size() - 1);
        avgRunning += subdomain.length();
        c.avgSubdomainLength = avgRunning / c.subdomains.size();
        double entropy = computeShannonEntropy(subdomain);
        double avgEntropyRunning = c.avgSubdomainEntropy * (c.subdomains.size() - 1);
        avgEntropyRunning += entropy;
        c.avgSubdomainEntropy = avgEntropyRunning / c.subdomains.size();
    }
    if (recordType.toUpper() == "TXT") c.txtQueryCount++;
    if (wasNullResponse || responseSize == 0) c.nullResponseCount++;
    Q_UNUSED(responseSize);
    m_dnsQueriesAnalyzed++;
}

void BeaconDetector::recordFailedConnection(const QString& src, const QString& dst, int port)
{
    QString key = QString("%1:%2").arg(dst).arg(port);
    QMutexLocker lk(&m_mutex);
    // DoS GUARD: dst:port is attacker-controlled; cap the map (OOM).
    static const int kMaxFailedDst = 200000;
    if (!(m_failedConnsByDst.size() >= kMaxFailedDst && !m_failedConnsByDst.contains(key)))
        m_failedConnsByDst[key]++;
    QString flowKey = QString("%1->%2:%3/tcp").arg(src, dst).arg(port);
    if (m_flows.contains(flowKey)) m_flows[flowKey].failedConnections++;
}


double BeaconDetector::computeShannonEntropy(const QString& s) const
{
    if (s.isEmpty()) return 0.0;
    QHash<QChar, int> freq;
    for (QChar c : s) freq[c]++;
    double H = 0.0;
    double n = s.length();
    for (auto it = freq.constBegin(); it != freq.constEnd(); ++it) {
        double p = it.value() / n;
        if (p > 0) H -= p * std::log2(p);
    }
    return H;
}

double BeaconDetector::computeDgaScore(const QString& domain) const
{
    if (domain.isEmpty()) return 0.0;
    QStringList parts = domain.split('.', Qt::SkipEmptyParts);
    if (parts.isEmpty()) return 0.0;
    QString label = parts.first();
    if (label.length() < 6) return 0.0;

    double entropy = computeShannonEntropy(label);
    int vowels = 0, consonants = 0, digits = 0;
    QSet<QChar> vowelSet = {'a','e','i','o','u'};
    for (QChar c : label) {
        if (c.isDigit()) digits++;
        else if (vowelSet.contains(c)) vowels++;
        else if (c.isLetter()) consonants++;
    }
    int letters = vowels + consonants;
    double vowelRatio = letters > 0 ? double(vowels) / letters : 0.5;

    int consonantRun = 0, maxConsonantRun = 0;
    for (QChar c : label) {
        if (c.isLetter() && !vowelSet.contains(c)) {
            consonantRun++;
            maxConsonantRun = qMax(maxConsonantRun, consonantRun);
        } else {
            consonantRun = 0;
        }
    }

    double score = 0.0;
    if (entropy > 3.5) score += 0.3;
    else if (entropy > 3.0) score += 0.15;
    if (vowelRatio < 0.20 || vowelRatio > 0.65) score += 0.2;
    if (maxConsonantRun >= 5) score += 0.2;
    if (label.length() >= 16) score += 0.15;
    if (digits > 0 && letters > 0) {
        double digitRatio = double(digits) / label.length();
        if (digitRatio > 0.3) score += 0.15;
    }
    return qBound(0.0, score, 1.0);
}


double BeaconDetector::computeJitterScore(const FlowMetadata& f, double& mean,
                                            double& stddev, double& jitter, double& cv) const
{
    if (f.packetIntervalsMs.size() < m_minSampleCount) return 0.0;
    double sum = 0;
    for (qint64 v : f.packetIntervalsMs) sum += v;
    mean = sum / f.packetIntervalsMs.size();
    double var = 0;
    for (qint64 v : f.packetIntervalsMs) var += (v - mean) * (v - mean);
    var /= f.packetIntervalsMs.size();
    stddev = std::sqrt(var);
    jitter = mean > 0 ? stddev / mean : 1.0;
    cv = jitter;

    double score = 0.0;
    if (jitter < 0.05) score += 0.5;
    else if (jitter < 0.15) score += 0.4;
    else if (jitter < 0.30) score += 0.25;
    else if (jitter < 0.50) score += 0.10;
    return score;
}


double BeaconDetector::computeAutocorrelation(const QList<qint64>& intervals, int lag) const
{
    if (intervals.size() < lag + m_minSampleCount) return 0.0;
    double mean = 0;
    for (qint64 v : intervals) mean += v;
    mean /= intervals.size();
    double num = 0, denom = 0;
    for (int i = 0; i < intervals.size() - lag; ++i) {
        num += (intervals[i] - mean) * (intervals[i + lag] - mean);
    }
    for (qint64 v : intervals) denom += (v - mean) * (v - mean);
    return denom > 0 ? num / denom : 0.0;
}

double BeaconDetector::findPeriodicityPeak(const QList<qint64>& intervals, double& peakLagMs) const
{
    if (intervals.size() < m_minSampleCount * 2) return 0.0;
    int maxLag = qMin(intervals.size() / 2, 100);
    double bestPeak = 0.0;
    int bestLag = 0;
    for (int lag = 1; lag <= maxLag; ++lag) {
        double r = computeAutocorrelation(intervals, lag);
        if (r > bestPeak) {
            bestPeak = r;
            bestLag = lag;
        }
    }
    if (bestLag > 0) {
        double sum = 0;
        for (qint64 v : intervals) sum += v;
        double mean = sum / intervals.size();
        peakLagMs = mean * bestLag;
    } else {
        peakLagMs = 0;
    }
    return bestPeak;
}


double BeaconDetector::chiSquaredUniformity(const QList<qint64>& intervals, double& stat) const
{
    if (intervals.size() < 10) return 1.0;
    qint64 mn = *std::min_element(intervals.begin(), intervals.end());
    qint64 mx = *std::max_element(intervals.begin(), intervals.end());
    if (mn == mx) {
        stat = 1e9;
        return 0.0;
    }
    int bins = 10;
    QVector<int> counts(bins, 0);
    qint64 range = mx - mn;
    for (qint64 v : intervals) {
        int b = int((double(v - mn) / range) * (bins - 1));
        counts[qBound(0, b, bins - 1)]++;
    }
    double expected = double(intervals.size()) / bins;
    double chi = 0;
    for (int c : counts) {
        double diff = c - expected;
        chi += (diff * diff) / expected;
    }
    stat = chi;
    if (chi > 30.0) return 0.001;
    if (chi > 20.0) return 0.02;
    if (chi > 16.0) return 0.05;
    if (chi > 11.0) return 0.20;
    return 0.50;
}


QString BeaconDetector::classifyFamilyAndTool(const FlowMetadata& f, double mean,
                                                double stddev, double autocorrPeak,
                                                QString& tool) const
{
    Q_UNUSED(autocorrPeak);
    QString sni = f.sni.toLower();

    // NOTE on labels: an interval matching a known beacon profile is
    // CONSISTENT WITH that tool, but is NOT proof — many benign keep-alives and
    // CDN connections share these intervals. Labels say "~Ns periodic (consistent
    // with X)" rather than asserting the tool is present. Confidence comes from
    // the score (jitter + autocorrelation + destination reputation), not the
    // interval alone.
    if (mean > 55000 && mean < 65000 && stddev < 5000) {
        tool = "cobalt-strike?";
        return "60s periodic (consistent with Cobalt Strike default profile)";
    }
    if (mean > 28000 && mean < 32000 && stddev < 3000) {
        tool = "cobalt-strike?";
        return "30s periodic (consistent with Cobalt Strike profile)";
    }
    if (mean > 119000 && mean < 121000) {
        tool = "havoc?";
        return "2min periodic (consistent with Havoc demon)";
    }
    if (mean > 4000 && mean < 6000)  { tool = "periodic-5s"; return "~5s periodic (consistent with Sliver/Mythic, also common for keep-alives)"; }
    if (mean > 9000 && mean < 11000) { tool = "periodic-10s"; return "~10s periodic (consistent with Empire)"; }
    if (mean > 14000 && mean < 16000){ tool = "periodic-15s"; return "~15s periodic (consistent with Meterpreter)"; }
    if (mean > 295000 && mean < 305000) {
        tool = "low-and-slow";
        return "5min periodic (low-and-slow pattern)";
    }
    if (mean > 599000) {
        tool = "low-and-slow";
        return "very-low-and-slow periodic pattern";
    }

    if (sni.contains("cdn") && stddev / qMax(mean, 1.0) < 0.10) {
        tool = "cdn-fronted?";
        return "periodic to CDN (could be domain-fronted C2 OR normal CDN traffic)";
    }

    if (f.proto == "udp" && f.dstPort == 53) {
        tool = "dns-tunnel";
        return "DNS tunneling C2";
    }
    if (f.proto == "icmp") {
        tool = "icmp-tunnel";
        return "ICMP-based covert channel";
    }
    tool = "unknown-c2";
    return "unknown C2 family";
}


BeaconVerdict BeaconDetector::computeVerdict(double score) const
{
    if (score >= m_blockThreshold)   return BeaconVerdict::HIGH_CONFIDENCE_C2;
    if (score >= m_monitorThreshold) return BeaconVerdict::SUSPICIOUS;
    if (score >= 0.30)               return BeaconVerdict::MONITOR;
    return BeaconVerdict::BENIGN;
}

QString BeaconDetector::verdictString(BeaconVerdict v) const
{
    switch (v) {
        case BeaconVerdict::HIGH_CONFIDENCE_C2: return "HIGH_CONFIDENCE_C2";
        case BeaconVerdict::SUSPICIOUS:         return "SUSPICIOUS";
        case BeaconVerdict::MONITOR:            return "MONITOR";
        case BeaconVerdict::BENIGN:             return "BENIGN";
    }
    return "?";
}


void BeaconDetector::start()
{
    if (m_running) return;
    m_running = true;
    m_analyzeTimer->start(m_analysisIntervalSec * 1000);
    emit logMessage("INFO",
        QString("[Beacon] Started - analysis_interval=%1s block_threshold=%2 monitor_threshold=%3 auto_block=%4")
            .arg(m_analysisIntervalSec)
            .arg(m_blockThreshold).arg(m_monitorThreshold)
            .arg(m_autoBlockEnabled));
}

void BeaconDetector::stop()
{
    m_running = false;
    if (m_analyzeTimer) m_analyzeTimer->stop();
}

void BeaconDetector::onAnalyzeTick()
{
    if (!m_running) return;
    analyzeFlows();
    analyzeDnsBeacons();
    analyzeFailedConnections();
}

void BeaconDetector::analyzeNow() { analyzeFlows(); analyzeDnsBeacons(); analyzeFailedConnections(); }


void BeaconDetector::analyzeFlows()
{
    QList<C2Beacon> newBeacons;
    QList<BeaconDetection> classicDetections;

    QMutexLocker lk(&m_mutex);
    for (auto it = m_flows.begin(); it != m_flows.end(); ++it) {
        const FlowMetadata& f = it.value();
        if (f.packetIntervalsMs.size() < m_minSampleCount) continue;

        double mean = 0, stddev = 0, jitter = 0, cv = 0;
        double jitterScore = computeJitterScore(f, mean, stddev, jitter, cv);
        // DO NOT drop high-jitter flows here: modern C2 (Cobalt Strike "sleep 60 50",
        // Sliver/Mythic/Havoc) uses 30–90% jitter, which makes computeJitterScore
        // return 0. The old `continue` discarded the flow before autocorrelation /
        // chi-squared / periodicity — the exact signals that survive jitter. Keep
        // scoring; the downstream score threshold makes the final call.

        double peakLagMs = 0;
        double autocorrPeak = findPeriodicityPeak(f.packetIntervalsMs, peakLagMs);

        double chiStat = 0;
        double chiP = chiSquaredUniformity(f.packetIntervalsMs, chiStat);

        double score = jitterScore;
        if (autocorrPeak > 0.7)  score += 0.20;
        else if (autocorrPeak > 0.5) score += 0.10;
        if (chiP < 0.05)         score += 0.10;
        if (mean > 1000 && mean < 600000) score += 0.10;
        if (f.packetIntervalsMs.size() > 30) score += 0.05;

        int avgSize = 0;
        if (!f.packetSizes.isEmpty()) {
            for (int s : f.packetSizes) avgSize += s;
            avgSize /= f.packetSizes.size();
        }
        if (avgSize > 100 && avgSize < 1500) score += 0.05;
        if (f.dstPort == 443 || f.dstPort == 80 || f.dstPort == 8080 || f.dstPort == 8443) score += 0.05;
        if (f.failedConnections > 3) score += 0.05;

        double maxDgaScore = 0;
        for (const QString& dom : f.domainsContacted) {
            double d = computeDgaScore(dom);
            if (d > maxDgaScore) maxDgaScore = d;
        }
        if (maxDgaScore > 0.6) score += 0.15;
        else if (maxDgaScore > 0.4) score += 0.08;

        score = qMin(1.0, score);
        BeaconVerdict v = computeVerdict(score);
        if (v == BeaconVerdict::BENIGN) continue;

        QString tool;
        QString family = classifyFamilyAndTool(f, mean, stddev, autocorrPeak, tool);

        C2Beacon b;
        b.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
        b.srcIp = f.srcIp;
        b.dstIp = f.dstIp;
        b.dstPort = f.dstPort;
        b.proto = f.proto;
        b.suspectedFamily = family;
        b.suspectedTool = tool;
        b.tlsJa3 = f.tlsJa3;
        b.tlsJa4 = f.tlsJa4;
        b.sni = f.sni;
        for (const QString& dom : f.domainsContacted) b.domainsContacted.append(dom);
        b.intervalMean = mean;
        b.intervalStddev = stddev;
        b.jitterRatio = jitter;
        b.coefficientOfVariation = cv;
        b.autocorrelationPeak = autocorrPeak;
        b.autocorrelationPeakLagMs = peakLagMs;
        b.chiSquaredStat = chiStat;
        b.chiSquaredPValue = chiP;
        b.dgaScore = maxDgaScore;
        b.sampleCount = f.packetIntervalsMs.size();
        b.beaconScore = score;
        b.verdict = v;
        b.firstSeen = QDateTime::fromMSecsSinceEpoch(f.firstSeen);
        b.detectedAt = QDateTime::currentDateTimeUtc();

        if (jitter < 0.05) b.contributingFactors.append(QString("near-zero jitter %1").arg(jitter, 0, 'f', 3));
        else if (jitter < 0.15) b.contributingFactors.append(QString("low jitter %1").arg(jitter, 0, 'f', 3));
        if (autocorrPeak > 0.7) b.contributingFactors.append(QString("strong autocorrelation %1 at lag %2ms").arg(autocorrPeak, 0, 'f', 2).arg(qint64(peakLagMs)));
        if (chiP < 0.05) b.contributingFactors.append(QString("intervals fail uniformity test (p=%1)").arg(chiP, 0, 'f', 3));
        if (maxDgaScore > 0.4) b.contributingFactors.append(QString("DGA-likely domain (score=%1)").arg(maxDgaScore, 0, 'f', 2));
        if (f.failedConnections > 3) b.contributingFactors.append(QString("%1 failed connections to dst").arg(f.failedConnections));

        newBeacons.append(b);
        m_c2BeaconsDetected++;

        BeaconDetection cd;
        cd.srcIp = b.srcIp; cd.dstIp = b.dstIp; cd.dstPort = b.dstPort;
        cd.intervalMean = mean; cd.intervalStddev = stddev; cd.jitterRatio = jitter;
        cd.beaconScore = score; cd.suspectedFamily = family; cd.detectedAt = b.detectedAt;
        classicDetections.append(cd);
        m_beaconsDetected++;
    }

    m_c2Beacons.append(newBeacons);
    while (m_c2Beacons.size() > 1000) m_c2Beacons.removeFirst();
    for (const auto& d : classicDetections) m_history.append(d);
    while (m_history.size() > 200) m_history.removeFirst();
    lk.unlock();

    for (auto& b : newBeacons) {
        if (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2 && m_autoBlockEnabled) {
            applyAutoBlock(b);
        }
        emit beaconDetected(BeaconDetection{b.srcIp, b.dstIp, b.dstPort,
            b.intervalMean, b.intervalStddev, b.jitterRatio,
            b.beaconScore, b.suspectedFamily, b.detectedAt});
        emit c2BeaconDetected(b);

        QString sev = (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2) ? "CRIT" :
                      (b.verdict == BeaconVerdict::SUSPICIOUS) ? "WARN" : "INFO";
        emit logMessage(sev,
            QString("[Beacon] %1 %2 -> %3:%4 family=%5 tool=%6 score=%7 mean=%8ms jitter=%9 autocorr=%10")
                .arg(verdictString(b.verdict), b.srcIp, b.dstIp).arg(b.dstPort)
                .arg(b.suspectedFamily, b.suspectedTool)
                .arg(QString::number(b.beaconScore, 'f', 2))
                .arg(qint64(b.intervalMean))
                .arg(QString::number(b.jitterRatio, 'f', 3))
                .arg(QString::number(b.autocorrelationPeak, 'f', 2)));

        recordToTimeline(b);
        if (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2) reportToPostExploit(b);
    }
}


void BeaconDetector::analyzeDnsBeacons()
{
    QList<DnsBeaconCandidate> detected;
    QStringList domainsToBlock;

    QMutexLocker lk(&m_mutex);
    for (auto it = m_dnsCandidates.begin(); it != m_dnsCandidates.end(); ++it) {
        DnsBeaconCandidate& c = it.value();
        if (c.queryCount < 20) continue;

        c.dgaScore = computeDgaScore(c.primaryDomain);
        int sig_count = 0;
        if (c.subdomains.size() > 50)         sig_count++;
        if (c.avgSubdomainEntropy > 3.5)      sig_count += 2;
        if (c.maxSubdomainLength > 60)        sig_count++;
        if (c.txtQueryCount > 10)             sig_count += 2;
        if (c.nullResponseCount > c.queryCount / 4) sig_count++;
        if (c.dgaScore > 0.5)                 sig_count += 2;

        if (c.queryIntervalsMs.size() >= m_minSampleCount) {
            double sum = 0;
            for (qint64 v : c.queryIntervalsMs) sum += v;
            double mean = sum / c.queryIntervalsMs.size();
            double var = 0;
            for (qint64 v : c.queryIntervalsMs) var += (v - mean) * (v - mean);
            var /= c.queryIntervalsMs.size();
            double stddev = std::sqrt(var);
            double jitter = mean > 0 ? stddev / mean : 1.0;
            if (jitter < 0.20) sig_count += 2;
        }

        if (sig_count >= 4) {
            detected.append(c);
            domainsToBlock.append(c.primaryDomain);
            m_dnsBeaconsDetected++;
        }
    }
    lk.unlock();

    for (const auto& c : detected) {
        emit dnsBeaconDetected(c);
        emit logMessage("CRIT",
            QString("[Beacon] DNS C2 %1 -> %2 - subs=%3 entropy=%4 txt=%5 null=%6 dga=%7")
                .arg(c.srcIp, c.primaryDomain)
                .arg(c.subdomains.size())
                .arg(c.avgSubdomainEntropy, 0, 'f', 2)
                .arg(c.txtQueryCount).arg(c.nullResponseCount)
                .arg(c.dgaScore, 0, 'f', 2));
    }
    if (!domainsToBlock.isEmpty()) {
        emit iocsForBlocking(QStringList(), domainsToBlock);
    }
}


void BeaconDetector::analyzeFailedConnections()
{
    QStringList toBlock;
    QMutexLocker lk(&m_mutex);
    for (auto it = m_failedConnsByDst.begin(); it != m_failedConnsByDst.end(); ++it) {
        if (it.value() > 50) {
            QString key = it.key();
            int colon = key.lastIndexOf(':');
            if (colon > 0) {
                QString dst = key.left(colon);
                toBlock.append(dst);
            }
        }
    }
    lk.unlock();

    if (!toBlock.isEmpty()) {
        emit logMessage("WARN",
            QString("[Beacon] %1 destinations with >50 failed conn attempts (possible scanner)")
                .arg(toBlock.size()));
    }
}


void BeaconDetector::applyAutoBlock(C2Beacon& b)
{
    // Validate the destination BEFORE nft and before caching it — a non-IP string
    // would make nft reject the rule (and could carry nft-syntax metacharacters).
    QHostAddress dst(b.dstIp);
    if (dst.isNull()) {
        emit logMessage("WARN", QString("[Beacon] auto-block skipped — invalid dst IP '%1'").arg(b.dstIp));
        return;
    }
    {
        QMutexLocker lk(&m_mutex);
        if (m_blockedIPs.contains(b.dstIp)) return;   // already CONFIRMED-blocked
    }

    // exitCode() alone is a fail-open: a process that never started reports 0.
    // Require start + normal exit + code 0.
    auto nftDrop = [](const QStringList& args) -> bool {
        QProcess p;
        p.start("nft", args);
        if (!p.waitForStarted(1500)) return false;
        if (!p.waitForFinished(2000)) { p.kill(); p.waitForFinished(300); return false; }
        return p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
    };

    int blocked = 0;
    const QByteArray cmt = QString("\"sentinel-beacon-%1\"").arg(b.id).toUtf8();
    if (nftDrop({"add","rule","inet","filter","output","ip","daddr",b.dstIp,"drop","comment",cmt})) blocked++;
    if (nftDrop({"add","rule","inet","filter","input", "ip","saddr",b.dstIp,"drop","comment",cmt})) blocked++;

    b.iocsBlocked = blocked;
    b.autoBlocked = (blocked > 0);

    {
        QMutexLocker lk2(&m_mutex);
        // CACHE ONLY ON SUCCESS: caching a FAILED block would make the
        // "already blocked" short-circuit above suppress every future retry,
        // leaving the C2 channel open while the engine reports it mitigated.
        if (blocked > 0) {
            m_blockedIPs.insert(b.dstIp);
            m_autoBlocksApplied++;
        }
        for (auto& bb : m_c2Beacons) {
            if (bb.id == b.id) { bb.autoBlocked = b.autoBlocked; bb.iocsBlocked = b.iocsBlocked; break; }
        }
    }

    if (blocked == 0)
        emit logMessage("CRIT", QString("[Beacon] FAIL-CLOSED: nft block of %1 FAILED — "
            "C2 NOT blocked at firewall; falling back to device isolation").arg(b.dstIp));

    if (m_isolation && !b.srcIp.isEmpty()) {
        QHostAddress addr(b.srcIp);
        if (!addr.isGlobal() && !addr.isLoopback()) {
            m_isolation->isolateDevice(b.srcIp,
                IsolationMode::LAN_ONLY,
                IsolationReason::C2_BEACON,
                "BeaconDetector",
                "CRITICAL",
                QString("C2 beacon to %1:%2 family=%3").arg(b.dstIp).arg(b.dstPort).arg(b.suspectedFamily));
        }
    }
    emit logMessage("CRIT",
        QString("[Beacon] AUTO-BLOCK %1 (%2 nft rules added) family=%3")
            .arg(b.dstIp).arg(blocked).arg(b.suspectedFamily));
}


void BeaconDetector::recordToTimeline(const C2Beacon& b)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["family"] = b.suspectedFamily;
    meta["tool"]   = b.suspectedTool;
    meta["score"]  = QString::number(b.beaconScore, 'f', 2);
    meta["mean_ms"] = QString::number(qint64(b.intervalMean));
    meta["jitter"] = QString::number(b.jitterRatio, 'f', 3);
    meta["autocorr"] = QString::number(b.autocorrelationPeak, 'f', 2);
    meta["dga"]    = QString::number(b.dgaScore, 'f', 2);
    if (!b.tlsJa4.isEmpty()) meta["ja4"] = b.tlsJa4;
    QString sev = (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2) ? "CRITICAL" :
                  (b.verdict == BeaconVerdict::SUSPICIOUS) ? "HIGH" : "MEDIUM";
    m_timeline->recordEvent("BeaconDetector", "c2_beacon",
        sev, b.srcIp, b.dstIp,
        QString("%1 to %2:%3 - %4 (factors: %5)")
            .arg(verdictString(b.verdict), b.dstIp).arg(b.dstPort)
            .arg(b.suspectedFamily, b.contributingFactors.join("; ")),
        meta);
}

void BeaconDetector::reportToPostExploit(const C2Beacon& b)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = b.id;
    f.title = QString("C2 beacon detected: %1 -> %2 (%3)")
        .arg(b.srcIp, b.dstIp, b.suspectedFamily);
    f.severity = "CRITICAL";
    f.phase = "CommandAndControl";
    f.affectedComponent = QString("src=%1 dst=%2:%3 proto=%4 ja4=%5")
        .arg(b.srcIp, b.dstIp).arg(b.dstPort).arg(b.proto, b.tlsJa4);
    f.attackChain = QString("Periodic callback (mean=%1ms jitter=%2 autocorr=%3) -> %4 -> auto-blocked at firewall")
        .arg(qint64(b.intervalMean))
        .arg(QString::number(b.jitterRatio, 'f', 3))
        .arg(QString::number(b.autocorrelationPeak, 'f', 2))
        .arg(b.suspectedTool);
    f.postExploitProof = QString("samples=%1 chi_p=%2 dga_score=%3 factors='%4'")
        .arg(b.sampleCount)
        .arg(QString::number(b.chiSquaredPValue, 'f', 3))
        .arg(QString::number(b.dgaScore, 'f', 2))
        .arg(b.contributingFactors.join("; "));
    f.recommendedFix = QString("Verify nft block of %1 applied; investigate src host %2 for backdoor; check for related beacons by JA4=%3")
        .arg(b.dstIp, b.srcIp, b.tlsJa4);
    f.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(f);
}


QList<BeaconDetection> BeaconDetector::recentDetections(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_history.size() <= limit) return m_history;
    return m_history.mid(m_history.size() - limit);
}

QList<C2Beacon> BeaconDetector::recentBeacons(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_c2Beacons.size() <= limit) return m_c2Beacons;
    return m_c2Beacons.mid(m_c2Beacons.size() - limit);
}

C2Beacon BeaconDetector::findBeaconById(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    for (const auto& b : m_c2Beacons) if (b.id == id) return b;
    return C2Beacon();
}

QVariantMap BeaconDetector::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["packets_analyzed"]      = (qulonglong)m_packetsAnalyzed;
    m["dns_queries_analyzed"]  = (qulonglong)m_dnsQueriesAnalyzed;
    m["beacons_detected"]      = (qulonglong)m_beaconsDetected;
    m["c2_beacons_detected"]   = (qulonglong)m_c2BeaconsDetected;
    m["dns_beacons_detected"]  = (qulonglong)m_dnsBeaconsDetected;
    m["auto_blocks_applied"]   = (qulonglong)m_autoBlocksApplied;
    m["active_flows"]          = m_flows.size();
    m["dns_candidates"]        = m_dnsCandidates.size();
    m["history_size"]          = m_history.size();
    m["c2_beacons_kept"]       = m_c2Beacons.size();
    m["blocked_ips"]           = m_blockedIPs.size();
    m["block_threshold"]       = m_blockThreshold;
    m["monitor_threshold"]     = m_monitorThreshold;
    m["analysis_interval_sec"] = m_analysisIntervalSec;
    return m;
}
