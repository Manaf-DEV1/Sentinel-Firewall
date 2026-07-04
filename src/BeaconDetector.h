#pragma once
#include <QObject>
#include <QHash>
#include <QSet>
#include <QMutex>
#include <QTimer>
#include <QDateTime>
#include <QList>
#include <QStringList>
#include <QVariantMap>

class FirewallEngine;
class AutoIsolation;
class ForensicTimeline;
class RuleEngine;
class DNSFirewall;
class JA4Fingerprinter;
class PostExploitLogger;

enum class BeaconVerdict {
    BENIGN, MONITOR, SUSPICIOUS, HIGH_CONFIDENCE_C2
};

struct FlowMetadata {
    QString srcIp;
    QString dstIp;
    int     dstPort = 0;
    QString proto;
    QString tlsJa3;
    QString tlsJa4;
    QString sni;
    QList<qint64> packetIntervalsMs;
    QList<int>    packetSizes;
    qint64        firstSeen = 0;
    qint64        lastSeen = 0;
    int           packetCount = 0;
    qint64        bytesTotal = 0;
    QSet<QString> domainsContacted;
    int    nullResponseCount = 0;
    int    longTxtRecordCount = 0;
    int    failedConnections = 0;
};

struct DnsBeaconCandidate {
    QString srcIp;
    QString primaryDomain;
    QSet<QString> subdomains;
    qint64 firstSeen = 0;
    qint64 lastSeen = 0;
    int    queryCount = 0;
    int    txtQueryCount = 0;
    int    nullResponseCount = 0;
    double avgSubdomainEntropy = 0.0;
    double avgSubdomainLength = 0.0;
    int    maxSubdomainLength = 0;
    double dgaScore = 0.0;
    QList<qint64> queryIntervalsMs;
};

struct C2Beacon {
    QString id;
    QString srcIp;
    QString dstIp;
    int     dstPort = 0;
    QString proto;
    QString suspectedFamily;
    QString suspectedTool;
    QString tlsJa3;
    QString tlsJa4;
    QString sni;
    QStringList domainsContacted;

    double intervalMean = 0.0;
    double intervalStddev = 0.0;
    double jitterRatio = 0.0;
    double coefficientOfVariation = 0.0;
    double autocorrelationPeak = 0.0;
    double autocorrelationPeakLagMs = 0.0;
    double chiSquaredStat = 0.0;
    double chiSquaredPValue = 0.0;
    double dgaScore = 0.0;
    int    dnsTunnelSignals = 0;
    int    sampleCount = 0;

    double beaconScore = 0.0;
    BeaconVerdict verdict = BeaconVerdict::BENIGN;
    QStringList contributingFactors;

    bool   autoBlocked = false;
    int    iocsBlocked = 0;
    QDateTime firstSeen;
    QDateTime detectedAt;
};

struct BeaconDetection {
    QString srcIp;
    QString dstIp;
    int     dstPort = 0;
    double  intervalMean = 0.0;
    double  intervalStddev = 0.0;
    double  jitterRatio = 0.0;
    double  beaconScore = 0.0;
    QString suspectedFamily;
    QDateTime detectedAt;
};

class BeaconDetector : public QObject {
    Q_OBJECT
public:
    explicit BeaconDetector(QObject* parent = nullptr);
    ~BeaconDetector();

    void setFirewallEngine(FirewallEngine* fw);
    void setAutoIsolation(AutoIsolation* ai);
    void setForensicTimeline(ForensicTimeline* t);
    void setRuleEngine(RuleEngine* r);
    void setDNSFirewall(DNSFirewall* d);
    void setJA4Fingerprinter(JA4Fingerprinter* j);
    void setPostExploitLogger(PostExploitLogger* p);

    void recordPacket(const QString& src, const QString& dst, int port,
                      const QString& proto, int size);
    void recordPacketWithTLS(const QString& src, const QString& dst, int port,
                              const QString& proto, int size,
                              const QString& ja3, const QString& ja4,
                              const QString& sni);
    void recordDnsQuery(const QString& srcIp, const QString& domain,
                         const QString& recordType, int responseSize,
                         bool wasNullResponse = false);
    void recordFailedConnection(const QString& src, const QString& dst, int port);

    void setBlockThreshold(double s);
    void setMonitorThreshold(double s);
    void setMinSampleCount(int n);
    void setAnalysisIntervalSec(int s);
    void enableAutoBlock(bool on);

    void start();
    void stop();
    bool isRunning() const;
    void analyzeNow();

    QList<BeaconDetection> recentDetections(int limit = 50) const;
    QList<C2Beacon>        recentBeacons(int limit = 100) const;
    C2Beacon               findBeaconById(const QString& id) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void beaconDetected(const BeaconDetection& d);
    void c2BeaconDetected(const C2Beacon& b);
    void dnsBeaconDetected(const DnsBeaconCandidate& d);
    void iocsForBlocking(const QStringList& ips, const QStringList& domains);

private slots:
    void onAnalyzeTick();

private:
    double computeJitterScore(const FlowMetadata& f, double& mean, double& stddev, double& jitter, double& cv) const;
    double computeAutocorrelation(const QList<qint64>& intervals, int lag) const;
    double findPeriodicityPeak(const QList<qint64>& intervals, double& peakLagMs) const;
    double chiSquaredUniformity(const QList<qint64>& intervals, double& stat) const;
    double computeShannonEntropy(const QString& s) const;
    double computeDgaScore(const QString& domain) const;
    QString classifyFamilyAndTool(const FlowMetadata& f, double mean, double stddev,
                                    double autocorrPeak, QString& tool) const;
    BeaconVerdict computeVerdict(double score) const;
    QString verdictString(BeaconVerdict v) const;
    void analyzeFlows();
    void analyzeDnsBeacons();
    void analyzeFailedConnections();
    void applyAutoBlock(C2Beacon& b);
    void recordToTimeline(const C2Beacon& b);
    void reportToPostExploit(const C2Beacon& b);

    bool m_running = false;
    bool m_autoBlockEnabled = true;
    double m_blockThreshold = 0.80;
    double m_monitorThreshold = 0.50;
    int    m_minSampleCount = 8;
    int    m_analysisIntervalSec = 60;

    QTimer* m_analyzeTimer = nullptr;

    FirewallEngine*    m_fw = nullptr;
    AutoIsolation*     m_isolation = nullptr;
    ForensicTimeline*  m_timeline = nullptr;
    RuleEngine*        m_rules = nullptr;
    DNSFirewall*       m_dnsFirewall = nullptr;
    JA4Fingerprinter*  m_ja4 = nullptr;
    PostExploitLogger* m_postExploit = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, FlowMetadata>          m_flows;
    QHash<QString, DnsBeaconCandidate>    m_dnsCandidates;
    QHash<QString, int>                    m_failedConnsByDst;
    QList<BeaconDetection>                 m_history;
    QList<C2Beacon>                        m_c2Beacons;
    QSet<QString>                          m_blockedIPs;
    qint64 m_packetsAnalyzed = 0;
    qint64 m_dnsQueriesAnalyzed = 0;
    qint64 m_beaconsDetected = 0;
    qint64 m_c2BeaconsDetected = 0;
    qint64 m_dnsBeaconsDetected = 0;
    qint64 m_autoBlocksApplied = 0;
};
