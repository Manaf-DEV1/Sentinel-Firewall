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
#include <QVariantList>
#include <QDateTime>

struct FlowKey {
    QString srcIP;
    QString dstIP;
    quint16 srcPort;
    quint16 dstPort;
    QString protocol;
    bool operator==(const FlowKey& o) const {
        return srcIP==o.srcIP && dstIP==o.dstIP &&
               srcPort==o.srcPort && dstPort==o.dstPort && protocol==o.protocol;
    }
};

inline uint qHash(const FlowKey& k, uint seed = 0) {
    return qHash(k.srcIP + k.dstIP + QString::number(k.srcPort) +
                 QString::number(k.dstPort) + k.protocol, seed);
}

struct FlowStats {
    QList<int>    pktLengths;       
    QList<double> interArrivals;    
    double        byteEntropy      = 0.0;
    int           totalPackets     = 0;
    quint64       totalBytes       = 0;
    quint64       uplinkBytes      = 0;   // per-flow (was a process-global static → garbage ratio)
    QDateTime     firstSeen;
    QDateTime     lastSeen;
    QString       sni;
    QString       alpn;
    double        uplinkRatio      = 0.0;   
    int           burstCount       = 0;     
    bool          hasSNI           = false;
    bool          tlsEncrypted     = true;
};

struct ETAResult {
    FlowKey     flow;
    double      maliciousProbability = 0.0;
    bool        isMalicious          = false;
    QString     detectedFamily;        
    QStringList featureContributions;  
    QVariantMap features;
    QDateTime   analysisTime;
};

class EncryptedTrafficAnalyst : public QObject {
    Q_OBJECT
public:
    explicit EncryptedTrafficAnalyst(QObject* parent = nullptr);
    ~EncryptedTrafficAnalyst();

    void ingestPacket(const FlowKey& flow, int pktLen, bool isUplink,
                      const QByteArray& payload = QByteArray());

    ETAResult analyseFlow(const FlowKey& flow);

    void analyseAllFlows();

    bool loadModel(const QString& modelPath);
    bool isModelLoaded() const { return m_modelLoaded; }

    QVariantList recentResults(int max = 100) const;
    QVariantMap  statistics() const;

signals:
    void maliciousFlowDetected(const ETAResult& result);
    void highRiskFlow(const FlowKey& flow, double probability);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void periodicAnalysis();
    void cleanupStaleFlows();

private:
    QVariantMap  extractFeatures(const FlowStats& stats) const;
    double       scoreFeatures(const QVariantMap& features) const;
    double       computeEntropy(const QByteArray& data) const;
    double       computeEntropy(const QList<int>& values) const;
    QString      classifyFlow(double prob, const QVariantMap& features) const;
    void         updateFlowStats(FlowStats& stats, int pktLen, bool isUplink,
                                  const QByteArray& payload);

    double heuristicScore(const QVariantMap& features) const;

    mutable QMutex          m_mutex;
    QHash<FlowKey, FlowStats> m_flows;
    QList<ETAResult>        m_results;
    QTimer*                 m_analysisTimer  = nullptr;
    QTimer*                 m_cleanupTimer   = nullptr;
    bool                    m_modelLoaded    = false;
    QString                 m_modelPath;
    void*                   m_onnxSession    = nullptr;  

    qint64  m_flowsAnalysed  = 0;
    qint64  m_maliciousFound = 0;
    double  m_threshold      = 0.85;

    static constexpr int MAX_RESULTS    = 2000;
    static constexpr int MAX_PKT_HIST   = 50;
    static constexpr int FLOW_TIMEOUT_S = 300;  
};
