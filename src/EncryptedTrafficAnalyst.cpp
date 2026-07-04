// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "EncryptedTrafficAnalyst.h"
#include <QMutexLocker>
#include <QDateTime>
#include <QtMath>
#include <algorithm>
#include <numeric>

#ifdef HAS_ONNX
#include <onnxruntime_cxx_api.h>
#endif

EncryptedTrafficAnalyst::EncryptedTrafficAnalyst(QObject* parent) : QObject(parent)
{
    m_analysisTimer = new QTimer(this);
    m_analysisTimer->setInterval(30000);  
    connect(m_analysisTimer, &QTimer::timeout, this, &EncryptedTrafficAnalyst::periodicAnalysis);
    m_analysisTimer->start();

    m_cleanupTimer = new QTimer(this);
    m_cleanupTimer->setInterval(60000);
    connect(m_cleanupTimer, &QTimer::timeout, this, &EncryptedTrafficAnalyst::cleanupStaleFlows);
    m_cleanupTimer->start();

    emit logMessage("INFO", "[ETA] Encrypted Traffic Analyst started");
}

EncryptedTrafficAnalyst::~EncryptedTrafficAnalyst()
{
#ifdef HAS_ONNX
    if (m_onnxSession) {
        Ort::Session* session = static_cast<Ort::Session*>(m_onnxSession);
        delete session;
    }
#endif
}

bool EncryptedTrafficAnalyst::loadModel(const QString& modelPath)
{
#ifdef HAS_ONNX
    try {
        static Ort::Env env(ORT_LOGGING_LEVEL_WARNING, "ETA");
        Ort::SessionOptions opts;
        opts.SetIntraOpNumThreads(4);
        opts.SetGraphOptimizationLevel(GraphOptimizationLevel::ORT_ENABLE_ALL);

        m_onnxSession = new Ort::Session(env,
            modelPath.toLocal8Bit().constData(), opts);
        m_modelLoaded = true;
        m_modelPath   = modelPath;
        emit logMessage("INFO", "[ETA] ONNX model loaded from " + modelPath);
        return true;
    } catch (const Ort::Exception& e) {
        emit logMessage("WARN", QString("[ETA] ONNX load failed: %1 — using heuristics").arg(e.what()));
        return false;
    }
#else
    emit logMessage("INFO", "[ETA] ONNX runtime not compiled in — using heuristic scoring");
    return false;
#endif
}

void EncryptedTrafficAnalyst::ingestPacket(const FlowKey& flow, int pktLen,
                                            bool isUplink, const QByteArray& payload)
{
    QMutexLocker lk(&m_mutex);
    FlowStats& stats = m_flows[flow];
    if (!stats.firstSeen.isValid()) {
        stats.firstSeen = QDateTime::currentDateTime();
    }
    updateFlowStats(stats, pktLen, isUplink, payload);
}

void EncryptedTrafficAnalyst::updateFlowStats(FlowStats& stats, int pktLen,
                                               bool isUplink, const QByteArray& payload)
{
    
    if (stats.pktLengths.size() < MAX_PKT_HIST)
        stats.pktLengths.append(pktLen);

    QDateTime now = QDateTime::currentDateTime();
    if (stats.lastSeen.isValid() && stats.totalPackets > 0) {
        double iat = stats.lastSeen.msecsTo(now);
        if (stats.interArrivals.size() < MAX_PKT_HIST)
            stats.interArrivals.append(iat);
        
        if (iat < 10) stats.burstCount++;
    }
    stats.lastSeen = now;

    stats.totalPackets++;
    stats.totalBytes += pktLen;
    if (isUplink) {
        // PER-FLOW uplink bytes. This was a function-`static` shared across every
        // flow and never reset, so uplinkRatio was a global monotonic counter over
        // the whole process divided by one flow's bytes — meaningless, and it broke
        // data-exfil detection (which keys on uplink_ratio).
        stats.uplinkBytes += pktLen;
    }
    if (stats.totalBytes > 0)
        stats.uplinkRatio = (double)stats.uplinkBytes / stats.totalBytes;

    if (!payload.isEmpty()) {
        double newEntropy = computeEntropy(payload);
        if (stats.byteEntropy == 0.0) stats.byteEntropy = newEntropy;
        else stats.byteEntropy = stats.byteEntropy * 0.85 + newEntropy * 0.15;
    }
}

void EncryptedTrafficAnalyst::periodicAnalysis()
{
    QMutexLocker lk(&m_mutex);
    QList<FlowKey> toAnalyse;
    for (auto it = m_flows.constBegin(); it != m_flows.constEnd(); ++it) {
        if (it.value().totalPackets >= 5)  
            toAnalyse.append(it.key());
    }
    lk.unlock();

    for (const FlowKey& flow : toAnalyse) {
        ETAResult result = analyseFlow(flow);
        if (result.isMalicious) {
            QMutexLocker lk2(&m_mutex);
            m_results.prepend(result);
            while (m_results.size() > MAX_RESULTS) m_results.removeLast();
            m_maliciousFound++;
            lk2.unlock();
            emit maliciousFlowDetected(result);
        }
        if (result.maliciousProbability > 0.6)
            emit highRiskFlow(flow, result.maliciousProbability);
        QMutexLocker lk3(&m_mutex);
        m_flowsAnalysed++;
    }
}

void EncryptedTrafficAnalyst::analyseAllFlows()
{
    periodicAnalysis();
}

ETAResult EncryptedTrafficAnalyst::analyseFlow(const FlowKey& flow)
{
    ETAResult result;
    result.flow         = flow;
    result.analysisTime = QDateTime::currentDateTime();

    QMutexLocker lk(&m_mutex);
    if (!m_flows.contains(flow)) return result;
    FlowStats stats = m_flows.value(flow);
    lk.unlock();

    QVariantMap features = extractFeatures(stats);
    result.features = features;

    double prob = m_modelLoaded ? scoreFeatures(features) : heuristicScore(features);
    result.maliciousProbability = prob;
    result.detectedFamily       = classifyFlow(prob, features);
    // FAIL-OPEN FIX: in heuristic mode (no ONNX model — the common build) the 0.85
    // bar is unreachable for a classic low-entropy C2 beacon (it tops out ~0.6), so
    // beaconing/exfil silently passed. Lower the heuristic threshold AND treat a
    // confident, SPECIFIC family verdict as malicious so flows in the 0.5–0.85 band
    // are not dropped.
    const double effThreshold = m_modelLoaded ? m_threshold : qMin(m_threshold, 0.55);
    const bool familyMalicious =
        result.detectedFamily == "C2-Beacon"        ||
        result.detectedFamily == "DataExfiltration" ||
        result.detectedFamily == "Botnet-Heartbeat" ||
        result.detectedFamily == "EncryptedTunnel";
    result.isMalicious          = (prob >= effThreshold) || familyMalicious;

    if (prob >= 0.7) {
        if (features["byte_entropy"].toDouble() > 7.5)
            result.featureContributions.append("high_entropy");
        if (features["iat_mean"].toDouble() < 100 && features["total_packets"].toInt() > 20)
            result.featureContributions.append("periodic_beaconing");
        if (features["uplink_ratio"].toDouble() > 0.8)
            result.featureContributions.append("data_exfiltration_pattern");
        if (features["burst_ratio"].toDouble() > 0.5)
            result.featureContributions.append("burst_pattern");
        if (!stats.hasSNI)
            result.featureContributions.append("no_sni");
    }

    return result;
}

QVariantMap EncryptedTrafficAnalyst::extractFeatures(const FlowStats& stats) const
{
    QVariantMap f;

    if (!stats.pktLengths.isEmpty()) {
        double sum = std::accumulate(stats.pktLengths.begin(), stats.pktLengths.end(), 0.0);
        double mean = sum / stats.pktLengths.size();
        double variance = 0.0;
        for (int len : stats.pktLengths)
            variance += (len - mean) * (len - mean);
        variance /= stats.pktLengths.size();

        f["pkt_len_mean"]       = mean;
        f["pkt_len_variance"]   = variance;
        f["pkt_len_std"]        = qSqrt(variance);
        f["pkt_len_min"]        = *std::min_element(stats.pktLengths.begin(), stats.pktLengths.end());
        f["pkt_len_max"]        = *std::max_element(stats.pktLengths.begin(), stats.pktLengths.end());
        f["pkt_len_entropy"]    = computeEntropy(stats.pktLengths);
    }

    if (!stats.interArrivals.isEmpty()) {
        double sum = std::accumulate(stats.interArrivals.begin(), stats.interArrivals.end(), 0.0);
        double mean = sum / stats.interArrivals.size();
        double variance = 0.0;
        for (double iat : stats.interArrivals)
            variance += (iat - mean) * (iat - mean);
        variance /= stats.interArrivals.size();

        f["iat_mean"]     = mean;
        f["iat_variance"] = variance;
        f["iat_std"]      = qSqrt(variance);
        f["iat_cv"]       = mean > 0 ? qSqrt(variance) / mean : 0.0;  
    }

    f["total_packets"]    = stats.totalPackets;
    f["total_bytes"]      = (double)stats.totalBytes;
    f["byte_entropy"]     = stats.byteEntropy;
    f["uplink_ratio"]     = stats.uplinkRatio;
    f["burst_ratio"]      = stats.totalPackets > 0 ?
                            (double)stats.burstCount / stats.totalPackets : 0.0;
    f["has_sni"]          = stats.hasSNI ? 1.0 : 0.0;
    f["flow_duration_s"]  = stats.firstSeen.isValid() && stats.lastSeen.isValid() ?
                            (double)stats.firstSeen.msecsTo(stats.lastSeen) / 1000.0 : 0.0;
    f["bytes_per_second"] = f["flow_duration_s"].toDouble() > 0 ?
                            f["total_bytes"].toDouble() / f["flow_duration_s"].toDouble() : 0.0;

    return f;
}

double EncryptedTrafficAnalyst::scoreFeatures(const QVariantMap& features) const
{
#ifdef HAS_ONNX
    if (!m_onnxSession) return heuristicScore(features);
    try {
        
        static const QStringList FEATURE_ORDER = {
            "pkt_len_mean","pkt_len_variance","pkt_len_std","pkt_len_min","pkt_len_max",
            "pkt_len_entropy","iat_mean","iat_variance","iat_std","iat_cv",
            "total_packets","total_bytes","byte_entropy","uplink_ratio",
            "burst_ratio","has_sni","flow_duration_s","bytes_per_second"
        };

        std::vector<float> inputData;
        inputData.reserve(FEATURE_ORDER.size());
        for (const QString& key : FEATURE_ORDER)
            inputData.push_back((float)features.value(key, 0.0).toDouble());

        Ort::Session* session = static_cast<Ort::Session*>(m_onnxSession);
        Ort::AllocatorWithDefaultOptions alloc;
        auto inputName  = session->GetInputNameAllocated(0, alloc);
        auto outputName = session->GetOutputNameAllocated(0, alloc);

        std::vector<int64_t> inputShape = {1, (int64_t)inputData.size()};
        Ort::MemoryInfo memInfo = Ort::MemoryInfo::CreateCpu(
            OrtArenaAllocator, OrtMemTypeDefault);
        Ort::Value inputTensor = Ort::Value::CreateTensor<float>(
            memInfo, inputData.data(), inputData.size(),
            inputShape.data(), inputShape.size());

        const char* inputNames[]  = {inputName.get()};
        const char* outputNames[] = {outputName.get()};
        auto outputs = session->Run(Ort::RunOptions{nullptr}, inputNames,
                                    &inputTensor, 1, outputNames, 1);

        float* probPtr = outputs[0].GetTensorMutableData<float>();
        
        return (double)probPtr[1];
    } catch (...) {
        return heuristicScore(features);
    }
#else
    return heuristicScore(features);
#endif
}

double EncryptedTrafficAnalyst::heuristicScore(const QVariantMap& f) const
{
    double score = 0.0;

    double entropy = f["byte_entropy"].toDouble();
    if (entropy > 7.8) score += 0.35;
    else if (entropy > 7.5) score += 0.20;
    else if (entropy > 7.0) score += 0.10;

    double iatCV = f["iat_cv"].toDouble();
    double iatMean = f["iat_mean"].toDouble();
    if (iatCV < 0.1 && iatMean > 0 && iatMean < 60000) score += 0.25;
    else if (iatCV < 0.2 && iatMean > 0) score += 0.10;

    double uplinkRatio = f["uplink_ratio"].toDouble();
    if (uplinkRatio > 0.85) score += 0.20;
    else if (uplinkRatio > 0.70) score += 0.10;

    if (f["has_sni"].toDouble() < 0.5) score += 0.10;

    double pktMean = f["pkt_len_mean"].toDouble();
    if (pktMean > 0 && pktMean < 150 && f["total_packets"].toInt() > 20) score += 0.15;

    if (f["burst_ratio"].toDouble() > 0.6) score += 0.10;

    return qMin(score, 1.0);
}

QString EncryptedTrafficAnalyst::classifyFlow(double prob, const QVariantMap& f) const
{
    if (prob < 0.5) return "Benign";

    if (f["iat_cv"].toDouble() < 0.15 && f["iat_mean"].toDouble() < 30000)
        return "C2-Beacon";
    if (f["uplink_ratio"].toDouble() > 0.8 && f["total_bytes"].toDouble() > 1e6)
        return "DataExfiltration";
    if (f["pkt_len_mean"].toDouble() < 100 && f["burst_ratio"].toDouble() > 0.5)
        return "Botnet-Heartbeat";
    if (f["byte_entropy"].toDouble() > 7.8)
        return "EncryptedTunnel";
    return "UnknownMalicious";
}

void EncryptedTrafficAnalyst::cleanupStaleFlows()
{
    QMutexLocker lk(&m_mutex);
    QDateTime cutoff = QDateTime::currentDateTime().addSecs(-FLOW_TIMEOUT_S);
    QList<FlowKey> toRemove;
    for (auto it = m_flows.constBegin(); it != m_flows.constEnd(); ++it) {
        if (it.value().lastSeen < cutoff) toRemove.append(it.key());
    }
    for (const FlowKey& k : toRemove) m_flows.remove(k);
}

double EncryptedTrafficAnalyst::computeEntropy(const QByteArray& data) const
{
    if (data.isEmpty()) return 0.0;
    int freq[256] = {};
    for (unsigned char c : data) freq[c]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = (double)freq[i] / data.size();
        e -= p * qLn(p) / qLn(2.0);
    }
    return e;
}

double EncryptedTrafficAnalyst::computeEntropy(const QList<int>& values) const
{
    if (values.isEmpty()) return 0.0;
    QMap<int,int> freq;
    for (int v : values) freq[v]++;
    double e = 0.0;
    for (int f : freq) {
        double p = (double)f / values.size();
        e -= p * qLn(p) / qLn(2.0);
    }
    return e;
}

QVariantList EncryptedTrafficAnalyst::recentResults(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_results.size()); i++) {
        const ETAResult& r = m_results[i];
        out.append(QVariantMap{
            {"src_ip",       r.flow.srcIP},
            {"dst_ip",       r.flow.dstIP},
            {"dst_port",     r.flow.dstPort},
            {"probability",  r.maliciousProbability},
            {"malicious",    r.isMalicious},
            {"family",       r.detectedFamily},
            {"features",     r.features},
            {"contributions",r.featureContributions},
            {"timestamp",    r.analysisTime.toString(Qt::ISODate)},
        });
    }
    return out;
}

QVariantMap EncryptedTrafficAnalyst::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"flows_tracked",   (int)m_flows.size()},
        {"flows_analysed",  m_flowsAnalysed},
        {"malicious_found", m_maliciousFound},
        {"model_loaded",    m_modelLoaded},
        {"threshold",       m_threshold},
    };
}
