// ============================================================================
//  SentinelFirewall v9.8
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#pragma once
#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QHash>
#include <QList>
#include <QSet>
#include <QDateTime>
#include <QString>
#include <QStringList>
#include <QVariantMap>

class FirewallEngine;
class ForensicTimeline;
class UEBAEngine;
class PolymorphicAnalyzer;
class BeaconDetector;
class PythonBridge;

enum class MLModelType {
    LLM_STUDENT,
    ANOMALY_DETECTOR_ISOFOREST,
    BEACON_CLASSIFIER,
    MALWARE_CLASSIFIER_RF,
    FAMILY_CLUSTER_DBSCAN,
    UEBA_ANOMALY,
    CUSTOM
};

enum class MLModelStatus {
    UNTRAINED, TRAINING, READY, FAILED, DRIFTED, RETIRED, AB_TESTING
};

struct ConfusionMatrix {
    int truePositives = 0;
    int falsePositives = 0;
    int trueNegatives = 0;
    int falseNegatives = 0;
    double accuracy() const {
        int total = truePositives + falsePositives + trueNegatives + falseNegatives;
        return total > 0 ? double(truePositives + trueNegatives) / total : 0.0;
    }
    double precision() const {
        int denom = truePositives + falsePositives;
        return denom > 0 ? double(truePositives) / denom : 0.0;
    }
    double recall() const {
        int denom = truePositives + falseNegatives;
        return denom > 0 ? double(truePositives) / denom : 0.0;
    }
    double f1() const {
        double p = precision(), r = recall();
        return (p + r) > 0 ? 2 * p * r / (p + r) : 0.0;
    }
};

struct DriftMetrics {
    double psi = 0.0;
    int    sampleCount = 0;
    bool   driftDetected = false;
    QString driftReason;
    QDateTime computedAt;
};

struct MLModelMetrics {
    QString modelId;
    QString modelType;
    int     trainingExamples = 0;
    int     validationExamples = 0;
    double  precision = 0.0;
    double  recall = 0.0;
    double  f1 = 0.0;
    double  accuracy = 0.0;
    double  rocAuc = 0.0;
    int     kFolds = 0;
    ConfusionMatrix confusion;
    MLModelStatus status = MLModelStatus::UNTRAINED;
    QString modelPath;
    QString version;
    DriftMetrics drift;
    int     totalPredictions = 0;
    int     correctPredictions = 0;
    QDateTime  trainedAt;
    QDateTime  lastPredictionAt;
    QString errorMessage;
};

struct TrainingExample {
    QString id;
    QString modelType;
    QHash<QString, double> features;
    int label = 0;
    QString sourceEngine;
    QDateTime addedAt;
};

class MLTrainer : public QObject {
    Q_OBJECT
public:
    explicit MLTrainer(QObject* parent = nullptr);
    ~MLTrainer();

    void setFirewallEngine(FirewallEngine* fw);
    void setForensicTimeline(ForensicTimeline* t);
    void setUEBAEngine(UEBAEngine* u);
    void setPolymorphicAnalyzer(PolymorphicAnalyzer* p);
    void setBeaconDetector(BeaconDetector* b);
    void setPythonBridge(PythonBridge* p);

    void setTrainingDataPath(const QString& path);
    void setModelStorePath(const QString& path);
    void setTrainInterval(int hours);
    void setMinExamplesToTrain(int n);
    void setMaxKFolds(int k);
    void setDriftThreshold(double psi);
    void enableAutoRetrain(bool on);
    void enableABTesting(bool on);

    void start();
    void stop();
    bool isRunning() const;
    void trainNow();
    bool retrainModel(const QString& modelType);

    void addTrainingExample(const TrainingExample& ex);
    int  trainingExampleCount(const QString& modelType) const;

    DriftMetrics checkDrift(const QString& modelType);
    bool registerModel(MLModelType type, const QString& modelType);
    bool unregisterModel(const QString& modelType);

    QList<MLModelMetrics> models() const;
    MLModelMetrics modelById(const QString& modelType) const;
    QStringList registeredModelTypes() const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void modelTrained(const MLModelMetrics& metrics);
    void modelDriftDetected(const QString& modelType, double psi);
    void autoRetrainTriggered(const QString& modelType, const QString& reason);
    void modelPromoted(const QString& modelType, const QString& fromVersion, const QString& toVersion);

private slots:
    void onTrainTimer();
    void onDriftCheckTimer();

private:
    void   ensurePythonHelper();
    void   ensureDirectories();
    int    countExamplesFromJSONL() const;
    int    countExamplesByRole(const QString& role) const;

    MLModelMetrics trainLLMStudent(const QString& role);
    MLModelMetrics trainSklearnModel(const QString& modelType, MLModelType type);
    bool   invokeSklearnHelper(const QString& action, const QVariantMap& params,
                                 QVariantMap& result);

    void   exportTrainingExamplesToJSONL(const QString& modelType, const QString& outPath);
    double computePSI(const QString& modelType);
    QString modelTypeToString(MLModelType t) const;
    QString statusToString(MLModelStatus s) const;
    void   recordToTimeline(const MLModelMetrics& m, const QString& action);

    QString m_dataPath = "/var/lib/sentinel/ollama_teaching.jsonl";
    QString m_modelStore = "/var/lib/sentinel/models";
    QString m_pythonHelperPath = "/var/lib/sentinel/sentinel_ml_helper.py";
    int     m_trainHours = 24;
    int     m_minExamples = 50;
    int     m_kFolds = 5;
    double  m_driftPSIThreshold = 0.2;
    bool    m_autoRetrain = true;
    bool    m_abTesting = false;
    bool    m_running = false;
    bool    m_pythonHelperReady = false;

    QTimer* m_timer = nullptr;
    QTimer* m_driftTimer = nullptr;

    FirewallEngine*       m_fw = nullptr;
    ForensicTimeline*     m_timeline = nullptr;
    UEBAEngine*           m_ueba = nullptr;
    PolymorphicAnalyzer*  m_poly = nullptr;
    BeaconDetector*       m_beacon = nullptr;
    PythonBridge*         m_python = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, MLModelMetrics> m_models;
    QHash<QString, MLModelType>    m_modelTypes;
    QHash<QString, QList<TrainingExample>> m_examples;
    QHash<QString, MLModelMetrics> m_abShadowModels;
    qint64 m_trainCycles = 0;
    qint64 m_driftChecks = 0;
    qint64 m_autoRetrains = 0;
    qint64 m_predictionsTotal = 0;
};
