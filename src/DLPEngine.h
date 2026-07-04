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
#include <QRegularExpression>
#include <QDateTime>

enum class DLPSeverity { LOW = 0, MEDIUM = 1, HIGH = 2, CRITICAL = 3 };

struct DLPPattern {
    QString           id;
    QString           name;
    QRegularExpression regex;
    DLPSeverity       severity;
    QString           category;    
    QString           mitreTechnique;
    bool              enabled    = true;
    qint64            matchCount = 0;
};

struct DLPAlert {
    QString     patternId;
    QString     patternName;
    QString     category;
    DLPSeverity severity;
    QString     srcIP;
    QString     dstIP;
    int         dstPort    = 0;
    QString     protocol;
    QString     matchedData;   
    int         matchCount = 0;
    QDateTime   timestamp;
};

class DLPEngine : public QObject {
    Q_OBJECT
public:
    explicit DLPEngine(QObject* parent = nullptr);

    bool    inspectPayload(const QByteArray& payload,
                           const QString& srcIP, const QString& dstIP,
                           int dstPort, const QString& proto);

    bool    inspectFile(const QString& path, const QString& owner = "");

    void    addPattern(const DLPPattern& pattern);
    void    removePattern(const QString& id);
    void    enablePattern(const QString& id, bool on);
    QList<DLPPattern> allPatterns() const;

    void    addExclusionIP(const QString& ip);
    void    addExclusionPattern(const QString& regex);

    QVariantList recentAlerts(int max = 100) const;
    QVariantMap  statistics() const;

signals:
    void dlpViolation(const DLPAlert& alert);
    void criticalDataExfil(const QString& srcIP, const QString& patternName, const QString& data);
    void logMessage(const QString& level, const QString& msg);

private:
    void    loadBuiltinPatterns();
    QString redact(const QString& match) const;
    bool    isExcluded(const QString& ip) const;
    double  calculateEntropy(const QByteArray& data) const;
    bool    detectBinaryExfil(const QByteArray& payload) const;

    mutable QMutex      m_mutex;
    QList<DLPPattern>   m_patterns;
    QList<DLPAlert>     m_alerts;
    QSet<QString>       m_exclusionIPs;
    QList<QRegularExpression> m_exclusionPatterns;

    qint64  m_inspected = 0;
    qint64  m_violations= 0;
    static constexpr int MAX_ALERTS = 5000;
};
