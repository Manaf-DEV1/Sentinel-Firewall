#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

enum class WAFAttackType {
    NONE, SQLI, XSS, LFI, RFI, COMMAND_INJECTION, SSRF, SSTI,
    XXE, DESERIALIZATION, PATH_TRAVERSAL, OPEN_REDIRECT,
    PROTOTYPE_POLLUTION, CRLF, REQUEST_SMUGGLING, JWT_TAMPERING
};

struct WAFRequest {
    QString method;
    QString uri;
    QString body;
    QHash<QString, QString> headers;
    QHash<QString, QString> params;
    QString sourceIp;
    QString userAgent;
};

struct WAFDetection {
    QString id;
    WAFAttackType attack;
    QString attackName;
    QString severity;
    QString matchedPattern;
    QString matchedField;
    int     score = 0;
    bool    blocked = false;
    QString sourceIp;
    QString uri;
    QDateTime detectedAt;
};

class WAFEngine : public QObject {
    Q_OBJECT
public:
    explicit WAFEngine(QObject* parent = nullptr);
    ~WAFEngine();

    void start();
    void stop();
    bool isRunning() const;

    void setBlockingMode(bool block);
    void setBlockThreshold(int threshold);

    QList<WAFDetection> inspectRequest(const WAFRequest& req);

    QList<WAFDetection> recentDetections(int limit = 100) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void attackDetected(const WAFDetection& d);
    void requestBlocked(const WAFDetection& d);

private:
    int    scoreSQLi(const QString& s) const;
    int    scoreXSS(const QString& s) const;
    int    scoreLFI(const QString& s) const;
    int    scoreCommandInjection(const QString& s) const;
    int    scoreSSRF(const QString& s) const;
    int    scoreSSTI(const QString& s) const;
    int    scorePathTraversal(const QString& s) const;
    int    scoreXXE(const QString& s) const;

    bool m_running = false;
    bool m_blocking = true;
    int  m_blockThreshold = 5;
    mutable QMutex m_mutex;
    QList<WAFDetection> m_detections;
    qint64 m_total = 0;
    qint64 m_blocked = 0;
};
