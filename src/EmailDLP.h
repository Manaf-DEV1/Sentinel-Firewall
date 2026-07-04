#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>
#include <QNetworkAccessManager>

struct EmailDLPVerdict {
    QString id;
    QString messageId;
    QString fromAddr;
    QStringList toAddrs;
    QString subject;
    QStringList attachmentNames;
    double  rspamdScore = 0.0;
    QStringList rspamdSymbols;
    QStringList dlpMatches;
    QStringList yaraMatchesOnAttachments;
    QString  action;
    QString  reason;
    QDateTime processedAt;
};

class EmailDLP : public QObject {
    Q_OBJECT
public:
    explicit EmailDLP(QObject* parent = nullptr);
    ~EmailDLP();

    void start();
    void stop();
    bool isRunning() const;

    void setRspamdEndpoint(const QString& url);
    void setDLPPatterns(const QStringList& regexes);
    void setBlockThreshold(double t);

    EmailDLPVerdict scanRawEmail(const QByteArray& rfc822, const QString& from, const QStringList& to);
    EmailDLPVerdict scanAttachment(const QString& filePath, const QString& fromCtx = "");

    QList<EmailDLPVerdict> recentVerdicts(int limit = 50) const;
    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void newVerdict(const EmailDLPVerdict& v);
    void blocked(const EmailDLPVerdict& v);

private:
    bool   probeRspamd();
    QStringList scanForDLPPatterns(const QString& content);

    bool m_running = false;
    bool m_rspamdOk = false;
    double m_blockThreshold = 8.0;
    QString m_rspamdUrl = "http://127.0.0.1:11333/checkv2";
    QStringList m_dlpPatterns;
    QNetworkAccessManager* m_nam = nullptr;
    mutable QMutex m_mutex;
    QList<EmailDLPVerdict> m_verdicts;
    qint64 m_total = 0;
    qint64 m_blocked = 0;
};
