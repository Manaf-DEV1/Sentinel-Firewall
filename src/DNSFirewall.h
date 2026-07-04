#pragma once
#include <QObject>
#include <QUdpSocket>
#include <QTimer>
#include <QSet>
#include <QHash>
#include <QMutex>
#include <QVariantMap>
#include <QDateTime>

struct DNSQuery {
    QString    qname;
    QString    qtype;
    QString    srcIp;
    QDateTime  ts;
    bool       blocked = false;
    QString    blockReason;
};

class DNSFirewall : public QObject {
    Q_OBJECT
public:
    explicit DNSFirewall(QObject* parent = nullptr);
    ~DNSFirewall();

    void setBindAddress(const QString& addr, quint16 port = 53);
    void setUpstreamDoH(const QString& url);
    void addBlocklist(const QString& path);
    void addAllowlist(const QString& path);

    void start();
    void stop();

    void blockDomain(const QString& domain, const QString& reason);
    void unblockDomain(const QString& domain);
    bool isBlocked(const QString& domain) const;
    double dgaScore(const QString& domain) const;

    QList<DNSQuery> recentQueries(int limit = 100) const;
    QVariantMap     stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void queryBlocked(const QString& domain, const QString& srcIp, const QString& reason);
    void dgaDetected(const QString& domain, double score);

private slots:
    void onIncomingDNS();
    void onSinkholeRefresh();

private:
    bool   loadList(const QString& path, QSet<QString>& target);
    QString extractQueryName(const QByteArray& packet) const;

    QString  m_bind = "127.0.0.1";
    quint16  m_port = 53;
    QString  m_doh  = "https://1.1.1.1/dns-query";

    QUdpSocket* m_socket = nullptr;
    QTimer*     m_refreshTimer = nullptr;

    mutable QMutex m_mutex;
    QSet<QString>  m_blocklist;
    QSet<QString>  m_allowlist;
    QHash<QString, QString> m_dynamicBlocks;
    QList<DNSQuery> m_history;
    qint64 m_totalQueries = 0;
    qint64 m_totalBlocked = 0;
    qint64 m_dgaDetected  = 0;
};
