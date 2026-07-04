// ============================================================================
//  SentinelFirewall — ICAPServer
//  Inline content-inspection gateway speaking ICAP (RFC 3507) RESPMOD, so a
//  caching proxy (Squid) hands every downloaded object to Sentinel BEFORE it
//  reaches the user. The file is held in flight; the full analysis pipeline
//  (decompile → imports → anti-analysis → sandbox → Claude arbiter) runs via
//  InlineAnalysisBroker; we return 204 (allow, unmodified) for clean files or
//  a replacement 403 block page for malware.
//
//  Squid integration (squid.conf):
//     icap_enable on
//     icap_service sentinel respmod_precache icap://127.0.0.1:1344/respmod
//     adaptation_access sentinel allow all
// ============================================================================
#pragma once

#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QHash>
#include <QByteArray>
#include <QMutex>
#include <QPointer>

class FirewallEngine;

class ICAPServer : public QObject {
    Q_OBJECT
public:
    explicit ICAPServer(FirewallEngine* engine, QObject* parent = nullptr);
    ~ICAPServer();

    bool start(quint16 port = 1344);
    void stop();

    QVariantMap statistics() const;

signals:
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onNewConnection();
    void onReadyRead();
    void onDisconnected();

private:
    struct Conn { QByteArray buf; bool handed = false; };

    // Returns true once `buf` holds a complete ICAP message. Sets isOptions.
    bool     messageComplete(const QByteArray& buf, bool& isOptions) const;
    void     dispatch(QTcpSocket* sock, const QByteArray& msg);
    void     handleRespmod(QPointer<QTcpSocket> sock, QByteArray msg);   // runs on a worker
    QByteArray buildOptions() const;
    QByteArray build204() const;
    QByteArray buildBlock(const QString& reason, const QString& url) const;
    static QByteArray dechunk(const QByteArray& chunked);
    static QByteArray toChunked(const QByteArray& body);
    void     writeAndClose(QPointer<QTcpSocket> sock, const QByteArray& data);

    FirewallEngine*               m_engine  = nullptr;
    QTcpServer*                   m_server  = nullptr;
    QHash<QTcpSocket*, Conn*>     m_conns;
    quint16                       m_port    = 1344;

    mutable QMutex m_mutex;
    qint64 m_total = 0, m_allowed = 0, m_blocked = 0, m_errors = 0;
};
