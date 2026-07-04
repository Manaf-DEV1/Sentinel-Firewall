// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
//
//  v9.23-fix-pass-session-5: replaced QHttpServer with hand-rolled HTTPS
//  server using QSslServer + minimal HTTP/1.1 parser. The QHttpServer in
//  Qt 6.10.2 wasn't routing requests to handlers even after TLS+pending
//  connection signals fired correctly. Rather than continue fighting Qt's
//  HTTP server framework, we own the HTTP parsing ourselves.

#pragma once

#include <QObject>
#include <QSslServer>
#include <QTcpServer>
#include <QSslSocket>
#include <QTimer>
#include <QMutex>
#include <QMap>
#include <QHash>
#include <QUrl>
#include <QHostAddress>
#include <QVariantList>
#include <QVariantMap>
#include <functional>

class FirewallEngine;

// Minimal HTTP request — mimics the QHttpServerRequest surface that our
// route lambdas actually use. Keeping the surface identical lets us preserve
// every existing lambda body.
class HttpReq {
public:
    enum class Method { Get = 0, Post, Put, Delete, Patch, Head, Options, Unknown };

    Method        method()        const { return m_method; }
    QByteArray    body()          const { return m_body; }
    QHostAddress  remoteAddress() const { return m_remote; }
    QUrl          url()           const { return m_url; }

    // Case-insensitive header lookup. Returns empty QString if absent.
    QString value(const QString& name) const {
        return m_headers.value(name.toLower());
    }

    // Accessors used only by the parser:
    Method                  m_method = Method::Unknown;
    QByteArray              m_body;
    QHostAddress            m_remote;
    QUrl                    m_url;
    QHash<QString,QString>  m_headers;  // keys are lowercased
};

// Minimal HTTP response — mimics QHttpServerResponse's constructor surface.
class HttpResp {
public:
    enum class StatusCode : int {
        Ok                  = 200,
        BadRequest          = 400,
        Unauthorized        = 401,
        Forbidden           = 403,
        NotFound            = 404,
        MethodNotAllowed    = 405,
        TooManyRequests     = 429,
        InternalServerError = 500
    };

    HttpResp() = default;
    HttpResp(const QByteArray& body, const QByteArray& contentType, StatusCode status = StatusCode::Ok)
        : m_body(body), m_contentType(contentType), m_status(status) {}
    HttpResp(const QByteArray& contentType, StatusCode status)
        : m_contentType(contentType), m_status(status) {}

    QByteArray  m_body;
    QByteArray  m_contentType = "application/json";
    StatusCode  m_status      = StatusCode::Ok;
};

// Per-connection state — tracks bytes received until we have a full request.
struct ConnState {
    QTcpSocket* sock = nullptr;
    QByteArray  buffer;
    bool        headersParsed = false;
    qint64      contentLength = 0;
    HttpReq     req;
};

class APIServer;  // fwd

// A QTcpServer that overrides incomingConnection() to hand the RAW accepted
// file descriptor to APIServer. This lets us wrap the fd directly in a single
// QSslSocket (TLS) or QTcpSocket (plaintext) — avoiding the fragile two-socket
// fd-handoff that previously orphaned a QSocketNotifier and broke the TLS
// handshake. No Q_OBJECT needed: it only overrides a virtual, no new signals.
class SentinelTcpServer : public QTcpServer {
public:
    explicit SentinelTcpServer(APIServer* owner, QObject* parent = nullptr)
        : QTcpServer(parent), m_owner(owner) {}
protected:
    void incomingConnection(qintptr handle) override;
private:
    APIServer* m_owner = nullptr;
};

class APIServer : public QObject {
    Q_OBJECT
public:
    explicit APIServer(FirewallEngine* engine, QObject* parent = nullptr);
    ~APIServer();

    bool    start(quint16 port = 8443);
    void    stop();

    // Called by SentinelTcpServer::incomingConnection with the raw accepted fd.
    void    acceptRawConnection(qintptr handle);

    QString generateAPIKey(const QString& role = "operator");
    void    revokeAPIKey(const QString& role);

    void    setRateLimit(int rpm) { m_rateLimitPerMinute = rpm; }

    QVariantList auditLog(int max = 100) const;
    QVariantMap  statistics() const;

signals:
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onPendingConnection();
    void onSocketEncrypted();       // TLS completed, ready to read
    void onReadyRead();
    void onSocketDisconnected();

private:
    // Route registration / dispatch
    using Handler    = std::function<HttpResp(const HttpReq&)>;
    using ArgHandler = std::function<HttpResp(const QString&, const HttpReq&)>;

    struct Route {
        QString             pattern;    // exact path, e.g. "/api/v1/health"
        QString             argPrefix;  // for "/api/v1/rules/<arg>", this is "/api/v1/rules/"
        HttpReq::Method     method;
        bool                hasArg = false;
        Handler             handler;
        ArgHandler          argHandler;
    };

    void    registerRoutes();
    void    addRoute(const QString& path, HttpReq::Method method, Handler h);
    void    addArgRoute(const QString& patternWithArg, HttpReq::Method method, ArgHandler h);

    HttpResp dispatch(const HttpReq& req);

    // Auth/security helpers — signature changed from QHttpServerRequest to HttpReq
    bool    authenticate(const HttpReq& req, QString& roleOut) const;
    bool    checkRateLimit(const QString& clientIP) const;
    void    auditLog(const HttpReq& req, const QString& role) const;

    // Connection lifecycle
    void    handleNewConnection(QTcpSocket* sock);
    void    processSocketData(QTcpSocket* sock);
    bool    parseHeaders(ConnState* state);
    void    sendResponse(QTcpSocket* sock, const HttpResp& resp);

    mutable QMutex              m_mutex;
    QSslServer*                 m_sslServer         = nullptr;  // legacy, unused
    QTcpServer*                 m_tcpServer         = nullptr;  // explicit-handshake server
    QSslConfiguration           m_sslConf;                       // applied per-connection
    bool                        m_useTls            = true;     // false = plain HTTP on localhost
    bool                        m_tlsEnabled        = false;
    QList<Route>                m_routes;
    QHash<QTcpSocket*, ConnState*> m_connStates;

    FirewallEngine*             m_engine            = nullptr;
    QMap<QString,QString>       m_apiKeys;
    mutable QMap<QString,int>   m_requestCounts;
    mutable QVariantList        m_auditLog;
    QTimer*                     m_rateLimitTimer    = nullptr;
    int                         m_rateLimitPerMinute= 60;
    quint16                     m_port              = 8443;
};
