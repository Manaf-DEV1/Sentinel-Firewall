// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
//
//  v9.23-fix-pass-session-5: full rewrite.
//
//  Why this exists: Qt 6.10.2's QHttpServer didn't dispatch requests to its
//  registered route handlers even when QSslServer's pendingConnectionAvailable
//  fired and the TLS handshake completed successfully. After 4 sessions of
//  trying to fix QHttpServer's binding behaviour, we cut Qt's HTTP-server
//  framework out entirely and use QSslServer (which works perfectly) plus
//  a minimal hand-rolled HTTP/1.1 parser.
//
//  What this preserves: every existing route, the auth_guard, rate limit,
//  audit log, API-key flow. The lambdas all look almost identical to the
//  QHttpServer version — only the typedefs changed.
//
//  What this drops: WebSockets (we never used them), HTTP/2 (we never used
//  it), QFuture-based async handlers (we never used them).

#include "APIServer.h"
#include "FirewallEngine.h"
#include "RuleEngine.h"
#include "SecretStore.h"
#include "AIPentestDefense.h"
#include "InlineAnalysisBroker.h"
// Full definitions needed because APIServer CALLS methods on these (a forward
// declaration only suffices to hold a pointer, not to call through it).
#include "AIOrchestrator.h"
#include "SegmentationPolicy.h"
#include "GeoBlocker.h"
#include "ReconDetectionEngine.h"
#include "ReconAIAgent.h"
#include "CommanderAutoFix.h"
#include "SIEMConnector.h"
#include "FleetConnector.h"
#include "DeviceMonitor.h"
#include "AttackTechniqueEngine.h"
#include "DNSFirewall.h"
#include "HoneypotEngine.h"
#include "DownloadInspector.h"

#include <functional>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QCryptographicHash>
#include <QUuid>
#include <QFile>
#include <QDateTime>
#include <QSslCertificate>
#include <QSslKey>
#include <QSslConfiguration>
#include <QSslError>

// Verbose per-socket request tracing. OFF by default — it floods the log with
// hundreds of thousands of lines (and burns CPU formatting/emitting on the hot
// path for every byte read). Enable only for debugging:  SENTINEL_API_DIAG=1
// Declared here (above all member functions) so every [API/DIAG] site sees it.
static const bool g_apiDiag = qEnvironmentVariableIsSet("SENTINEL_API_DIAG");

APIServer::APIServer(FirewallEngine* engine, QObject* parent)
    : QObject(parent), m_engine(engine)
{
    m_rateLimitTimer = new QTimer(this);
    m_rateLimitTimer->setInterval(60'000);
    connect(m_rateLimitTimer, &QTimer::timeout, this, [this](){
        QMutexLocker lk(&m_mutex);
        m_requestCounts.clear();
    });
    m_rateLimitTimer->start();

    // Load existing keys from secret store
    SecretStore store;
    QString existing = store.get("api/keys");
    if (!existing.isEmpty()) {
        QStringList pairs = existing.split(',', Qt::SkipEmptyParts);
        QMutexLocker lk(&m_mutex);
        for (const QString& p : pairs) {
            int idx = p.indexOf(':');
            if (idx > 0) m_apiKeys[p.left(idx)] = p.mid(idx + 1);
        }
    }
}

APIServer::~APIServer() {
    stop();
}

void APIServer::stop() {
    if (m_sslServer) {
        m_sslServer->close();
        m_sslServer->deleteLater();
        m_sslServer = nullptr;
    }
    if (m_tcpServer) {
        m_tcpServer->close();
        m_tcpServer->deleteLater();
        m_tcpServer = nullptr;
    }
    // Clean up connection state
    for (auto* state : m_connStates) {
        if (state->sock) state->sock->deleteLater();
        delete state;
    }
    m_connStates.clear();
}

bool APIServer::start(quint16 port)
{
    registerRoutes();

    // TLS is on by default. It can be disabled (plain HTTP on localhost) by
    // setting the environment variable SENTINEL_API_PLAINTEXT=1 — useful when
    // the platform's Qt/OpenSSL combination has a broken server-side TLS
    // handshake. The API binds 127.0.0.1 only, so plain HTTP exposes nothing
    // to the network.
    {
        QByteArray plain = qgetenv("SENTINEL_API_PLAINTEXT");
        if (plain == "1" || plain.toLower() == "true") {
            m_useTls = false;
        }
    }

    // Load TLS cert/key into m_sslConf, which we apply to each accepted
    // socket ourselves (explicit handshake — see acceptRawConnection).
    m_sslConf = QSslConfiguration::defaultConfiguration();
    if (m_useTls) {
        QFile certFile("/etc/sentinel/server.crt");
        QFile keyFile("/etc/sentinel/server.key");
        if (certFile.open(QFile::ReadOnly) && keyFile.open(QFile::ReadOnly)) {
            QSslCertificate cert(&certFile, QSsl::Pem);

            // Robust key loading: try RSA (traditional AND PKCS#8), then EC,
            // then DSA. OpenSSL 3.x's `openssl req` writes PKCS#8
            // ("BEGIN PRIVATE KEY"); older tooling writes traditional
            // ("BEGIN RSA PRIVATE KEY"). We must handle both or the handshake
            // silently stalls with a cert but no usable key.
            QByteArray keyData = keyFile.readAll();
            keyFile.close();
            QSslKey key(keyData, QSsl::Rsa, QSsl::Pem, QSsl::PrivateKey);
            if (key.isNull()) key = QSslKey(keyData, QSsl::Ec,  QSsl::Pem, QSsl::PrivateKey);
            if (key.isNull()) key = QSslKey(keyData, QSsl::Dsa, QSsl::Pem, QSsl::PrivateKey);

            if (cert.isNull()) {
                emit logMessage("ERROR", "[API] TLS certificate failed to parse — refusing to start");
                return false;
            }
            if (key.isNull()) {
                emit logMessage("ERROR", "[API] TLS private key failed to parse in any known format (RSA/EC/DSA, PEM) — refusing to start");
                return false;
            }

            m_sslConf.setLocalCertificate(cert);
            m_sslConf.setPrivateKey(key);
            m_sslConf.setPeerVerifyMode(QSslSocket::VerifyNone);
            m_tlsEnabled = true;
            emit logMessage("INFO", "[API] TLS certificate + private key loaded for HTTPS API");
        } else {
            emit logMessage("ERROR", "[API] No TLS cert/key at /etc/sentinel/server.{crt,key} — refusing to start. Run install.sh.");
            return false;
        }
    } else {
        emit logMessage("WARN", "[API] PLAINTEXT MODE — TLS disabled (SENTINEL_API_PLAINTEXT). API serves plain HTTP on 127.0.0.1.");
    }

    if (m_useTls && !m_tlsEnabled) {
        emit logMessage("ERROR", "[API] TLS not available — refusing to start without HTTPS. Run install.sh to generate certs.");
        return false;
    }

    // Explicit-handshake model: a plain QTcpServer accepts connections. In TLS
    // mode we wrap each in a QSslSocket ourselves and drive
    // startServerEncryption() — portable across Qt versions and fully logged,
    // unlike QSslServer whose internal handshake is opaque and (on some
    // Qt 6.10 builds) silently stalls without firing any error signal. In
    // plaintext mode we use the accepted socket directly.
    m_tcpServer = new SentinelTcpServer(this, this);

    if (!m_tcpServer->listen(QHostAddress::LocalHost, port)) {
        emit logMessage("ERROR", QString("[API] Failed to bind port %1: %2")
                        .arg(port).arg(m_tcpServer->errorString()));
        m_tcpServer->deleteLater();
        m_tcpServer = nullptr;
        return false;
    }

    m_port = port;
    emit logMessage("INFO", QString("[API] Server listening on 127.0.0.1:%1 (%2+Auth)")
                    .arg(port).arg(m_useTls ? "HTTPS" : "HTTP/plaintext"));

    // Bootstrap: if no API keys exist in the secret store (first run or
    // wiped state), generate one for the "admin" role and write it to
    // /etc/sentinel/initial-api-key.txt with mode 0600. Without this, all
    // auth-guarded endpoints would refuse every request because m_apiKeys
    // is empty.
    {
        QMutexLocker lk(&m_mutex);
        bool noKeys = m_apiKeys.isEmpty();
        lk.unlock();
        if (noKeys) {
            QString rawKey = generateAPIKey("admin");
            QString outPath = "/etc/sentinel/initial-api-key.txt";
            QFile out(outPath);
            if (out.open(QFile::WriteOnly | QFile::Truncate)) {
                out.write("# SentinelFirewall initial admin API key\n");
                out.write("# Generated: ");
                out.write(QDateTime::currentDateTime().toString(Qt::ISODate).toUtf8());
                out.write("\n");
                out.write("# Use this with: -H \"Authorization: Bearer <KEY>\"\n");
                out.write("# DELETE THIS FILE after copying the key.\n\n");
                out.write(rawKey.toUtf8());
                out.write("\n");
                out.close();
                QFile::setPermissions(outPath,
                    QFile::ReadOwner | QFile::WriteOwner);  // 0600
                emit logMessage("INFO", QString("[API] BOOTSTRAP: generated admin API key, saved to %1 (chmod 0600)").arg(outPath));
            } else {
                emit logMessage("WARN", QString("[API] BOOTSTRAP: generated admin API key but couldn't write to %1: %2")
                                        .arg(outPath).arg(out.errorString()));
                emit logMessage("INFO", QString("[API] BOOTSTRAP: key (copy this NOW): %1").arg(rawKey));
            }
        }
    }

    return true;
}

// Legacy QSslServer path — no longer used (kept to satisfy the moc/vtable
// if anything still references it). The explicit-handshake path below is live.
void APIServer::onPendingConnection()
{
    // Intentionally empty — legacy QSslServer path, replaced by acceptRawConnection.
}

// SentinelTcpServer hands us the raw accepted fd here, on the server's thread.
void SentinelTcpServer::incomingConnection(qintptr handle)
{
    if (m_owner) m_owner->acceptRawConnection(handle);
}

// Wrap the RAW accepted fd in exactly one socket. No intermediate QTcpSocket,
// no setSocketDescriptor(-1) detach — so no orphaned QSocketNotifier (which
// was the "Invalid socket" bug that broke the TLS handshake).
void APIServer::acceptRawConnection(qintptr handle)
{
    if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] acceptRawConnection: fd=%1 tls=%2")
                    .arg(qint64(handle)).arg(m_useTls ? "yes" : "no"));
    // ── Plaintext mode (localhost only) ──────────────────────────────────
    if (!m_useTls) {
        QTcpSocket* tcp = new QTcpSocket(this);
        if (!tcp->setSocketDescriptor(handle)) {
            emit logMessage("ERROR", "[API] setSocketDescriptor (plain) failed — dropping connection");
            tcp->deleteLater();
            return;
        }
        auto* state = new ConnState{tcp, {}, false, 0, {}};
        m_connStates.insert(tcp, state);
        connect(tcp, &QTcpSocket::readyRead,    this, &APIServer::onReadyRead);
        connect(tcp, &QTcpSocket::disconnected, this, &APIServer::onSocketDisconnected);
        if (tcp->bytesAvailable() > 0) processSocketData(tcp);
        return;
    }

    // ── TLS mode: wrap the fd directly in a QSslSocket and drive the
    //    server-side handshake explicitly (every step logged). ────────────
    QSslSocket* sock = new QSslSocket(this);

    // Attach the raw fd FIRST, while the socket has no half-applied SSL state,
    // and put it in ConnectedState so the handshake can be driven immediately.
    if (!sock->setSocketDescriptor(handle, QAbstractSocket::ConnectedState)) {
        emit logMessage("ERROR", "[API/SSL] setSocketDescriptor failed — dropping connection");
        sock->deleteLater();
        return;
    }

    // Apply the COMPLETE server SSL configuration in one shot. m_sslConf already
    // carries the local certificate + private key (loaded at startup). We must
    // NOT also call setLocalCertificate()/setPrivateKey() separately afterward —
    // doing so after setSslConfiguration() can leave the socket's effective
    // configuration inconsistent on Qt6, which makes startServerEncryption()
    // stall the handshake (server never sends ServerHello → client times out).
    // That was the bug: the handshake died at ClientHello with no log output.
    sock->setSslConfiguration(m_sslConf);
    sock->setPeerVerifyMode(QSslSocket::VerifyNone);

    // Handshake-complete: now safe to read the HTTP request.
    connect(sock, &QSslSocket::encrypted, this, &APIServer::onSocketEncrypted);

    // Log (don't stall on) SSL errors — self-signed cert, proceed anyway.
    connect(sock, QOverload<const QList<QSslError>&>::of(&QSslSocket::sslErrors),
            this, [this, sock](const QList<QSslError>& errs) {
        for (const QSslError& e : errs)
            emit logMessage("WARN", QString("[API/SSL] %1").arg(e.errorString()));
        sock->ignoreSslErrors();
    });
    connect(sock, &QSslSocket::disconnected, this, &APIServer::onSocketDisconnected);
    connect(sock, &QAbstractSocket::errorOccurred, this,
            [this](QAbstractSocket::SocketError err) {
        // A client (or a health check / load-balancer probe) hanging up is normal —
        // RemoteHostClosed / SocketTimeout are not faults, so don't log them as WARN.
        if (err == QAbstractSocket::RemoteHostClosedError ||
            err == QAbstractSocket::SocketTimeoutError) return;
        emit logMessage("WARN", QString("[API/SSL] socket error: %1").arg(int(err)));
    });

    sock->startServerEncryption();
}

// Explicit-handshake step 2: TLS handshake completed. Register the socket
// and begin reading. If data is already buffered, process it immediately.
void APIServer::onSocketEncrypted()
{
    QSslSocket* sock = qobject_cast<QSslSocket*>(sender());
    if (!sock) return;

    auto* state = new ConnState{sock, {}, false, 0, {}};
    m_connStates.insert(sock, state);
    connect(sock, &QSslSocket::readyRead, this, &APIServer::onReadyRead);

    if (sock->bytesAvailable() > 0) {
        processSocketData(sock);
    }
}

void APIServer::onReadyRead()
{
    QTcpSocket* sock = qobject_cast<QTcpSocket*>(sender());
    if (!sock) return;
    processSocketData(sock);
}

// Shared parse-and-dispatch logic, callable from either readyRead OR from
// onPendingConnection (when data is already buffered at handshake time).
void APIServer::processSocketData(QTcpSocket* sock)
{
    auto it = m_connStates.find(sock);
    if (it == m_connStates.end()) return;
    ConnState* state = it.value();

    QByteArray newData = sock->readAll();
    if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] processSocketData: read %1 bytes, buffer now %2 bytes, headersParsed=%3")
        .arg(newData.size()).arg(state->buffer.size() + newData.size()).arg(state->headersParsed ? "yes" : "no"));
    state->buffer += newData;

    // 1. Parse headers if not yet done.
    if (!state->headersParsed) {
        if (!parseHeaders(state)) {
            if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] parseHeaders returned false, buffer=%1").arg(state->buffer.size()));
            // Not enough data yet OR malformed — keep waiting unless very large
            if (state->buffer.size() > 64 * 1024) {
                sendResponse(sock, HttpResp(R"({"error":"headers too large"})", "application/json",
                                            HttpResp::StatusCode::BadRequest));
                sock->disconnectFromHost();
            }
            return;
        }
        if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] headers parsed: method=%1 path=%2 contentLength=%3 remaining=%4")
            .arg(int(state->req.m_method)).arg(state->req.m_url.path()).arg(state->contentLength).arg(state->buffer.size()));
    }

    // DoS GUARD: Content-Length is attacker-controlled. Without a ceiling, a single
    // connection advertising a huge length (e.g. 8000000000) — or a lying header
    // plus a slow byte drip — grows state->buffer toward gigabytes and OOM-kills
    // the entire firewall process (all engines live here). Reject oversize/garbage
    // BEFORE buffering the body. toLongLong() yields 0 on garbage and accepts
    // negatives, so guard both. 64 MB comfortably covers agent file submissions.
    static const qint64 kMaxBody = 64LL * 1024 * 1024;
    if (state->headersParsed && (state->contentLength < 0 || state->contentLength > kMaxBody)) {
        sendResponse(sock, HttpResp(R"({"error":"request body too large"})", "application/json",
                                    HttpResp::StatusCode::BadRequest));
        sock->disconnectFromHost();
        return;
    }

    // 2. Wait for full body (per Content-Length)
    if (state->buffer.size() < state->contentLength) {
        if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] waiting for body: have %1 / need %2").arg(state->buffer.size()).arg(state->contentLength));
        return;  // still receiving
    }

    // Body complete — dispatch
    state->req.m_body = state->buffer.left(state->contentLength);
    state->req.m_remote = sock->peerAddress();
    if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] dispatching path=%1 method=%2").arg(state->req.m_url.path()).arg(int(state->req.m_method)));
    HttpResp resp = dispatch(state->req);
    if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] dispatch returned status=%1 bodyLen=%2").arg(int(resp.m_status)).arg(resp.m_body.size()));
    sendResponse(sock, resp);
    if (g_apiDiag) emit logMessage("INFO", QString("[API/DIAG] response sent, disconnecting"));

    // disconnectFromHost() per Qt docs: "If there is pending data waiting to
    // be written, QAbstractSocket will enter ClosingState and wait until all
    // data has been written. Eventually, it will enter UnconnectedState and
    // emit the disconnected() signal." So it already waits for the buffer
    // to drain. No need to manually watch bytesWritten/encryptedBytesWritten.
    //
    // Disable readyRead BEFORE disconnect to prevent stray callbacks on the
    // socket while it's closing. Stops the connection-state leak where
    // sockets pile up in CLOSE_WAIT.
    QObject::disconnect(sock, &QSslSocket::readyRead, this, nullptr);
    sock->disconnectFromHost();
}

// Parses the request line + headers from state->buffer. Returns true if we
// have a complete header section, false if we need more bytes. On success,
// state->req is populated, state->headersParsed=true, state->contentLength
// is set, and state->buffer is reduced to just the body bytes received so far.
bool APIServer::parseHeaders(ConnState* state)
{
    int sep = state->buffer.indexOf("\r\n\r\n");
    if (sep < 0) return false;

    QByteArray head = state->buffer.left(sep);
    state->buffer = state->buffer.mid(sep + 4);

    // Split into lines
    QList<QByteArray> lines = head.split('\n');
    if (lines.isEmpty()) return false;

    // Request line: "METHOD /path HTTP/1.1"
    QByteArray reqLine = lines[0];
    if (reqLine.endsWith('\r')) reqLine.chop(1);
    QList<QByteArray> parts = reqLine.split(' ');
    if (parts.size() < 3) return false;

    QByteArray method = parts[0].toUpper();
    if      (method == "GET")     state->req.m_method = HttpReq::Method::Get;
    else if (method == "POST")    state->req.m_method = HttpReq::Method::Post;
    else if (method == "PUT")     state->req.m_method = HttpReq::Method::Put;
    else if (method == "DELETE")  state->req.m_method = HttpReq::Method::Delete;
    else if (method == "PATCH")   state->req.m_method = HttpReq::Method::Patch;
    else if (method == "HEAD")    state->req.m_method = HttpReq::Method::Head;
    else if (method == "OPTIONS") state->req.m_method = HttpReq::Method::Options;
    else                           state->req.m_method = HttpReq::Method::Unknown;

    state->req.m_url = QUrl(QString::fromUtf8(parts[1]));

    // Headers
    for (int i = 1; i < lines.size(); ++i) {
        QByteArray line = lines[i];
        if (line.endsWith('\r')) line.chop(1);
        if (line.isEmpty()) continue;
        int colon = line.indexOf(':');
        if (colon <= 0) continue;
        QString name  = QString::fromUtf8(line.left(colon)).trimmed().toLower();
        QString value = QString::fromUtf8(line.mid(colon + 1)).trimmed();
        state->req.m_headers.insert(name, value);
    }

    state->contentLength = state->req.m_headers.value("content-length").toLongLong();
    state->headersParsed = true;
    return true;
}

void APIServer::sendResponse(QTcpSocket* sock, const HttpResp& resp)
{
    int statusCode = (int)resp.m_status;
    QByteArray statusText;
    switch (resp.m_status) {
        case HttpResp::StatusCode::Ok:                  statusText = "OK"; break;
        case HttpResp::StatusCode::BadRequest:          statusText = "Bad Request"; break;
        case HttpResp::StatusCode::Unauthorized:        statusText = "Unauthorized"; break;
        case HttpResp::StatusCode::Forbidden:           statusText = "Forbidden"; break;
        case HttpResp::StatusCode::NotFound:            statusText = "Not Found"; break;
        case HttpResp::StatusCode::MethodNotAllowed:    statusText = "Method Not Allowed"; break;
        case HttpResp::StatusCode::TooManyRequests:     statusText = "Too Many Requests"; break;
        case HttpResp::StatusCode::InternalServerError: statusText = "Internal Server Error"; break;
        default:                                         statusText = "Unknown"; break;
    }

    QByteArray out;
    out.reserve(resp.m_body.size() + 256);
    out += "HTTP/1.1 " + QByteArray::number(statusCode) + " " + statusText + "\r\n";
    out += "Content-Type: " + resp.m_contentType + "\r\n";
    out += "Content-Length: " + QByteArray::number(resp.m_body.size()) + "\r\n";
    out += "Connection: close\r\n";
    out += "Server: SentinelFirewall/4.0\r\n";
    out += "\r\n";
    out += resp.m_body;
    sock->write(out);
    sock->flush();
    // DO NOT call waitForBytesWritten() here — that blocks the event loop
    // (which is the same thread that performs TLS encryption), causing
    // self-deadlock. The disconnect-after-flush is handled async via
    // QObject::connect on bytesWritten + disconnectFromHost in the caller.
}

void APIServer::onSocketDisconnected()
{
    QTcpSocket* sock = qobject_cast<QTcpSocket*>(sender());
    if (!sock) return;
    auto it = m_connStates.find(sock);
    if (it != m_connStates.end()) {
        delete it.value();
        m_connStates.erase(it);
    }
    sock->deleteLater();
}

// =====================================================================
// Route registration
// =====================================================================

void APIServer::addRoute(const QString& path, HttpReq::Method method, Handler h)
{
    Route r;
    r.pattern = path;
    r.method  = method;
    r.hasArg  = false;
    r.handler = std::move(h);
    m_routes.append(r);
}

void APIServer::addArgRoute(const QString& patternWithArg, HttpReq::Method method, ArgHandler h)
{
    // patternWithArg looks like "/api/v1/rules/<arg>" — drop the literal "<arg>"
    // and treat everything before it as the prefix the URL must start with.
    Route r;
    int marker = patternWithArg.indexOf("<arg>");
    if (marker < 0) {
        // Caller bug — fall back to exact route, won't match anything useful.
        r.pattern = patternWithArg;
        r.hasArg  = false;
    } else {
        r.argPrefix = patternWithArg.left(marker);
        r.hasArg    = true;
    }
    r.method     = method;
    r.argHandler = std::move(h);
    m_routes.append(r);
}

HttpResp APIServer::dispatch(const HttpReq& req)
{
    QString path = req.url().path();

    for (const Route& r : m_routes) {
        if (r.method != req.method()) continue;

        if (!r.hasArg) {
            if (r.pattern == path) {
                return r.handler(req);
            }
        } else {
            // Match prefix + extract the trailing arg
            if (path.startsWith(r.argPrefix)) {
                QString arg = path.mid(r.argPrefix.length());
                // Arg must not be empty and not contain a slash (single path segment)
                if (!arg.isEmpty() && !arg.contains('/')) {
                    return r.argHandler(arg, req);
                }
            }
        }
    }

    // No route matched
    QJsonObject err{
        {"error", "Not Found"},
        {"path",  path},
    };
    return HttpResp(QJsonDocument(err).toJson(), "application/json",
                     HttpResp::StatusCode::NotFound);
}

// =====================================================================
// Auth + rate limit + audit
// =====================================================================

bool APIServer::authenticate(const HttpReq& req, QString& roleOut) const
{
    QString auth = req.value("Authorization");
    if (!auth.startsWith("Bearer ")) return false;
    QString token  = auth.mid(7).trimmed();
    QString hashed = QCryptographicHash::hash(token.toUtf8(), QCryptographicHash::Sha256).toHex();

    // Constant-time comparison of the token hash against stored key hashes.
    // A plain `==` can leak, via timing, how many leading bytes matched. We
    // compare against every stored hash with a fixed-time XOR-accumulate and
    // never early-exit, so comparison time doesn't depend on the secret.
    auto constantTimeEqual = [](const QByteArray& a, const QByteArray& b) -> bool {
        if (a.size() != b.size()) return false;
        unsigned char diff = 0;
        for (int i = 0; i < a.size(); ++i)
            diff |= (unsigned char)(a[i] ^ b[i]);
        return diff == 0;
    };

    QMutexLocker lk(&m_mutex);
    const QByteArray hashedBytes = hashed.toUtf8();
    bool matched = false;
    QString matchedRole;
    for (auto it = m_apiKeys.constBegin(); it != m_apiKeys.constEnd(); ++it) {
        // Evaluate every entry (no early break) so timing is independent of
        // which key matched or how far the comparison got.
        if (constantTimeEqual(hashedBytes, it.value().toUtf8())) {
            matched = true;
            matchedRole = it.key();
        }
    }
    if (matched) { roleOut = matchedRole; return true; }
    return false;
}

bool APIServer::checkRateLimit(const QString& clientIP) const
{
    // Loopback is exempt. The API binds 127.0.0.1 only, and the local GUI polls
    // ~9 endpoints every few seconds (health/status/inline/rules/vulns/ai/
    // engines/downloads/...). At 60 req/min that tripped the limiter within one
    // refresh cycle, so most GUI panels came back HTTP 429 and looked broken or
    // "unchanged". Rate-limiting our own loopback control plane protects nothing
    // (there's no remote attacker on 127.0.0.1), so we skip it entirely.
    if (clientIP == "127.0.0.1" || clientIP == "::1" ||
        clientIP == "::ffff:127.0.0.1" || clientIP.startsWith("127."))
        return true;

    QMutexLocker lk(&m_mutex);
    int count = m_requestCounts.value(clientIP, 0) + 1;
    const_cast<APIServer*>(this)->m_requestCounts[clientIP] = count;
    return count <= m_rateLimitPerMinute;
}

void APIServer::auditLog(const HttpReq& req, const QString& role) const
{
    QString methodName;
    switch (req.method()) {
        case HttpReq::Method::Get:    methodName = "GET"; break;
        case HttpReq::Method::Post:   methodName = "POST"; break;
        case HttpReq::Method::Put:    methodName = "PUT"; break;
        case HttpReq::Method::Delete: methodName = "DELETE"; break;
        case HttpReq::Method::Patch:  methodName = "PATCH"; break;
        default:                       methodName = "?"; break;
    }
    QMutexLocker lk(&m_mutex);
    m_auditLog.prepend(QVariantMap{
        {"timestamp", QDateTime::currentDateTime().toString(Qt::ISODate)},
        {"method",    methodName},
        {"path",      req.url().path()},
        {"client_ip", req.remoteAddress().toString()},
        {"role",      role},
    });
    while (m_auditLog.size() > 5000) m_auditLog.removeLast();
}

// =====================================================================
// Routes — preserved nearly verbatim from the QHttpServer version.
// Only typedefs changed (Req=HttpReq, Res=HttpResp) and the registration
// call (addRoute / addArgRoute) replaces m_server.route.
// =====================================================================

void APIServer::registerRoutes()
{
    using Req = HttpReq;
    using Res = HttpResp;

    auto auth_guard = [this](const Req& req, std::function<Res(const Req&, const QString&)> handler) -> Res {
        QString clientIP = req.remoteAddress().toString();
        if (!checkRateLimit(clientIP))
            return Res(QJsonDocument(QJsonObject{{"error","Rate limit exceeded"}}).toJson(), "application/json", Res::StatusCode::TooManyRequests);
        QString role;
        if (!authenticate(req, role))
            return Res(QJsonDocument(QJsonObject{{"error","Unauthorized"}}).toJson(), "application/json", Res::StatusCode::Unauthorized);
        auditLog(req, role);
        if (m_engine && m_engine->aiPentestDefense()) {
            QString ua  = req.value("User-Agent");
            QString ja4 = req.value("X-JA4");
            QVariantMap headers;
            headers["User-Agent"] = ua;
            headers["X-JA4"]      = ja4;
            headers["Authorization-Present"] = !req.value("Authorization").isEmpty();
            headers["Content-Type"] = req.value("Content-Type");
            QString path = req.url().path();
            QByteArray body = req.body();
            QString payload = QString::fromUtf8(body.left(2048));
            m_engine->aiPentestDefense()->recordRequest(clientIP, ja4, ua, path, payload, headers);
            if (!payload.isEmpty()) {
                m_engine->aiPentestDefense()->recordPromptInjectionAttempt(clientIP, payload, path);
                m_engine->aiPentestDefense()->recordModelExtractionAttempt(clientIP, payload);
            }
        }
        return handler(req, role);
    };

    addRoute("/api/v1/health", Req::Method::Get, [](const Req&) {
        return Res(QJsonDocument(QJsonObject{
            {"status","healthy"},
            {"version","4.0"},
            {"timestamp",QDateTime::currentDateTime().toString(Qt::ISODate)}
        }).toJson(), "application/json");
    });

    addRoute("/api/v1/status", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonObject s;
            if (m_engine) {
                auto stats = m_engine->statistics();
                s = QJsonObject::fromVariantMap(stats);
            }
            s["api_version"] = "4.0";
            s["timestamp"]   = QDateTime::currentDateTime().toString(Qt::ISODate);
            return Res(QJsonDocument(s).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/rules", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& r : m_engine->getRules())
                    arr.append(QJsonObject::fromVariantMap(r.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/rules", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            if (!doc.isObject())
                return Res(QJsonDocument(QJsonObject{{"error","Bad JSON"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            if (m_engine) m_engine->addRule(doc.object().toVariantMap());
            return Res(QJsonDocument(QJsonObject{{"status","ok"}}).toJson(), "application/json");
        });
    });

    addArgRoute("/api/v1/rules/<arg>", Req::Method::Delete, [this, auth_guard](const QString& ruleId, const Req& req) {
        return auth_guard(req, [this, ruleId](const Req&, const QString& role) {
            if (role == "readonly" || role == "operator")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (m_engine) m_engine->removeRule(ruleId);
            return Res(QJsonDocument(QJsonObject{{"status","deleted"},{"id",ruleId}}).toJson(), "application/json");
        });
    });

    // ── Engine control: list engines + their on/off state ──
    addRoute("/api/v1/engines", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& e : m_engine->engineStates())
                    arr.append(QJsonObject::fromVariantMap(e.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    // ── Engine control: enable/disable an engine ──
    // Body: {"name":"BeaconDetector","enabled":false}
    addRoute("/api/v1/engines", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            if (!doc.isObject() || !doc.object().contains("name"))
                return Res(QJsonDocument(QJsonObject{{"error","Bad JSON — need {name, enabled}"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            const QString name = doc.object().value("name").toString();
            const bool enabled = doc.object().value("enabled").toBool(true);
            bool ok = m_engine && m_engine->setEngineEnabled(name, enabled);
            if (!ok)
                return Res(QJsonDocument(QJsonObject{
                    {"error","Unknown or non-controllable engine"},{"name",name}}).toJson(),
                    "application/json", Res::StatusCode::BadRequest);
            return Res(QJsonDocument(QJsonObject{
                {"status","ok"},{"name",name},{"enabled",enabled}}).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/block-ip", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res("application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            QString ip     = doc["ip"].toString();
            QString reason = doc["reason"].toString("Manual block via API");
            if (!ip.isEmpty() && m_engine) m_engine->blockIP(ip, reason);
            return Res(QJsonDocument(QJsonObject{{"status","blocked"},{"ip",ip}}).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/scan-devices", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res("application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            QString cidr = doc["cidr"].toString();
            bool deepScan = doc["deep_scan"].toBool(false);
            if (!cidr.isEmpty() && m_engine) m_engine->triggerDeviceScan(cidr, deepScan);
            return Res(QJsonDocument(QJsonObject{
                {"status","scan_started"},{"cidr",cidr},{"deep",deepScan}
            }).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/device-scan-results", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& r : m_engine->getDeviceScanResults())
                    arr.append(QJsonObject::fromVariantMap(r.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/ai/status", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonObject ai;
            if (m_engine) {
                auto stats = m_engine->getAIStatus();
                ai = QJsonObject::fromVariantMap(stats);
            }
            return Res(QJsonDocument(ai).toJson(), "application/json");
        });
    });

    // ── Claude/Anthropic API key — masked status (NEVER returns the full key) ──
    addRoute("/api/v1/ai/key", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonObject o;
            if (m_engine) o = QJsonObject::fromVariantMap(m_engine->aiKeyStatus());
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // ── Set/clear the Claude key from the GUI (loopback-only API, admin role) ──
    // Body: {"api_key":"sk-ant-…","persist":true}. Empty api_key clears it.
    addRoute("/api/v1/ai/key", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            const QJsonObject body = QJsonDocument::fromJson(req.body()).object();
            const QString key     = body.value("api_key").toString();
            const bool    persist = body.value("persist").toBool(true);
            QString err;
            if (m_engine && m_engine->setAnthropicKeyRuntime(key, persist, err)) {
                QJsonObject o = QJsonObject::fromVariantMap(m_engine->aiKeyStatus());
                o["status"] = "ok";
                return Res(QJsonDocument(o).toJson(), "application/json");
            }
            return Res(QJsonDocument(QJsonObject{
                           {"error", err.isEmpty() ? QStringLiteral("failed") : err}}).toJson(),
                       "application/json", Res::StatusCode::BadRequest);
        });
    });

    // ── Network segmentation: the segment map + allow-matrix ──
    addRoute("/api/v1/segmentation", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonObject out;
            if (m_engine && m_engine->segmentation()) {
                QJsonArray segs, matrix;
                for (const QVariant& v : m_engine->segmentation()->segmentsAsVariant())
                    segs.append(QJsonObject::fromVariantMap(v.toMap()));
                for (const QVariant& v : m_engine->segmentation()->matrixAsVariant())
                    matrix.append(QJsonObject::fromVariantMap(v.toMap()));
                out["segments"] = segs;
                out["matrix"]   = matrix;
            }
            return Res(QJsonDocument(out).toJson(), "application/json");
        });
    });

    // ── Segmentation decision: may srcIp reach dstIp? ──
    // Body: {"src":"10.30.0.5","dst":"10.10.0.9"} → ALLOW/DENY + reason.
    // This is the real policy decision the inline data-path will call once the
    // firewall is deployed as the inter-segment gateway.
    addRoute("/api/v1/segmentation/evaluate", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString&) {
            QJsonObject o = QJsonDocument::fromJson(req.body()).object();
            const QString src = o.value("src").toString();
            const QString dst = o.value("dst").toString();
            if (src.isEmpty() || dst.isEmpty() || !m_engine || !m_engine->segmentation())
                return Res(QJsonDocument(QJsonObject{{"error","need {src, dst}"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            auto r = m_engine->segmentation()->evaluate(src, dst);
            return Res(QJsonDocument(QJsonObject::fromVariantMap(r.toVariantMap())).toJson(),
                       "application/json");
        });
    });

    // ── AI agent org chart: the privilege ladder (who can do what) ──
    addRoute("/api/v1/ai/agents", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine && m_engine->ai()) {
                for (const QVariant& v : m_engine->ai()->agentPrivilegeTable())
                    arr.append(QJsonObject::fromVariantMap(v.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    // ── AI action audit log: what the orchestrator actually did/attempted ──
    addRoute("/api/v1/ai/actions", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine && m_engine->ai()) {
                for (const QVariant& v : m_engine->ai()->recentActions(200))
                    arr.append(QJsonObject::fromVariantMap(v.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    // ── AI kill switch: enable/disable all autonomous AI ACTIONS ──
    // Body: {"enabled": false}. Analysis continues regardless; this only gates
    // state-changing actions (block/isolate/patch). Operator role or above.
    addRoute("/api/v1/ai/actions/enabled", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            const bool enabled = doc.object().value("enabled").toBool(true);
            if (m_engine && m_engine->ai())
                m_engine->ai()->setAutonomousActionsEnabled(enabled);
            return Res(QJsonDocument(QJsonObject{
                {"status","ok"},{"autonomous_actions_enabled",enabled}}).toJson(),
                "application/json");
        });
    });


    addRoute("/api/v1/vulnerabilities", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& v : m_engine->getCriticalVulnerabilities())
                    arr.append(QJsonObject::fromVariantMap(v.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    // POST /api/v1/vulnerabilities/remediate → CommanderAutoFix runs a "fix all +
    // harden" pass: deterministic CIS hardening, CVE-mitigation review, and (if a
    // Claude key is set) an AI-tailored, safety-vetted hardening plan. Admin only.
    addRoute("/api/v1/vulnerabilities/remediate", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            CommanderAutoFix* cf = m_engine ? m_engine->commanderAutoFix() : nullptr;
            if (!cf)
                return Res(QJsonDocument(QJsonObject{{"error","CommanderAutoFix not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            // Run on the agent's own thread (it uses QProcess + QNetworkAccessManager).
            QMetaObject::invokeMethod(cf, "remediateAndHarden", Qt::QueuedConnection);
            QJsonObject o{{"status","started"},
                          {"note","Hardening + CVE remediation dispatched. Watch the log / AI tab; "
                                  "GET this endpoint's report via /api/v1/vulnerabilities."}};
            o["last_report"] = QJsonObject::fromVariantMap(cf->remediationReport());
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // GET /api/v1/vulnerabilities/auto-apply → read whether the autonomous Commander
    // loop may APPLY fixes unattended (default OFF = propose-only).
    addRoute("/api/v1/vulnerabilities/auto-apply", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            CommanderAutoFix* cf = m_engine ? m_engine->commanderAutoFix() : nullptr;
            const bool on = cf && cf->autoApplyEnabled();
            return Res(QJsonDocument(QJsonObject{{"auto_apply", on}}).toJson(), "application/json");
        });
    });

    // POST /api/v1/vulnerabilities/auto-apply {"enabled":true|false} → opt in/out of
    // unattended auto-apply. Admin only. Default stays propose-only across restarts
    // unless SENTINEL_AUTOFIX_APPLY=1 is set.
    addRoute("/api/v1/vulnerabilities/auto-apply", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& r, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            CommanderAutoFix* cf = m_engine ? m_engine->commanderAutoFix() : nullptr;
            if (!cf)
                return Res(QJsonDocument(QJsonObject{{"error","CommanderAutoFix not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const bool enabled = QJsonDocument::fromJson(r.body()).object().value("enabled").toBool(false);
            QMetaObject::invokeMethod(cf, "setAutoApplyEnabled", Qt::QueuedConnection, Q_ARG(bool, enabled));
            return Res(QJsonDocument(QJsonObject{{"status","ok"},{"auto_apply", enabled}}).toJson(), "application/json");
        });
    });

    // ── Central-managed fleet (enrollment/heartbeat status + runtime config) ──
    // GET → connector status (enrolled?, manager, heartbeats, last contact).
    addRoute("/api/v1/fleet", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            FleetConnector* f = m_engine ? m_engine->fleetConnector() : nullptr;
            if (!f) return Res(QJsonDocument(QJsonObject{{"error","Fleet connector not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            QVariantMap m = f->statistics();
            m["apply_enabled"] = m_engine->fleetApplyEnabled();   // remote-policy apply gate (default off)
            m["last_policy"]   = m_engine->lastFleetPolicy();     // last apply outcome (audited)
            return Res(QJsonDocument(QJsonObject::fromVariantMap(m)).toJson(), "application/json");
        });
    });

    // POST /api/v1/fleet/apply {"enabled":bool} → opt in/out of remote-policy apply
    // (tighten-only; default OFF). Admin only.
    addRoute("/api/v1/fleet/apply", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& r, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine)
                return Res(QJsonDocument(QJsonObject{{"error","engine unavailable"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const bool en = QJsonDocument::fromJson(r.body()).object().value("enabled").toBool(false);
            m_engine->setFleetApplyEnabled(en);
            return Res(QJsonDocument(QJsonObject{{"status","ok"},{"apply_enabled",en}}).toJson(), "application/json");
        });
    });

    // POST /api/v1/fleet/config {manager_url, token, verify_tls} → enroll/re-enroll.
    addRoute("/api/v1/fleet/config", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& r, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            FleetConnector* f = m_engine ? m_engine->fleetConnector() : nullptr;
            if (!f) return Res(QJsonDocument(QJsonObject{{"error","Fleet connector not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            const QJsonObject b = QJsonDocument::fromJson(r.body()).object();
            const QString url   = b.value("manager_url").toString().trimmed();
            const QString token = b.value("token").toString();
            const bool verify   = b.value("verify_tls").toBool(true);
            // configure() touches the connector's timer/NAM — run it on its own thread.
            QMetaObject::invokeMethod(f, "configure", Qt::QueuedConnection,
                                      Q_ARG(QString, url), Q_ARG(QString, token), Q_ARG(bool, verify));
            return Res(QJsonDocument(QJsonObject{{"status","ok"}}).toJson(), "application/json");
        });
    });

    // ── SIEM forwarding config (surfaced in the GUI "SIEM" tab) ──────────────
    // GET → stats + configured targets (no secrets) + supported protocols.
    addRoute("/api/v1/siem", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            SIEMConnector* s = m_engine ? m_engine->siemConnector() : nullptr;
            if (!s) return Res(QJsonDocument(QJsonObject{{"error","SIEM not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            QJsonObject o;
            o["stats"]     = QJsonObject::fromVariantMap(s->statistics());
            o["targets"]   = QJsonArray::fromVariantList(s->targetsInfo());
            o["protocols"] = QJsonArray{ "syslog_udp","syslog_tls","elasticsearch","splunk_hec","webhook_json" };
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // POST /api/v1/siem/targets {name,protocol,host,port,api_key,index,enabled,tls_verify} → add/upsert.
    addRoute("/api/v1/siem/targets", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& r, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            SIEMConnector* s = m_engine ? m_engine->siemConnector() : nullptr;
            if (!s) return Res(QJsonDocument(QJsonObject{{"error","SIEM not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            const QVariantMap m = QJsonDocument::fromJson(r.body()).object().toVariantMap();
            QString err;
            if (!s->addTargetFromMap(m, &err))
                return Res(QJsonDocument(QJsonObject{{"error", err}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            return Res(QJsonDocument(QJsonObject{{"status","ok"}}).toJson(), "application/json");
        });
    });

    // POST /api/v1/siem/targets/remove {"name":"..."} → remove a target.
    addRoute("/api/v1/siem/targets/remove", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& r, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            SIEMConnector* s = m_engine ? m_engine->siemConnector() : nullptr;
            if (!s) return Res(QJsonDocument(QJsonObject{{"error","SIEM not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            const QString name = QJsonDocument::fromJson(r.body()).object().value("name").toString();
            const bool ok = s->removeTargetPersist(name);
            return Res(QJsonDocument(QJsonObject{{"status", ok ? "removed" : "not_found"}}).toJson(),
                       "application/json");
        });
    });

    // POST /api/v1/siem/test → push a synthetic alert through to all targets.
    addRoute("/api/v1/siem/test", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            SIEMConnector* s = m_engine ? m_engine->siemConnector() : nullptr;
            if (!s) return Res(QJsonDocument(QJsonObject{{"error","SIEM not available"}}).toJson(),
                               "application/json", Res::StatusCode::InternalServerError);
            s->sendAlert(QVariantMap{
                {"severity","info"}, {"category","test"},
                {"message","SentinelFirewall SIEM test alert"},
                {"source","APIServer"}});
            s->flush();
            return Res(QJsonDocument(QJsonObject{{"status","sent"}}).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/vpn-tor/detections", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& v : m_engine->getVPNTorDetections())
                    arr.append(QJsonObject::fromVariantMap(v.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/alerts", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonArray arr;
            if (m_engine) {
                for (const QVariant& a : m_engine->getRecentAlerts(200))
                    arr.append(QJsonObject::fromVariantMap(a.toMap()));
            }
            return Res(QJsonDocument(arr).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/knowledge-base", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            QJsonObject kb;
            if (m_engine) kb = QJsonObject::fromVariantMap(m_engine->getKnowledgeBaseStats());
            return Res(QJsonDocument(kb).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/ai/command", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role != "admin")
                return Res("application/json", Res::StatusCode::Forbidden);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            QString command = doc["command"].toString();
            if (!command.isEmpty() && m_engine) m_engine->issueAICommand(command);
            return Res(QJsonDocument(QJsonObject{{"status","command_issued"},{"command",command}}).toJson(), "application/json");
        });
    });

    // Inline Analysis Broker endpoints
    addRoute("/api/v1/inline/submit", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res("application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->inlineAnalysisBroker()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","InlineAnalysisBroker not available"}
                }).toJson(), "application/json", Res::StatusCode::InternalServerError);
            }
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            if (!doc.isObject()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","body must be JSON object"}
                }).toJson(), "application/json", Res::StatusCode::BadRequest);
            }
            QJsonObject o = doc.object();

            QByteArray content;
            if (o.contains("content_b64")) {
                content = QByteArray::fromBase64(o["content_b64"].toString().toUtf8());
            } else if (o.contains("content")) {
                content = o["content"].toString().toUtf8();
            } else {
                return Res(QJsonDocument(QJsonObject{
                    {"error","content or content_b64 required"}
                }).toJson(), "application/json", Res::StatusCode::BadRequest);
            }
            if (content.isEmpty()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","content empty after decode"}
                }).toJson(), "application/json", Res::StatusCode::BadRequest);
            }

            InterceptRequest ireq;
            ireq.source         = m_engine->inlineAnalysisBroker()->stringToSource(
                                     o["source"].toString("UNKNOWN"));
            ireq.sourceIP       = o["source_ip"].toString();
            ireq.destIP         = o["dest_ip"].toString();
            ireq.destPort       = o["dest_port"].toString();
            ireq.protocol       = o["protocol"].toString();
            ireq.filename       = o["filename"].toString();
            ireq.mimeType       = o["mime_type"].toString();
            ireq.sourceURL      = o["source_url"].toString();
            ireq.recipientUser  = o["recipient_user"].toString();
            ireq.recipientDept  = o["recipient_dept"].toString();
            ireq.senderEmail    = o["sender_email"].toString();
            ireq.messageId      = o["message_id"].toString();
            ireq.senderHostname = o["sender_hostname"].toString();
            ireq.content        = content;
            ireq.contentSize    = content.size();
            // DoS GUARD: waitForDecision() blocks THIS thread on a QWaitCondition,
            // and the API runs on a SINGLE event-loop thread — an unbounded
            // timeout_ms (e.g. 2000000000) would freeze the entire control plane
            // (every other connection, GUI health polls) for that whole duration.
            // Clamp to a sane ceiling.
            int timeoutMs = qBound(1000, o["timeout_ms"].toInt(90000), 120000);

            QString id = m_engine->inlineAnalysisBroker()->submitForAnalysis(ireq);
            if (id.isEmpty()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","submit rejected (broker not running or buffer too large)"}
                }).toJson(), "application/json", Res::StatusCode::InternalServerError);
            }
            InterceptResult res = m_engine->inlineAnalysisBroker()->waitForDecision(id, timeoutMs);

            QJsonObject resp;
            resp["id"]          = id;
            resp["decision"]    = res.decisionStr;
            resp["verdict"]     = res.verdict;
            resp["score"]       = res.maliciousScore;
            resp["confidence"]  = res.confidence;
            resp["reason"]      = res.reason;
            resp["latency_ms"]  = (double)res.analysisLatencyMs;
            resp["engines"]     = QJsonArray::fromStringList(res.enginesEngaged);
            resp["mitre"]       = QJsonArray::fromStringList(res.mitreTechniques);
            resp["behavior"]    = QJsonObject::fromVariantMap(res.behaviorReport);
            resp["rules"]       = QJsonArray::fromStringList(res.matchedRules);
            resp["quarantine_path"] = res.quarantinePath;
            return Res(QJsonDocument(resp).toJson(), "application/json");
        });
    });

    addArgRoute("/api/v1/inline/decision/<arg>", Req::Method::Get,
        [this, auth_guard](const QString& reqId, const Req& req) {
        return auth_guard(req, [this, reqId](const Req&, const QString&) {
            if (!m_engine || !m_engine->inlineAnalysisBroker()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","InlineAnalysisBroker not available"}
                }).toJson(), "application/json", Res::StatusCode::InternalServerError);
            }
            if (!m_engine->inlineAnalysisBroker()->isDecided(reqId)) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","decision not found"},{"id",reqId}
                }).toJson(), "application/json", Res::StatusCode::NotFound);
            }
            InterceptResult res = m_engine->inlineAnalysisBroker()->lookupDecision(reqId);
            QJsonObject resp;
            resp["id"]          = res.id;
            resp["decision"]    = res.decisionStr;
            resp["verdict"]     = res.verdict;
            resp["score"]       = res.maliciousScore;
            resp["confidence"]  = res.confidence;
            resp["reason"]      = res.reason;
            resp["latency_ms"]  = (double)res.analysisLatencyMs;
            resp["engines"]     = QJsonArray::fromStringList(res.enginesEngaged);
            resp["mitre"]       = QJsonArray::fromStringList(res.mitreTechniques);
            resp["behavior"]    = QJsonObject::fromVariantMap(res.behaviorReport);
            return Res(QJsonDocument(resp).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/inline/stats", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->inlineAnalysisBroker()) {
                return Res(QJsonDocument(QJsonObject{
                    {"error","InlineAnalysisBroker not available"}
                }).toJson(), "application/json", Res::StatusCode::InternalServerError);
            }
            QVariantMap stats = m_engine->inlineAnalysisBroker()->stats();
            QJsonObject resp = QJsonObject::fromVariantMap(stats);
            return Res(QJsonDocument(resp).toJson(), "application/json");
        });
    });

    // ════════════════════════════════════════════════════════════════════
    // A3 endpoints — engines that previously had NO API surface, so the GUI
    // could not drive them: GeoBlocker, DNSFirewall, Honeypot, Downloads.
    // All engine methods called here are mutex-guarded (safe from the API
    // thread).
    // ════════════════════════════════════════════════════════════════════

    // ── GeoBlocker ──
    addRoute("/api/v1/geo", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->geoBlocker())
                return Res(QJsonDocument(QJsonObject{{"error","GeoBlocker not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            GeoBlocker* geo = m_engine->geoBlocker();
            QJsonObject o = QJsonObject::fromVariantMap(geo->statistics());
            QJsonArray blocked;
            for (const QString& c : geo->blockedCountries()) blocked.append(c);
            o["blocked_countries"] = blocked;
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // GET /api/v1/recon → reconnaissance early-warning: active recon profiles
    // (most-threatening first), recent tier-rise alerts, and engine stats.
    addRoute("/api/v1/recon", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->reconEngine())
                return Res(QJsonDocument(QJsonObject{{"error","ReconDetectionEngine not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            ReconDetectionEngine* r = m_engine->reconEngine();
            QJsonObject o = QJsonObject::fromVariantMap(r->statistics());
            o["profiles"]      = QJsonArray::fromVariantList(r->activeProfiles());
            o["recent_alerts"] = QJsonArray::fromVariantList(r->recentAlerts(100));
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // GET /api/v1/recon/predictions → the ReconAIAgent's Claude pre-attack
    // assessments: who's a real attacker, predicted next move + target, kill-chain
    // phase, and recommended course of action.
    addRoute("/api/v1/recon/predictions", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->reconAIAgent())
                return Res(QJsonDocument(QJsonObject{{"error","ReconAIAgent not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            ReconAIAgent* ra = m_engine->reconAIAgent();
            QJsonObject o = QJsonObject::fromVariantMap(ra->statistics());
            o["predictions"] = QJsonArray::fromVariantList(ra->recentAssessments(100));
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // GET /api/v1/devices → per-device endpoint monitoring: inventory (riskiest
    // first), each device's processes/connections/uploads, anomalies, isolation.
    addRoute("/api/v1/devices", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->deviceMonitor())
                return Res(QJsonDocument(QJsonObject{{"error","DeviceMonitor not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            DeviceMonitor* dm = m_engine->deviceMonitor();
            QJsonObject o = QJsonObject::fromVariantMap(dm->stats());
            o["devices"] = QJsonArray::fromVariantList(dm->devices());
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // GET /api/v1/devices/<ip> → full detail for one device
    addArgRoute("/api/v1/devices/<arg>", Req::Method::Get, [this, auth_guard](const QString& ip, const Req& req) {
        return auth_guard(req, [this, ip](const Req&, const QString&) {
            if (!m_engine || !m_engine->deviceMonitor())
                return Res(QJsonDocument(QJsonObject{{"error","DeviceMonitor not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const QVariantMap d = m_engine->deviceMonitor()->deviceDetail(ip);
            if (d.isEmpty())
                return Res(QJsonDocument(QJsonObject{{"error","unknown device"}}).toJson(),
                           "application/json", Res::StatusCode::NotFound);
            return Res(QJsonDocument(QJsonObject::fromVariantMap(d)).toJson(), "application/json");
        });
    });

    // POST /api/v1/devices/telemetry → host-agent ingestion. Body is the agent's
    // snapshot: {"ip":..,"hostname":..,"os":..,"agent_version":..,"processes":[..],
    // "connections":[..],"downloads":[..],"uploads":[..],"bytes_up":N,"bytes_down":N}
    addRoute("/api/v1/devices/telemetry", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString&) {
            if (!m_engine || !m_engine->deviceMonitor())
                return Res(QJsonDocument(QJsonObject{{"error","DeviceMonitor not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const QJsonObject body = QJsonDocument::fromJson(req.body()).object();
            QString ip = body.value("ip").toString();
            if (ip.isEmpty()) ip = req.remoteAddress().toString();   // fall back to the connecting IP
            if (ip.isEmpty())
                return Res(QJsonDocument(QJsonObject{{"error","missing device ip"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            const QVariantMap tele = body.toVariantMap();
            m_engine->deviceMonitor()->ingestTelemetry(ip, tele);
            // Run the ATT&CK technique engine over the same snapshot so suspicious
            // processes are scored and responded to centrally.
            if (m_engine->attackEngine())
                m_engine->attackEngine()->analyzeTelemetry(ip, tele);
            // Hand back any queued response commands (kill/isolate/collect) so the
            // agent can act on this same round-trip.
            QJsonArray cmds;
            for (const QVariant& c : m_engine->deviceMonitor()->takeAgentCommands(ip))
                cmds.append(QJsonObject::fromVariantMap(c.toMap()));
            return Res(QJsonDocument(QJsonObject{{"status","ok"},{"ip",ip},{"commands",cmds}}).toJson(),
                       "application/json");
        });
    });

    // POST /api/v1/devices/poll {"ip":...} → a lightweight command poll for the
    // endpoint agent (faster than sending a full telemetry snapshot). Returns +
    // clears any queued kill/isolate/collect commands for that device.
    addRoute("/api/v1/devices/poll", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString&) {
            if (!m_engine || !m_engine->deviceMonitor())
                return Res(QJsonDocument(QJsonObject{{"error","DeviceMonitor not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const QJsonObject b = QJsonDocument::fromJson(req.body()).object();
            QString ip = b.value("ip").toString();
            if (ip.isEmpty()) ip = req.remoteAddress().toString();
            QJsonArray cmds;
            for (const QVariant& c : m_engine->deviceMonitor()->takeAgentCommands(ip))
                cmds.append(QJsonObject::fromVariantMap(c.toMap()));
            return Res(QJsonDocument(QJsonObject{{"ip",ip},{"commands",cmds}}).toJson(), "application/json");
        });
    });

    // POST /api/v1/devices/command-result → the agent reports what it did.
    addRoute("/api/v1/devices/command-result", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString&) {
            const QJsonObject r = QJsonDocument::fromJson(req.body()).object();
            emit logMessage("INFO", QString("[Agent %1] %2 pid=%3 → %4")
                .arg(r.value("ip").toString(), r.value("action").toString(),
                     QString::number(r.value("pid").toInt()), r.value("result").toString()));
            return Res(QJsonDocument(QJsonObject{{"status","ok"}}).toJson(), "application/json");
        });
    });

    // GET /api/v1/attack → ATT&CK technique engine statistics (rules, detections,
    // per-tactic / per-technique counts, devices under attack).
    addRoute("/api/v1/attack", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->attackEngine())
                return Res(QJsonDocument(QJsonObject{{"error","AttackTechniqueEngine not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            return Res(QJsonDocument(QJsonObject::fromVariantMap(
                       m_engine->attackEngine()->statistics())).toJson(), "application/json");
        });
    });

    // Body: {"action":"block"|"allow"|"block-continent"|"update-db", "country":"CN", "continent":"AS"}
    addRoute("/api/v1/geo", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->geoBlocker())
                return Res(QJsonDocument(QJsonObject{{"error","GeoBlocker not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            const QString action    = doc["action"].toString();
            const QString country   = doc["country"].toString().toUpper();
            const QString continent = doc["continent"].toString().toUpper();
            GeoBlocker* geo = m_engine->geoBlocker();
            if (action == "block" && !country.isEmpty())            geo->blockCountry(country);
            else if (action == "allow" && !country.isEmpty())       geo->allowCountry(country);
            else if (action == "block-continent" && !continent.isEmpty()) geo->blockContinent(continent);
            else if (action == "update-db")                         geo->updateDatabase();
            else
                return Res(QJsonDocument(QJsonObject{
                    {"error","Bad request — need {action: block|allow|block-continent|update-db, country|continent}"}}).toJson(),
                    "application/json", Res::StatusCode::BadRequest);
            return Res(QJsonDocument(QJsonObject{{"status","ok"},{"action",action}}).toJson(), "application/json");
        });
    });

    // GET /api/v1/geo/lookup/<ip> → which country, and would we block it
    addArgRoute("/api/v1/geo/lookup/<arg>", Req::Method::Get, [this, auth_guard](const QString& ip, const Req& req) {
        return auth_guard(req, [this, ip](const Req&, const QString&) {
            if (!m_engine || !m_engine->geoBlocker())
                return Res(QJsonDocument(QJsonObject{{"error","GeoBlocker not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            GeoBlocker* geo = m_engine->geoBlocker();
            return Res(QJsonDocument(QJsonObject{
                {"ip", ip},
                {"country", geo->lookupCountry(ip)},
                {"blocked", geo->isBlocked(ip)}
            }).toJson(), "application/json");
        });
    });

    // ── DNS firewall ──
    addRoute("/api/v1/dns", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->dnsFirewall())
                return Res(QJsonDocument(QJsonObject{{"error","DNSFirewall not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            DNSFirewall* dns = m_engine->dnsFirewall();
            QJsonObject o = QJsonObject::fromVariantMap(dns->stats());
            QJsonArray queries;
            for (const DNSQuery& q : dns->recentQueries(100)) {
                queries.append(QJsonObject{
                    {"qname", q.qname}, {"qtype", q.qtype}, {"src_ip", q.srcIp},
                    {"ts", q.ts.toString(Qt::ISODate)},
                    {"blocked", q.blocked}, {"block_reason", q.blockReason}});
            }
            o["recent_queries"] = queries;
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // Body: {"action":"block"|"unblock", "domain":"evil.tld", "reason":"..."}
    addRoute("/api/v1/dns", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->dnsFirewall())
                return Res(QJsonDocument(QJsonObject{{"error","DNSFirewall not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            const QString action = doc["action"].toString();
            const QString domain = doc["domain"].toString().toLower();
            const QString reason = doc["reason"].toString("Manual block via API");
            if (domain.isEmpty())
                return Res(QJsonDocument(QJsonObject{{"error","Bad request — need {action, domain}"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            DNSFirewall* dns = m_engine->dnsFirewall();
            if (action == "block")        dns->blockDomain(domain, reason);
            else if (action == "unblock") dns->unblockDomain(domain);
            else
                return Res(QJsonDocument(QJsonObject{{"error","action must be block|unblock"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            return Res(QJsonDocument(QJsonObject{
                {"status","ok"},{"action",action},{"domain",domain}}).toJson(), "application/json");
        });
    });

    // ── Honeypot (read-only telemetry) ──
    addRoute("/api/v1/honeypot", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->honeypot())
                return Res(QJsonDocument(QJsonObject{{"error","HoneypotEngine not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            HoneypotEngine* hp = m_engine->honeypot();
            QJsonObject o = QJsonObject::fromVariantMap(hp->stats());
            QJsonArray attackers;
            for (const HoneypotAttacker& a : hp->attackers()) {
                attackers.append(QJsonObject{
                    {"src_ip", a.srcIp},
                    {"services_probed", (int)a.servicesProbed.size()},
                    {"total_connections", a.totalConnections},
                    {"credentials_attempted", a.credentialsAttempted},
                    {"first_seen", a.firstSeen.toString(Qt::ISODate)},
                    {"last_seen",  a.lastSeen.toString(Qt::ISODate)},
                    {"blocked", a.blocked}, {"block_reason", a.blockReason}});
            }
            o["attackers"] = attackers;
            QJsonArray events;
            for (const HoneypotEvent& e : hp->recentEvents(50)) {
                events.append(QJsonObject{
                    {"src_ip", e.srcIp}, {"dst_port", e.dstPort},
                    {"protocol", e.protocol},
                    {"username", e.username},
                    {"interpreted", e.interpreted},
                    {"resulted_in_block", e.resultedInBlock},
                    {"ts", e.ts.toString(Qt::ISODate)}});
            }
            o["recent_events"] = events;
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // ── Downloads / quarantine ──
    auto verdictStr = [](DownloadVerdict v) -> QString {
        switch (v) {
            case DownloadVerdict::PENDING:                return "PENDING";
            case DownloadVerdict::ALLOWED:                return "ALLOWED";
            case DownloadVerdict::MONITOR:                return "MONITOR";
            case DownloadVerdict::QUARANTINED:            return "QUARANTINED";
            case DownloadVerdict::BLOCKED:                return "BLOCKED";
            case DownloadVerdict::MALICIOUS_AUTO_REMOVED: return "MALICIOUS_AUTO_REMOVED";
        }
        return "UNKNOWN";
    };

    addRoute("/api/v1/downloads", Req::Method::Get, [this, auth_guard, verdictStr](const Req& req) {
        return auth_guard(req, [this, verdictStr](const Req&, const QString&) {
            if (!m_engine || !m_engine->downloadInspector())
                return Res(QJsonDocument(QJsonObject{{"error","DownloadInspector not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            DownloadInspector* di = m_engine->downloadInspector();
            QJsonArray arr;
            for (const InspectedDownload& d : di->recentDownloads(200)) {
                arr.append(QJsonObject{
                    {"id", d.id},
                    {"file_name", d.fileName},
                    {"file_path", d.filePath},
                    {"original_path", d.originalPath},
                    {"quarantine_path", d.quarantinePath},
                    {"in_quarantine", !d.quarantinePath.isEmpty()},
                    {"held_on_download", d.heldOnDownload},
                    {"sha256", d.sha256},
                    {"size_bytes", (double)d.fileSizeBytes},
                    {"source_url", d.sourceUrl},
                    {"score", d.maliciousScore},
                    {"classification", d.classification},
                    {"verdict", verdictStr(d.verdict)},
                    {"verdict_reason", d.verdictReason},
                    {"ai_reached", d.aiArbiterReached},
                    {"ai_malicious", d.aiArbiterMalicious},
                    {"ai_threat_level", d.aiThreatLevel},
                    {"ai_reasoning", d.aiReasoning},
                    {"family", d.family},
                    {"engine_findings", QJsonArray::fromStringList(d.engineFindings)},
                    {"detected_at", d.detectedAt.toString(Qt::ISODate)},
                    {"verdict_at",  d.verdictAt.toString(Qt::ISODate)}});
            }
            QJsonObject o = QJsonObject::fromVariantMap(di->stats());
            o["downloads"] = arr;
            return Res(QJsonDocument(o).toJson(), "application/json");
        });
    });

    // Body: {"id":"<download id>"} — restore a quarantined file to its original location
    addRoute("/api/v1/downloads/release", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->downloadInspector())
                return Res(QJsonDocument(QJsonObject{{"error","DownloadInspector not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const QString id = QJsonDocument::fromJson(req.body())["id"].toString();
            if (id.isEmpty())
                return Res(QJsonDocument(QJsonObject{{"error","need {id}"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            bool ok = m_engine->downloadInspector()->releaseQuarantined(id);
            if (!ok)
                return Res(QJsonDocument(QJsonObject{
                    {"error","release failed — unknown id, not quarantined, or filesystem error"},
                    {"id",id}}).toJson(), "application/json", Res::StatusCode::BadRequest);
            return Res(QJsonDocument(QJsonObject{{"status","released"},{"id",id}}).toJson(), "application/json");
        });
    });

    // Body: {"id":"<download id>"} — permanently delete a quarantined file
    addRoute("/api/v1/downloads/delete", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly" || role == "operator")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->downloadInspector())
                return Res(QJsonDocument(QJsonObject{{"error","DownloadInspector not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            const QString id = QJsonDocument::fromJson(req.body())["id"].toString();
            if (id.isEmpty())
                return Res(QJsonDocument(QJsonObject{{"error","need {id}"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            bool ok = m_engine->downloadInspector()->deleteFromQuarantine(id);
            return Res(QJsonDocument(QJsonObject{
                {"status", ok ? "deleted" : "failed"},{"id",id}}).toJson(), "application/json",
                ok ? Res::StatusCode::Ok : Res::StatusCode::BadRequest);
        });
    });

    // GET/POST the inspection policy (thresholds, instant-quarantine toggle)
    addRoute("/api/v1/downloads/policy", Req::Method::Get, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req&, const QString&) {
            if (!m_engine || !m_engine->downloadInspector())
                return Res(QJsonDocument(QJsonObject{{"error","DownloadInspector not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            InspectorPolicy p = m_engine->downloadInspector()->policy();
            return Res(QJsonDocument(QJsonObject{
                {"block_threshold", p.blockThreshold},
                {"quarantine_threshold", p.quarantineThreshold},
                {"quarantine_on_download", p.quarantineOnDownload},
                {"delete_malicious_file", p.deleteMaliciousFile},
                {"enabled", p.enabled}}).toJson(), "application/json");
        });
    });

    addRoute("/api/v1/downloads/policy", Req::Method::Post, [this, auth_guard](const Req& req) {
        return auth_guard(req, [this](const Req& req, const QString& role) {
            if (role == "readonly" || role == "operator")
                return Res(QJsonDocument(QJsonObject{{"error","Forbidden"}}).toJson(),
                           "application/json", Res::StatusCode::Forbidden);
            if (!m_engine || !m_engine->downloadInspector())
                return Res(QJsonDocument(QJsonObject{{"error","DownloadInspector not available"}}).toJson(),
                           "application/json", Res::StatusCode::InternalServerError);
            QJsonDocument doc = QJsonDocument::fromJson(req.body());
            if (!doc.isObject())
                return Res(QJsonDocument(QJsonObject{{"error","Bad JSON"}}).toJson(),
                           "application/json", Res::StatusCode::BadRequest);
            DownloadInspector* di = m_engine->downloadInspector();
            InspectorPolicy p = di->policy();
            QJsonObject o = doc.object();
            if (o.contains("block_threshold"))        p.blockThreshold       = qBound(0.05, o["block_threshold"].toDouble(p.blockThreshold), 1.0);
            if (o.contains("quarantine_threshold"))   p.quarantineThreshold  = qBound(0.05, o["quarantine_threshold"].toDouble(p.quarantineThreshold), 1.0);
            if (o.contains("quarantine_on_download")) p.quarantineOnDownload = o["quarantine_on_download"].toBool(p.quarantineOnDownload);
            if (o.contains("delete_malicious_file"))  p.deleteMaliciousFile  = o["delete_malicious_file"].toBool(p.deleteMaliciousFile);
            di->setPolicy(p);
            return Res(QJsonDocument(QJsonObject{
                {"status","ok"},
                {"block_threshold", p.blockThreshold},
                {"quarantine_threshold", p.quarantineThreshold},
                {"quarantine_on_download", p.quarantineOnDownload}}).toJson(), "application/json");
        });
    });
}

// =====================================================================
// Public utility methods
// =====================================================================

QString APIServer::generateAPIKey(const QString& role)
{
    QString rawKey = QUuid::createUuid().toString(QUuid::WithoutBraces) +
                     QUuid::createUuid().toString(QUuid::WithoutBraces);
    QString hashed = QCryptographicHash::hash(rawKey.toUtf8(), QCryptographicHash::Sha256).toHex();

    QMutexLocker lk(&m_mutex);
    m_apiKeys[role] = hashed;
    lk.unlock();

    SecretStore store;
    QString existing = store.get("api/keys");
    QStringList keyList = existing.split(',', Qt::SkipEmptyParts);
    keyList.append(role + ":" + hashed);
    store.set("api/keys", keyList.join(','));

    emit logMessage("INFO", QString("[API] New API key generated for role: %1").arg(role));
    return rawKey;
}

void APIServer::revokeAPIKey(const QString& role)
{
    QMutexLocker lk(&m_mutex);
    m_apiKeys.remove(role);
    emit logMessage("INFO", QString("[API] API key revoked for role: %1").arg(role));
}

QVariantList APIServer::auditLog(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_auditLog.mid(0, max);
}

QVariantMap APIServer::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"api_keys",        (int)m_apiKeys.size()},
        {"audit_log_count", (int)m_auditLog.size()},
        {"rate_limit",      m_rateLimitPerMinute},
        {"port",            m_port},
    };
}
