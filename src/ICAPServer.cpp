// ============================================================================
//  SentinelFirewall — ICAPServer (RFC 3507 RESPMOD inline gateway)
//  See ICAPServer.h for the Squid integration snippet.
// ============================================================================
#include "ICAPServer.h"
#include "FirewallEngine.h"
#include "InlineAnalysisBroker.h"

#include <QtConcurrent>
#include <QHostAddress>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

ICAPServer::ICAPServer(FirewallEngine* engine, QObject* parent)
    : QObject(parent), m_engine(engine) {}

ICAPServer::~ICAPServer() { stop(); }

bool ICAPServer::start(quint16 port)
{
    m_port = port;
    m_server = new QTcpServer(this);
    connect(m_server, &QTcpServer::newConnection, this, &ICAPServer::onNewConnection);
    // Bind loopback by default — the proxy (Squid) runs on the same host. An
    // ICAP server must never be exposed to the network unauthenticated.
    if (!m_server->listen(QHostAddress::LocalHost, port)) {
        emit logMessage("ERROR", QString("[ICAP] failed to bind 127.0.0.1:%1 — %2")
                        .arg(port).arg(m_server->errorString()));
        m_server->deleteLater(); m_server = nullptr;
        return false;
    }
    emit logMessage("INFO", QString("[ICAP] RESPMOD gateway listening on icap://127.0.0.1:%1/respmod "
                                    "(point Squid's icap_service here)").arg(port));
    return true;
}

void ICAPServer::stop()
{
    if (m_server) { m_server->close(); m_server->deleteLater(); m_server = nullptr; }
    for (auto* c : m_conns) delete c;
    m_conns.clear();
}

void ICAPServer::onNewConnection()
{
    while (m_server && m_server->hasPendingConnections()) {
        QTcpSocket* s = m_server->nextPendingConnection();
        m_conns.insert(s, new Conn);
        connect(s, &QTcpSocket::readyRead,    this, &ICAPServer::onReadyRead);
        connect(s, &QTcpSocket::disconnected, this, &ICAPServer::onDisconnected);
    }
}

void ICAPServer::onDisconnected()
{
    auto* s = qobject_cast<QTcpSocket*>(sender());
    if (!s) return;
    if (Conn* c = m_conns.take(s)) delete c;
    s->deleteLater();
}

void ICAPServer::onReadyRead()
{
    auto* s = qobject_cast<QTcpSocket*>(sender());
    if (!s) return;
    Conn* c = m_conns.value(s, nullptr);
    if (!c || c->handed) return;
    c->buf.append(s->readAll());

    // Safety cap — anything beyond this we can't buffer. FAIL CLOSED: an inline
    // security gateway must NOT pass content it can't inspect. Padding malware
    // past the buffer cap (self-extracting archives, large zero/overlay pads) is a
    // known evasion, so block oversize by default. Operators on a trusted network
    // who must allow huge legitimate downloads can set SENTINEL_ICAP_ALLOW_OVERSIZE=1.
    if (c->buf.size() > 80 * 1024 * 1024) {
        c->handed = true;
        static const bool allowOversize =
            qEnvironmentVariableIntValue("SENTINEL_ICAP_ALLOW_OVERSIZE") == 1;
        if (allowOversize) { writeAndClose(s, build204()); }
        else {
            { QMutexLocker lk(&m_mutex); m_blocked++; }
            writeAndClose(s, buildBlock("content exceeds inspection size limit", QString()));
        }
        return;
    }
    bool isOptions = false;
    if (messageComplete(c->buf, isOptions)) {
        c->handed = true;
        dispatch(s, c->buf);
    }
}

// A header-block-only value lookup (case-insensitive) over the ICAP headers.
static QByteArray icapHeader(const QByteArray& headerBlock, const char* name)
{
    const QByteArray lname = QByteArray(name).toLower();
    for (const QByteArray& lineRaw : headerBlock.split('\n')) {
        QByteArray line = lineRaw.trimmed();
        int colon = line.indexOf(':');
        if (colon < 0) continue;
        if (line.left(colon).trimmed().toLower() == lname)
            return line.mid(colon + 1).trimmed();
    }
    return {};
}

bool ICAPServer::messageComplete(const QByteArray& buf, bool& isOptions) const
{
    const qsizetype hdrEnd = buf.indexOf("\r\n\r\n");
    if (hdrEnd < 0) return false;
    const qsizetype sp = buf.indexOf(' ');
    const QByteArray method = (sp > 0 ? buf.left(sp) : QByteArray()).toUpper();
    isOptions = (method == "OPTIONS");
    if (method != "RESPMOD") return true;   // OPTIONS / REQMOD / other: headers suffice

    const QByteArray hdrs = buf.left(hdrEnd);
    const QByteArray enc  = icapHeader(hdrs, "Encapsulated").toLower();
    if (enc.contains("null-body")) return true;       // no body to wait for
    // Chunked res-body: complete once we've seen the terminating zero-chunk.
    return buf.indexOf("\r\n0\r\n\r\n", hdrEnd) >= 0;
}

void ICAPServer::dispatch(QTcpSocket* sock, const QByteArray& msg)
{
    QPointer<QTcpSocket> sp(sock);
    const qsizetype msp = msg.indexOf(' ');
    const QByteArray method = (msp > 0 ? msg.left(msp) : QByteArray()).toUpper();
    if (method == "OPTIONS") { writeAndClose(sp, buildOptions()); return; }
    if (method == "RESPMOD") {
        // Scan + decide on a worker thread so a slow analysis never blocks the
        // ICAP event loop (other downloads keep flowing). The socket write is
        // marshalled back to this thread inside writeAndClose.
        (void)QtConcurrent::run([this, sp, msg]() { handleRespmod(sp, msg); });
        return;
    }
    writeAndClose(sp, build204());   // REQMOD / unknown → allow unmodified
}

void ICAPServer::handleRespmod(QPointer<QTcpSocket> sock, QByteArray msg)
{
    {
        QMutexLocker lk(&m_mutex);
        m_total++;
    }
    const int hdrEnd = msg.indexOf("\r\n\r\n");
    if (hdrEnd < 0) { writeAndClose(sock, build204()); return; }
    const QByteArray hdrs = msg.left(hdrEnd);
    const QByteArray enc  = msg.mid(hdrEnd + 4);

    // Parse "Encapsulated: req-hdr=0, res-hdr=137, res-body=292"
    QHash<QString, int> off;
    for (const QByteArray& part : icapHeader(hdrs, "Encapsulated").split(',')) {
        const QByteArray p = part.trimmed();
        int eq = p.indexOf('=');
        if (eq > 0) off.insert(QString::fromLatin1(p.left(eq).trimmed()),
                               p.mid(eq + 1).trimmed().toInt());
    }
    if (off.contains("null-body") || !off.contains("res-body")) {
        QMutexLocker lk(&m_mutex); m_allowed++;
        lk.unlock(); writeAndClose(sock, build204()); return;   // nothing to scan
    }

    const int resBody = off.value("res-body");
    const int resHdr  = off.value("res-hdr", -1);
    const int reqHdr  = off.value("req-hdr", -1);
    const QByteArray respHdrs = (resHdr >= 0 && resBody >= resHdr) ? enc.mid(resHdr, resBody - resHdr) : QByteArray();
    const QByteArray reqHdrs  = (reqHdr >= 0 && resHdr  >  reqHdr) ? enc.mid(reqHdr, resHdr  - reqHdr) : QByteArray();
    const QByteArray fileBytes = dechunk(enc.mid(resBody));

    // Original URL from the request line; Content-Type from the response headers.
    QString url;
    if (!reqHdrs.isEmpty()) {
        const qsizetype nl = reqHdrs.indexOf("\r\n");
        const QByteArray line = (nl > 0 ? reqHdrs.left(nl) : reqHdrs);
        const QList<QByteArray> parts = line.split(' ');
        if (parts.size() >= 2) url = QString::fromUtf8(parts[1]);
    }
    QString filename = url.section('?', 0, 0).section('/', -1);
    if (filename.isEmpty()) filename = "download.bin";
    const QString ctype = QString::fromUtf8(icapHeader(respHdrs, "Content-Type"));

    InlineAnalysisBroker* broker = m_engine ? m_engine->inlineAnalysisBroker() : nullptr;
    if (!broker || fileBytes.isEmpty()) {
        QMutexLocker lk(&m_mutex); m_allowed++;
        lk.unlock(); writeAndClose(sock, build204()); return;
    }

    InterceptRequest ir;
    ir.source      = InterceptSource::HTTP_PROXY;
    ir.sourceStr   = "ICAP/RESPMOD";
    ir.content     = fileBytes;
    ir.contentSize = fileBytes.size();
    ir.sourceURL   = url;
    ir.filename    = filename;
    ir.mimeType    = ctype;
    ir.submittedAt = QDateTime::currentDateTimeUtc();

    const QString id = broker->submitForAnalysis(ir);
    if (id.isEmpty()) {
        // Broker rejected (oversize / not running) → content went UNINSPECTED.
        // FAIL CLOSED by default rather than passing it (override with
        // SENTINEL_ICAP_ALLOW_OVERSIZE=1 on a trusted network).
        static const bool allowOversize =
            qEnvironmentVariableIntValue("SENTINEL_ICAP_ALLOW_OVERSIZE") == 1;
        if (allowOversize) {
            QMutexLocker lk(&m_mutex); m_allowed++;
            lk.unlock(); writeAndClose(sock, build204()); return;
        }
        { QMutexLocker lk(&m_mutex); m_blocked++; }
        writeAndClose(sock, buildBlock("content could not be inspected (broker rejected)", url));
        return;
    }
    const InterceptResult res = broker->waitForDecision(id, 120000);

    const bool allow = (res.decision == InterceptDecision::ALLOW);
    if (allow) {
        { QMutexLocker lk(&m_mutex); m_allowed++; }
        emit logMessage("INFO", QString("[ICAP] ALLOW %1 (%2 bytes) — %3")
                        .arg(filename).arg(fileBytes.size()).arg(res.verdict));
        writeAndClose(sock, build204());
    } else {
        { QMutexLocker lk(&m_mutex); m_blocked++; }
        // FAIL-CLOSED: BLOCK, QUARANTINE, DEFER, timeout and internal errors all
        // result in the malware/unknown NOT reaching the user.
        const QString why = !res.reason.isEmpty() ? res.reason
                          : (res.decision == InterceptDecision::ERROR_TIMEOUT ? "analysis timed out (fail-closed)"
                          :  res.verdict.isEmpty() ? "blocked by policy" : res.verdict);
        emit logMessage("WARN", QString("[ICAP] BLOCK %1 (%2 bytes) — %3")
                        .arg(filename).arg(fileBytes.size()).arg(why));
        writeAndClose(sock, buildBlock(why, url));
    }
}

QByteArray ICAPServer::dechunk(const QByteArray& in)
{
    QByteArray out;
    int pos = 0;
    while (pos < in.size()) {
        const int eol = in.indexOf("\r\n", pos);
        if (eol < 0) break;
        QByteArray lenLine = in.mid(pos, eol - pos).trimmed();
        const int semi = lenLine.indexOf(';');           // strip chunk extensions
        if (semi >= 0) lenLine = lenLine.left(semi);
        bool ok = false;
        const int len = lenLine.toInt(&ok, 16);
        if (!ok) break;
        pos = eol + 2;
        if (len <= 0) break;                              // last chunk
        out.append(in.mid(pos, len));
        pos += len + 2;                                   // data + trailing CRLF
    }
    return out;
}

QByteArray ICAPServer::toChunked(const QByteArray& body)
{
    return QByteArray::number(body.size(), 16) + "\r\n" + body + "\r\n0\r\n\r\n";
}

QByteArray ICAPServer::buildOptions() const
{
    // Note: we do NOT advertise Preview, so Squid sends the full object — we
    // need the whole file to detonate/decompile it, not just a preview.
    return
        "ICAP/1.0 200 OK\r\n"
        "Methods: RESPMOD\r\n"
        "Service: SentinelFirewall ICAP/1.0\r\n"
        "ISTag: \"sentinel-respmod-1\"\r\n"
        "Max-Connections: 100\r\n"
        "Options-TTL: 3600\r\n"
        "Allow: 204\r\n"
        "Encapsulated: null-body=0\r\n"
        "\r\n";
}

QByteArray ICAPServer::build204() const
{
    return
        "ICAP/1.0 204 No Content\r\n"
        "ISTag: \"sentinel-respmod-1\"\r\n"
        "Encapsulated: null-body=0\r\n"
        "\r\n";
}

QByteArray ICAPServer::buildBlock(const QString& reason, const QString& url) const
{
    QByteArray page =
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        "<title>Blocked by SentinelFirewall</title></head>"
        "<body style=\"font-family:system-ui;background:#1e1e1e;color:#eee;text-align:center;padding:60px\">"
        "<h1 style=\"color:#e74c3c\">\xE2\x9B\x94 Download blocked</h1>"
        "<p>SentinelFirewall stopped this file before it reached your device.</p>"
        "<p style=\"color:#aaa\">Reason: " + reason.toHtmlEscaped().toUtf8() + "</p>"
        "<p style=\"color:#666;font-size:12px\">" + url.toHtmlEscaped().toUtf8() + "</p>"
        "</body></html>";

    QByteArray httpHdr =
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: " + QByteArray::number(page.size()) + "\r\n"
        "X-Sentinel-Action: blocked\r\n"
        "Connection: close\r\n"
        "\r\n";

    QByteArray icap =
        "ICAP/1.0 200 OK\r\n"
        "ISTag: \"sentinel-respmod-1\"\r\n"
        "Encapsulated: res-hdr=0, res-body=" + QByteArray::number(httpHdr.size()) + "\r\n"
        "\r\n";
    icap += httpHdr;
    icap += toChunked(page);
    return icap;
}

void ICAPServer::writeAndClose(QPointer<QTcpSocket> sock, const QByteArray& data)
{
    // Always run the socket I/O on the ICAP thread (this object's thread), even
    // when called from a QtConcurrent worker. The QPointer guards against the
    // client having disconnected mid-analysis.
    QMetaObject::invokeMethod(this, [sock, data]() {
        if (!sock) return;
        sock->write(data);
        sock->flush();
        sock->disconnectFromHost();
    }, Qt::QueuedConnection);
}

QVariantMap ICAPServer::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"listening", m_server != nullptr},
        {"port",      m_port},
        {"total",     (qulonglong)m_total},
        {"allowed",   (qulonglong)m_allowed},
        {"blocked",   (qulonglong)m_blocked},
        {"errors",    (qulonglong)m_errors},
    };
}
