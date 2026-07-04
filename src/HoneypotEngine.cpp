#include "HoneypotEngine.h"
#include "FirewallEngine.h"
#include "AutoIsolation.h"
#include "ForensicTimeline.h"
#include "RuleEngine.h"
#include "PostExploitLogger.h"

#include <QHostAddress>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>
#include <QProcess>
#include <QUrl>


HoneypotSession::HoneypotSession(QTcpSocket* sock, const QString& protocol,
                                 quint16 port, const QByteArray& banner,
                                 int timeoutMs, QObject* parent)
    : QObject(parent), m_sock(sock), m_protocol(protocol), m_port(port),
      m_banner(banner), m_timeoutMs(timeoutMs)
{
    m_event.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    m_event.protocol = protocol;
    m_event.dstPort = port;
    m_event.ts = QDateTime::currentDateTimeUtc();
    if (m_sock) {
        m_event.srcIp = m_sock->peerAddress().toString();
        m_event.srcPort = m_sock->peerPort();
    }
    m_event.sessionId = m_event.id;
    m_event.phase = HoneypotPhase::INITIAL_CONNECT;

    m_timer = new QTimer(this);
    m_timer->setSingleShot(true);
    m_timer->setInterval(m_timeoutMs);
    connect(m_timer, &QTimer::timeout, this, &HoneypotSession::onTimeout);
}

HoneypotSession::~HoneypotSession() {}

void HoneypotSession::run()
{
    if (!m_sock) { finalize(); return; }
    connect(m_sock, &QTcpSocket::readyRead, this, &HoneypotSession::onReadyRead);
    connect(m_sock, &QTcpSocket::disconnected, this, &HoneypotSession::onDisconnected);

    if (!m_banner.isEmpty()) {
        writeAndFlush(m_banner);
        m_event.phase = HoneypotPhase::BANNER_SENT;
    }
    m_timer->start();
}

void HoneypotSession::writeAndFlush(const QByteArray& reply)
{
    if (!m_sock || m_sock->state() != QAbstractSocket::ConnectedState) return;
    m_sock->write(reply);
    m_sock->flush();
}

void HoneypotSession::onReadyRead()
{
    if (!m_sock) return;
    QByteArray chunk = m_sock->readAll();
    m_buffer.append(chunk);
    m_event.rawHex = m_buffer.toHex().left(2048);
    m_readsCount++;

    if      (m_protocol == "SSH")     handleSSH(m_buffer);
    else if (m_protocol == "HTTP")    handleHTTP(m_buffer);
    else if (m_protocol == "HTTPS")   handleHTTPS(m_buffer);
    else if (m_protocol == "FTP")     handleFTP(m_buffer);
    else if (m_protocol == "Telnet")  handleTelnet(m_buffer);
    else if (m_protocol == "MySQL")   handleMySQL(m_buffer);
    else if (m_protocol == "SMB")     handleSMB(m_buffer);
    else if (m_protocol == "Redis")   handleRedis(m_buffer);
    else if (m_protocol == "Postgres") handlePostgres(m_buffer);
    else if (m_protocol == "Elastic") handleElastic(m_buffer);
    else if (m_protocol == "RDP")     handleRDP(m_buffer);

    if (m_readsCount >= 12) {
        finalize();
    }
}

void HoneypotSession::onDisconnected()
{
    finalize();
}

void HoneypotSession::onTimeout()
{
    if (m_sock && m_sock->state() == QAbstractSocket::ConnectedState) {
        m_sock->disconnectFromHost();
    }
    finalize();
}

void HoneypotSession::finalize()
{
    if (m_finalized) return;
    m_finalized = true;
    m_event.sessionDurationMs = m_event.ts.msecsTo(QDateTime::currentDateTimeUtc());
    if (m_event.interpreted.isEmpty()) {
        m_event.interpreted = QString("[%1] %2 reads, %3 bytes, raw=%4")
            .arg(m_protocol).arg(m_readsCount).arg(m_buffer.size())
            .arg(QString::fromUtf8(m_buffer.left(120)).replace(QRegularExpression("[^\\x20-\\x7e]"), "."));
    }
    if (m_timer) m_timer->stop();
    emit finished(m_event);
    if (m_sock) m_sock->deleteLater();
    deleteLater();
}

void HoneypotSession::handleSSH(const QByteArray& data)
{
    if (data.startsWith("SSH-")) {
        QByteArray kex;
        kex.append((char)0x00).append((char)0x00).append((char)0x05).append((char)0x14);
        kex.append((char)0x0a);
        kex.append((char)0x14);
        for (int i = 0; i < 16; i++) kex.append((char)(i ^ 0x5a));
        QByteArray algos = "diffie-hellman-group14-sha256,curve25519-sha256@libssh.org";
        kex.append((char)((algos.size() >> 24) & 0xff));
        kex.append((char)((algos.size() >> 16) & 0xff));
        kex.append((char)((algos.size() >> 8) & 0xff));
        kex.append((char)(algos.size() & 0xff));
        kex.append(algos);
        writeAndFlush(kex);
        m_event.interpreted = QString("SSH client %1 attempted KEX")
            .arg(QString::fromLatin1(data).split('\n').first().trimmed());
        m_event.phase = HoneypotPhase::PROTOCOL_PROBE;
        m_event.commandsTried.append("ssh-kex-init");
    } else if (data.size() > 4) {
        m_event.interpreted = QString("SSH binary protocol data: %1 bytes")
            .arg(data.size());
        m_event.phase = HoneypotPhase::PROTOCOL_PROBE;
    }
}

void HoneypotSession::handleHTTP(const QByteArray& data)
{
    QString req = QString::fromLatin1(data);
    QStringList lines = req.split("\r\n");
    if (lines.isEmpty()) return;
    QString reqLine = lines[0];

    QString method, path;
    QRegularExpression rl(R"(^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP)");
    auto m = rl.match(reqLine);
    if (m.hasMatch()) {
        method = m.captured(1);
        path = m.captured(2);
        m_event.commandsTried.append(method + " " + path);
    }

    QString lowerPath = path.toLower();
    bool isLoginAttempt =
        lowerPath.contains("login") || lowerPath.contains("admin") ||
        lowerPath.contains("wp-admin") || lowerPath.contains("phpmyadmin") ||
        lowerPath.contains("/api/auth") || lowerPath == "/" ||
        lowerPath.contains("manager") || lowerPath.contains("console");

    if (method == "POST") {
        int bodyStart = data.indexOf("\r\n\r\n");
        if (bodyStart > 0) {
            QByteArray body = data.mid(bodyStart + 4);
            QString bodyStr = QString::fromLatin1(body);

            QRegularExpression userRe(R"((?:user|username|login|email)=([^&\s]+))",
                QRegularExpression::CaseInsensitiveOption);
            QRegularExpression passRe(R"((?:pass|password|pwd)=([^&\s]+))",
                QRegularExpression::CaseInsensitiveOption);
            auto um = userRe.match(bodyStr);
            auto pm = passRe.match(bodyStr);
            if (um.hasMatch()) m_event.username = QUrl::fromPercentEncoding(um.captured(1).toUtf8());
            if (pm.hasMatch()) m_event.password = QUrl::fromPercentEncoding(pm.captured(1).toUtf8());
            if (!m_event.username.isEmpty()) m_event.phase = HoneypotPhase::POST_AUTH;
        }
    }

    QByteArray reply;
    if (lowerPath.contains("admin") || lowerPath.contains("login")) {
        QByteArray html = "<!doctype html><html><head><title>Admin Login</title></head>"
                          "<body><h1>Admin Login</h1>"
                          "<form method='POST' action='/admin/login'>"
                          "Username: <input name='username' type='text'><br>"
                          "Password: <input name='password' type='password'><br>"
                          "<input type='submit' value='Login'></form></body></html>";
        reply = "HTTP/1.1 200 OK\r\n";
        reply += "Server: Apache/2.4.41 (Ubuntu)\r\n";
        reply += "Content-Type: text/html\r\n";
        reply += QString("Content-Length: %1\r\n\r\n").arg(html.size()).toUtf8();
        reply += html;
    } else if (path == "/robots.txt") {
        QByteArray r = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /.git/\n";
        reply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n";
        reply += QString("Content-Length: %1\r\n\r\n").arg(r.size()).toUtf8() + r;
    } else if (lowerPath.contains(".git/") || lowerPath.contains(".env")) {
        reply = "HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.41\r\nContent-Length: 0\r\n\r\n";
    } else {
        QByteArray h = "<html><body><h1>It works!</h1></body></html>";
        reply = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n";
        reply += QString("Content-Length: %1\r\n\r\n").arg(h.size()).toUtf8() + h;
    }
    writeAndFlush(reply);

    m_event.interpreted = QString("HTTP %1 %2 -> %3")
        .arg(method, path,
             m_event.username.isEmpty() ? "no creds" :
             QString("user=%1 pass=%2").arg(m_event.username, m_event.password));
    if (isLoginAttempt && (method == "POST" || method == "GET")) {
        m_event.phase = m_event.username.isEmpty()
            ? HoneypotPhase::AWAITING_USER : HoneypotPhase::POST_AUTH;
    }
}

void HoneypotSession::handleHTTPS(const QByteArray& data)
{
    if (data.size() >= 5 && (unsigned char)data[0] == 0x16) {
        m_event.interpreted = "HTTPS TLS ClientHello received - decoding skipped (no real TLS termination)";
        m_event.commandsTried.append("tls-clienthello");
        m_event.phase = HoneypotPhase::PROTOCOL_PROBE;
    } else {
        handleHTTP(data);
    }
}

void HoneypotSession::handleFTP(const QByteArray& data)
{
    QString cmd = QString::fromLatin1(data).trimmed();
    QStringList lines = cmd.split(QRegularExpression("\\r?\\n"), Qt::SkipEmptyParts);

    for (const QString& line : lines) {
        QString upper = line.toUpper();
        if (upper.startsWith("USER ")) {
            m_event.username = line.mid(5).trimmed();
            m_event.commandsTried.append("USER " + m_event.username);
            m_event.phase = HoneypotPhase::AWAITING_PASS;
            writeAndFlush("331 Password required for " + m_event.username.toUtf8() + "\r\n");
        } else if (upper.startsWith("PASS ")) {
            m_event.password = line.mid(5).trimmed();
            m_event.commandsTried.append("PASS [redacted]");
            m_event.phase = HoneypotPhase::POST_AUTH;
            writeAndFlush("530 Login incorrect.\r\n");
        } else if (upper.startsWith("SYST")) {
            m_event.commandsTried.append("SYST");
            writeAndFlush("215 UNIX Type: L8\r\n");
        } else if (upper.startsWith("LIST") || upper.startsWith("PWD")) {
            m_event.commandsTried.append(upper.left(4));
            writeAndFlush("530 Please login with USER and PASS.\r\n");
        } else if (upper.startsWith("QUIT")) {
            m_event.commandsTried.append("QUIT");
            writeAndFlush("221 Goodbye.\r\n");
        } else if (!line.isEmpty()) {
            m_event.commandsTried.append(line.left(64));
            writeAndFlush("500 Unknown command.\r\n");
        }
    }
    m_event.interpreted = QString("FTP user=%1 pass=%2 cmds=%3")
        .arg(m_event.username, m_event.password.isEmpty() ? "" : "captured")
        .arg(m_event.commandsTried.size());
}

void HoneypotSession::handleTelnet(const QByteArray& data)
{
    QString text = QString::fromLatin1(data).remove(QRegularExpression("[\\x00-\\x1f]"));
    QStringList tokens = text.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);

    if (m_authStage == 0 && !tokens.isEmpty()) {
        m_event.username = tokens.first();
        m_authStage = 1;
        m_event.commandsTried.append("telnet-login: " + m_event.username);
        writeAndFlush("Password: ");
        m_event.phase = HoneypotPhase::AWAITING_PASS;
    } else if (m_authStage == 1 && !tokens.isEmpty()) {
        m_event.password = tokens.first();
        m_authStage = 2;
        m_event.commandsTried.append("telnet-pass [redacted]");
        m_event.phase = HoneypotPhase::POST_AUTH;
        writeAndFlush("Login incorrect\r\nlogin: ");
        m_authStage = 0;
    }
    m_event.interpreted = QString("Telnet auth attempts user=%1 pass=%2")
        .arg(m_event.username, m_event.password.isEmpty() ? "" : "captured");
}

void HoneypotSession::handleMySQL(const QByteArray& data)
{
    if (data.size() >= 36 && (m_readsCount == 1 || m_readsCount == 2)) {
        int userStart = 36;
        QByteArray userBytes;
        for (int i = userStart; i < qMin(data.size(), userStart + 64); i++) {
            char c = data[i];
            if (c == 0) break;
            userBytes.append(c);
        }
        if (!userBytes.isEmpty()) {
            m_event.username = QString::fromUtf8(userBytes);
            m_event.commandsTried.append("mysql-auth user=" + m_event.username);
            m_event.phase = HoneypotPhase::POST_AUTH;
            int passStart = userStart + userBytes.size() + 1;
            if (passStart < data.size()) {
                int passLen = (unsigned char)data[passStart];
                if (passLen > 0 && passLen < 64) {
                    m_event.password = "[scrambled-len-" + QString::number(passLen) + "]";
                }
            }
        }
    }
    QByteArray err;
    err.append((char)0x17).append((char)0x00).append((char)0x00).append((char)0x02);
    err.append((char)0xff);
    err.append((char)0x15).append((char)0x04);
    err.append("#28000Access denied", 19);
    writeAndFlush(err);

    m_event.interpreted = QString("MySQL auth user=%1 read=%2")
        .arg(m_event.username).arg(m_readsCount);
}

void HoneypotSession::handleSMB(const QByteArray& data)
{
    if (data.size() >= 4 && data[0] == (char)0xfe && data[1] == 'S' && data[2] == 'M' && data[3] == 'B') {
        m_event.interpreted = "SMB2/3 protocol probe (NEGOTIATE)";
        m_event.commandsTried.append("smb-negotiate");
    } else if (data.size() >= 4 && data[0] == (char)0xff && data[1] == 'S' && data[2] == 'M' && data[3] == 'B') {
        m_event.interpreted = "SMB1 protocol probe (vulnerable to EternalBlue family)";
        m_event.commandsTried.append("smb1-negotiate");
    } else {
        m_event.interpreted = QString("SMB raw probe: %1 bytes").arg(data.size());
    }
    m_event.phase = HoneypotPhase::PROTOCOL_PROBE;
}

void HoneypotSession::handleRedis(const QByteArray& data)
{
    QString text = QString::fromLatin1(data);
    QStringList lines = text.split(QRegularExpression("\\r?\\n"), Qt::SkipEmptyParts);
    for (const QString& line : lines) {
        if (line.isEmpty() || line.startsWith("*") || line.startsWith("$")) continue;
        QString cmd = line.toUpper();
        m_event.commandsTried.append(line.left(64));
        if (cmd.startsWith("AUTH ")) {
            m_event.password = line.mid(5).trimmed();
            m_event.phase = HoneypotPhase::POST_AUTH;
            writeAndFlush("-ERR invalid password\r\n");
        } else if (cmd.startsWith("PING")) {
            writeAndFlush("+PONG\r\n");
        } else if (cmd.startsWith("INFO") || cmd.startsWith("CLIENT") ||
                   cmd.startsWith("CONFIG") || cmd.startsWith("KEYS") ||
                   cmd.startsWith("SCAN") || cmd.startsWith("DBSIZE")) {
            writeAndFlush("-NOAUTH Authentication required.\r\n");
        } else {
            writeAndFlush("-ERR unknown command\r\n");
        }
    }
    m_event.interpreted = QString("Redis cmds=%1 password_attempt=%2")
        .arg(m_event.commandsTried.size()).arg(!m_event.password.isEmpty());
}

void HoneypotSession::handlePostgres(const QByteArray& data)
{
    if (data.size() < 4) return;
    qint32 len = ((unsigned char)data[0] << 24) | ((unsigned char)data[1] << 16) |
                 ((unsigned char)data[2] << 8)  | (unsigned char)data[3];
    if (len > 4 && len < 1024 && data.size() >= 8) {
        qint32 protoVer = ((unsigned char)data[4] << 24) | ((unsigned char)data[5] << 16) |
                          ((unsigned char)data[6] << 8)  | (unsigned char)data[7];
        if (protoVer == 196608) {
            QByteArray params = data.mid(8);
            QList<QByteArray> tokens;
            QByteArray cur;
            for (char c : params) {
                if (c == 0) {
                    if (!cur.isEmpty()) { tokens.append(cur); cur.clear(); }
                } else {
                    cur.append(c);
                }
            }
            for (int i = 0; i + 1 < tokens.size(); i += 2) {
                if (tokens[i] == "user") m_event.username = QString::fromUtf8(tokens[i+1]);
                if (tokens[i] == "database") m_event.commandsTried.append("db=" + QString::fromUtf8(tokens[i+1]));
            }
            QByteArray authReq;
            authReq.append('R');
            authReq.append((char)0).append((char)0).append((char)0).append((char)8);
            authReq.append((char)0).append((char)0).append((char)0).append((char)3);
            writeAndFlush(authReq);
            m_event.phase = HoneypotPhase::AWAITING_PASS;
        }
    } else if (data.size() > 5 && data[0] == 'p') {
        int passStart = 5;
        QByteArray passBytes;
        for (int i = passStart; i < data.size() && data[i] != 0; i++) passBytes.append(data[i]);
        m_event.password = QString::fromUtf8(passBytes);
        m_event.commandsTried.append("postgres-pass [captured]");
        QByteArray err;
        err.append('E');
        QByteArray msg = "FATAL\0C28P01\0Mpassword authentication failed\0\0";
        err.append((char)0).append((char)0).append((char)0).append((char)(msg.size() + 4));
        err.append(msg);
        writeAndFlush(err);
        m_event.phase = HoneypotPhase::POST_AUTH;
    }
    m_event.interpreted = QString("Postgres user=%1 pass=%2")
        .arg(m_event.username, m_event.password.isEmpty() ? "" : "captured");
}

void HoneypotSession::handleElastic(const QByteArray& data)
{
    QString req = QString::fromLatin1(data);
    QStringList lines = req.split("\r\n");
    if (!lines.isEmpty()) {
        m_event.commandsTried.append(lines[0].left(120));
    }
    QString basicAuth;
    for (const QString& l : lines) {
        if (l.toLower().startsWith("authorization: basic ")) {
            basicAuth = l.mid(21).trimmed();
            QByteArray decoded = QByteArray::fromBase64(basicAuth.toUtf8());
            int colon = decoded.indexOf(':');
            if (colon > 0) {
                m_event.username = QString::fromUtf8(decoded.left(colon));
                m_event.password = QString::fromUtf8(decoded.mid(colon + 1));
                m_event.phase = HoneypotPhase::POST_AUTH;
            }
        }
    }
    QByteArray fakeJson = "{\"name\":\"node-1\",\"cluster_name\":\"elastic-cluster\","
                          "\"version\":{\"number\":\"7.17.0\",\"build_flavor\":\"default\"},"
                          "\"tagline\":\"You Know, for Search\"}";
    QByteArray reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
    reply += QString("Content-Length: %1\r\n\r\n").arg(fakeJson.size()).toUtf8();
    reply += fakeJson;
    writeAndFlush(reply);
    m_event.interpreted = QString("Elasticsearch %1 user=%2")
        .arg(lines.value(0).left(80), m_event.username);
}

void HoneypotSession::handleRDP(const QByteArray& data)
{
    if (data.size() >= 11 && data[0] == (char)0x03 && data[1] == (char)0x00) {
        m_event.interpreted = "RDP TPKT/X.224 connection request (RDP scan or BlueKeep probe)";
        m_event.commandsTried.append("rdp-cr");
        QByteArray reply;
        reply.append((char)0x03).append((char)0x00).append((char)0x00).append((char)0x0b);
        reply.append((char)0x06).append((char)0xd0).append((char)0x00).append((char)0x00);
        reply.append((char)0x12).append((char)0x34).append((char)0x00);
        writeAndFlush(reply);
        m_event.phase = HoneypotPhase::PROTOCOL_PROBE;
    } else {
        m_event.interpreted = QString("RDP raw probe: %1 bytes").arg(data.size());
    }
}


HoneypotEngine::HoneypotEngine(QObject* parent) : QObject(parent) {}

HoneypotEngine::~HoneypotEngine() { stop(); }

void HoneypotEngine::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void HoneypotEngine::setAutoIsolation(AutoIsolation* ai)          { m_isolation = ai; }
void HoneypotEngine::setForensicTimeline(ForensicTimeline* t)     { m_timeline = t; }
void HoneypotEngine::setRuleEngine(RuleEngine* r)                 { m_rules = r; }
void HoneypotEngine::setPostExploitLogger(PostExploitLogger* p)   { m_postExploit = p; }

void HoneypotEngine::setAutoBlockThreshold(int t) { m_autoBlockThreshold = t; }
void HoneypotEngine::setMaxSessionsPerIp(int m)   { m_maxSessionsPerIp = m; }
void HoneypotEngine::setSessionTimeoutMs(int ms)  { m_sessionTimeoutMs = ms; }
bool HoneypotEngine::isRunning() const            { return m_running; }


bool HoneypotEngine::spawnListener(ServiceConfig& cfg)
{
    QTcpServer* srv = new QTcpServer(this);
    if (!srv->listen(QHostAddress::Any, cfg.port)) {
        emit logMessage("WARN", QString("[Honeypot] Cannot bind %1 on port %2: %3")
            .arg(cfg.name).arg(cfg.port).arg(srv->errorString()));
        delete srv;
        cfg.active = false;
        return false;
    }
    cfg.server = srv;
    cfg.active = true;
    emit logMessage("INFO", QString("[Honeypot] %1 listener active on port %2").arg(cfg.name).arg(cfg.port));

    QString proto = cfg.name;
    quint16 port = cfg.port;
    QByteArray banner = cfg.banner;
    int timeout = m_sessionTimeoutMs;

    connect(srv, &QTcpServer::newConnection, this, [this, srv, proto, port, banner, timeout]() {
        while (srv->hasPendingConnections()) {
            QTcpSocket* sock = srv->nextPendingConnection();
            if (!sock) continue;
            QString src = sock->peerAddress().toString();

            {
                QMutexLocker lk(&m_mutex);
                if (m_attackers.contains(src) && m_attackers[src].sessionsCount >= m_maxSessionsPerIp) {
                    sock->disconnectFromHost();
                    sock->deleteLater();
                    continue;
                }
            }

            HoneypotSession* sess = new HoneypotSession(sock, proto, port, banner, timeout, this);
            connect(sess, &HoneypotSession::finished, this, &HoneypotEngine::onSessionFinished);
            connect(sess, &HoneypotSession::log, this, [this](const QString& l, const QString& m) {
                emit logMessage(l, m);
            });
            sess->run();
        }
    });
    return true;
}

#define HONEYPOT_ENABLE(name_str, port_def, banner_bytes) \
    do { \
        ServiceConfig c; \
        c.name = name_str; \
        c.port = port; \
        c.banner = banner_bytes; \
        m_services[name_str] = c; \
    } while (0)

void HoneypotEngine::enableSSHHoneypot(quint16 port)
    { HONEYPOT_ENABLE("SSH", port, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"); }
void HoneypotEngine::enableHTTPHoneypot(quint16 port)
    { HONEYPOT_ENABLE("HTTP", port, QByteArray()); }
void HoneypotEngine::enableHTTPSHoneypot(quint16 port)
    { HONEYPOT_ENABLE("HTTPS", port, QByteArray()); }
void HoneypotEngine::enableTelnetHoneypot(quint16 port)
    { HONEYPOT_ENABLE("Telnet", port, "Ubuntu 22.04.3 LTS\r\nlogin: "); }
void HoneypotEngine::enableFTPHoneypot(quint16 port)
    { HONEYPOT_ENABLE("FTP", port, "220 ProFTPD 1.3.7 Server (Welcome) [::ffff:0.0.0.0]\r\n"); }
void HoneypotEngine::enableSMBHoneypot(quint16 port)
    { HONEYPOT_ENABLE("SMB", port, QByteArray()); }
void HoneypotEngine::enableMySQLHoneypot(quint16 port)
    { ServiceConfig c; c.name = "MySQL"; c.port = port;
      QByteArray h; h.append((char)0x4a).append((char)0).append((char)0).append((char)0).append((char)0x0a);
      h.append("5.7.34"); h.append((char)0);
      h.append((char)0x01).append((char)0).append((char)0).append((char)0);
      for (int i = 0; i < 8; i++) h.append((char)('A' + i));
      h.append((char)0); h.append((char)0xff).append((char)0xf7); h.append((char)0x21).append((char)0x02);
      for (int i = 0; i < 23; i++) h.append((char)0);
      c.banner = h; m_services["MySQL"] = c; }
void HoneypotEngine::enableRDPHoneypot(quint16 port)
    { HONEYPOT_ENABLE("RDP", port, QByteArray()); }
void HoneypotEngine::enablePostgresHoneypot(quint16 port)
    { HONEYPOT_ENABLE("Postgres", port, QByteArray()); }
void HoneypotEngine::enableRedisHoneypot(quint16 port)
    { HONEYPOT_ENABLE("Redis", port, QByteArray()); }
void HoneypotEngine::enableElasticHoneypot(quint16 port)
    { HONEYPOT_ENABLE("Elastic", port, QByteArray()); }


void HoneypotEngine::start()
{
    if (m_running) return;
    m_running = true;

    if (m_services.isEmpty()) {
        enableSSHHoneypot(2222);
        enableHTTPHoneypot(8080);
        enableTelnetHoneypot(2323);
        enableFTPHoneypot(2121);
        enableSMBHoneypot(4445);
        enableMySQLHoneypot(33060);
        enableRDPHoneypot(13389);
        enableRedisHoneypot(6380);
        enableElasticHoneypot(9201);
        enablePostgresHoneypot(54320);
    }

    int activated = 0;
    for (auto it = m_services.begin(); it != m_services.end(); ++it) {
        if (spawnListener(it.value())) activated++;
    }
    emit logMessage("INFO", QString("[Honeypot] Started - %1/%2 services live, auto-block at %3 services hit, timeout=%4ms")
        .arg(activated).arg(m_services.size()).arg(m_autoBlockThreshold).arg(m_sessionTimeoutMs));
}

void HoneypotEngine::stop()
{
    m_running = false;
    for (auto& cfg : m_services) {
        if (cfg.server) {
            cfg.server->close();
            cfg.server->deleteLater();
            cfg.server = nullptr;
        }
        cfg.active = false;
    }
}

void HoneypotEngine::onSessionFinished(const HoneypotEvent& evt)
{
    recordEvent(evt);

    HoneypotHit h;
    h.srcIp = evt.srcIp;
    h.port = evt.dstPort;
    h.protocol = evt.protocol;
    h.payloadHex = evt.rawHex;
    h.credentialsTried = evt.username.isEmpty() ? QString() :
        QString("user=%1 pass=%2").arg(evt.username, evt.password);
    h.ts = evt.ts;
    recordHit(h);

    updateAttackerProfile(evt);
    considerAutoBlock(evt.srcIp);
    recordToTimeline(evt);

    if (!evt.username.isEmpty() || !evt.password.isEmpty()) {
        emit credentialCaptured(evt.srcIp, evt.protocol, evt.username, evt.password);
    }
    emit honeypotTriggered(h);
    emit connectionDetected(evt);

    QString sev = evt.commandsTried.size() > 3 ? "WARN" : "INFO";
    if (!evt.username.isEmpty()) sev = "CRIT";
    emit logMessage(sev,
        QString("[Honeypot] %1 hit on port %2 from %3 - %4 cmds, %5 bytes raw, %6")
            .arg(evt.protocol).arg(evt.dstPort).arg(evt.srcIp)
            .arg(evt.commandsTried.size()).arg(evt.rawHex.size() / 2)
            .arg(evt.username.isEmpty() ? "no creds" :
                 QString("CAPTURED user=%1").arg(evt.username)));
}

void HoneypotEngine::recordEvent(const HoneypotEvent& evt)
{
    QMutexLocker lk(&m_mutex);
    m_events.append(evt);
    while (m_events.size() > 5000) m_events.removeFirst();
    m_totalSessions++;
    if (m_services.contains(evt.protocol)) m_services[evt.protocol].hitCount++;
    if (!evt.username.isEmpty()) {
        QString k = evt.protocol + ":" + evt.username + ":" + evt.password;
        m_credentialAttempts[k]++;
        m_totalCredentials++;
    }
    for (const QString& cmd : evt.commandsTried) m_commandFreq[cmd]++;
}

void HoneypotEngine::recordHit(const HoneypotHit& hit)
{
    QMutexLocker lk(&m_mutex);
    m_hits.append(hit);
    while (m_hits.size() > 5000) m_hits.removeFirst();
    m_totalHits++;
}

void HoneypotEngine::updateAttackerProfile(const HoneypotEvent& evt)
{
    QMutexLocker lk(&m_mutex);
    HoneypotAttacker& a = m_attackers[evt.srcIp];
    if (a.srcIp.isEmpty()) {
        a.srcIp = evt.srcIp;
        a.firstSeen = evt.ts;
    }
    a.lastSeen = QDateTime::currentDateTimeUtc();
    a.servicesProbed.insert(evt.protocol);
    a.totalConnections++;
    a.sessionsCount++;
    a.totalBytesReceived += evt.rawHex.size() / 2;
    if (!evt.username.isEmpty()) {
        a.credentialsAttempted++;
        if (!a.allUsernamesTried.contains(evt.username))
            a.allUsernamesTried.append(evt.username);
        if (!evt.password.isEmpty() && !a.allPasswordsTried.contains(evt.password))
            a.allPasswordsTried.append(evt.password);
    }
    for (const QString& c : evt.commandsTried) {
        if (!a.commandsExecuted.contains(c) && a.commandsExecuted.size() < 100)
            a.commandsExecuted.append(c);
    }
}

void HoneypotEngine::considerAutoBlock(const QString& srcIp)
{
    HoneypotAttacker snapshot;
    bool shouldBlock = false;
    QString reason;
    {
        QMutexLocker lk(&m_mutex);
        if (!m_attackers.contains(srcIp)) return;
        HoneypotAttacker& a = m_attackers[srcIp];
        if (a.blocked) return;

        if (a.servicesProbed.size() >= m_autoBlockThreshold) {
            shouldBlock = true;
            reason = QString("hit %1 honeypot services").arg(a.servicesProbed.size());
        } else if (a.credentialsAttempted >= 5) {
            shouldBlock = true;
            reason = QString("%1 credential attempts").arg(a.credentialsAttempted);
        } else if (a.totalConnections >= 20) {
            shouldBlock = true;
            reason = QString("%1 connections to honeypots").arg(a.totalConnections);
        }
        if (shouldBlock) {
            a.blocked = true;
            a.blockReason = reason;
            snapshot = a;
            m_totalAutoBlocks++;
        }
    }

    if (shouldBlock) {
        emit attackerAutoBlocked(srcIp, reason);
        emit logMessage("CRIT",
            QString("[Honeypot] AUTO-BLOCK %1 - %2 (services=%3, creds=%4, conns=%5)")
                .arg(srcIp, reason)
                .arg(snapshot.servicesProbed.size())
                .arg(snapshot.credentialsAttempted)
                .arg(snapshot.totalConnections));
        notifyAutoIsolation(srcIp, reason);
        reportPersistent(srcIp, snapshot);
    }
    if (snapshot.servicesProbed.size() >= m_autoBlockThreshold) {
        emit persistentAttacker(srcIp, snapshot.servicesProbed.size());
    }
}

void HoneypotEngine::notifyAutoIsolation(const QString& srcIp, const QString& reason)
{
    if (m_isolation) {
        m_isolation->isolateDevice(srcIp,
            IsolationMode::LAN_ONLY,
            IsolationReason::PENTEST_TOOL_DETECTED,
            "HoneypotEngine",
            "HIGH",
            QString("Honeypot auto-block: %1").arg(reason));
    }
    QProcess p;
    p.start("nft", {"add", "rule", "inet", "filter", "input",
                    "ip", "saddr", srcIp, "drop",
                    "comment", QString("\"sentinel-honeypot-%1\"").arg(srcIp).toUtf8()});
    p.waitForFinished(2000);
}

void HoneypotEngine::recordToTimeline(const HoneypotEvent& evt)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["protocol"] = evt.protocol;
    meta["dst_port"] = QString::number(evt.dstPort);
    meta["session_ms"] = QString::number(evt.sessionDurationMs);
    meta["commands"] = QString::number(evt.commandsTried.size());
    if (!evt.username.isEmpty()) meta["username"] = evt.username;
    QString severity = evt.commandsTried.size() > 5 ? "MEDIUM" :
                       (!evt.username.isEmpty() ? "HIGH" : "LOW");
    m_timeline->recordEvent("HoneypotEngine", "honeypot_session",
        severity, evt.srcIp, evt.protocol, evt.interpreted, meta);
}

void HoneypotEngine::reportPersistent(const QString& srcIp, const HoneypotAttacker& a)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    f.title = QString("Persistent attacker auto-blocked at honeypot: %1").arg(srcIp);
    f.severity = "HIGH";
    f.phase = "Reconnaissance/CredentialAccess";
    f.affectedComponent = QString("services_probed=%1").arg(QStringList(a.servicesProbed.values()).join(","));
    f.attackChain = QString("Connected to %1 services -> %2 credential attempts -> auto-blocked")
        .arg(a.servicesProbed.size()).arg(a.credentialsAttempted);
    f.postExploitProof = QString("usernames=%1 commands=%2 bytes=%3")
        .arg(a.allUsernamesTried.join(",")).arg(a.commandsExecuted.size()).arg(a.totalBytesReceived);
    f.recommendedFix = "Verify nft rule applied; review for related IPs in same /24";
    f.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(f);
}

QList<HoneypotHit> HoneypotEngine::recentHits(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_hits.size() <= limit) return m_hits;
    return m_hits.mid(m_hits.size() - limit);
}

QList<HoneypotEvent> HoneypotEngine::recentEvents(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_events.size() <= limit) return m_events;
    return m_events.mid(m_events.size() - limit);
}

QList<HoneypotAttacker> HoneypotEngine::attackers() const
{
    QMutexLocker lk(&m_mutex);
    return m_attackers.values();
}

QHash<QString, quint64> HoneypotEngine::credentialAttempts() const
{
    QMutexLocker lk(&m_mutex);
    return m_credentialAttempts;
}

QHash<QString, quint64> HoneypotEngine::commandFrequency() const
{
    QMutexLocker lk(&m_mutex);
    return m_commandFreq;
}

QVariantMap HoneypotEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_hits"]            = (qulonglong)m_totalHits;
    m["total_sessions"]        = (qulonglong)m_totalSessions;
    m["total_credentials"]     = (qulonglong)m_totalCredentials;
    m["total_auto_blocks"]     = (qulonglong)m_totalAutoBlocks;
    m["unique_attackers"]      = m_attackers.size();
    m["history_size"]          = m_hits.size();
    int active = 0; QVariantMap byProto;
    for (auto it = m_services.constBegin(); it != m_services.constEnd(); ++it) {
        if (it.value().active) active++;
        byProto[it.key()] = (qulonglong)it.value().hitCount;
    }
    m["active_listeners"] = active;
    m["by_protocol"]      = byProto;
    int blocked = 0;
    for (const auto& a : m_attackers) if (a.blocked) blocked++;
    m["attackers_blocked"] = blocked;
    return m;
}
