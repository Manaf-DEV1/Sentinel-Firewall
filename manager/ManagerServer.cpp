// ============================================================================
//  SentinelManager — ManagerServer
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "ManagerServer.h"
#include "FleetStore.h"
#include <QTcpSocket>
#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUrlQuery>

static const char* kConsoleHtml = R"HTML(<!doctype html><html><head><meta charset=utf-8>
<title>SentinelManager — Fleet Console</title><style>
body{font-family:system-ui,Arial;margin:24px;background:#0f1419;color:#d8dee9}
h1{color:#4aa3df;font-size:20px}table{border-collapse:collapse;width:100%;margin-top:12px}
th,td{border:1px solid #2a3340;padding:6px 10px;text-align:left;font-size:13px}
th{background:#1a2230}.on{color:#2ecc71}.off{color:#e74c3c}
input,button{padding:6px;margin:3px;background:#1a2230;color:#d8dee9;border:1px solid #2a3340;border-radius:3px}
button{cursor:pointer}.bar{margin:10px 0}</style></head><body>
<h1>SentinelManager — Fleet Console</h1>
<div class=bar>Admin token: <input id=tok size=40 placeholder="admin token">
<button onclick="save()">Save</button> <span id=health></span></div>
<div class=bar>Policy name: <input id=pn placeholder="baseline-strict">
JSON body: <input id=pb size=40 placeholder='{"engines":{"honeypot":true}}'>
<button onclick="mkpolicy()">Create+assign to ALL</button></div>
<table id=t><thead><tr><th>Appliance</th><th>Host</th><th>Ver</th><th>Online</th>
<th>Last seen</th><th>Threats blocked</th><th>Policy</th></tr></thead><tbody></tbody></table>
<script>
function tok(){return localStorage.getItem('mtok')||''}
function save(){localStorage.setItem('mtok',document.getElementById('tok').value);load()}
function hdr(){return {'Authorization':'Bearer '+tok()}}
async function load(){
 try{
  let h=await (await fetch('/api/v1/manager/health',{headers:hdr()})).json();
  document.getElementById('health').textContent=' — '+h.appliances_online+'/'+h.appliances_total+' online, '+h.policies+' policies';
  let a=await (await fetch('/api/v1/manager/appliances',{headers:hdr()})).json();
  let b=document.querySelector('#t tbody');b.innerHTML='';
  (a.appliances||[]).forEach(x=>{let r=b.insertRow();
   r.innerHTML='<td>'+x.id.slice(0,12)+'</td><td>'+(x.hostname||'')+'</td><td>'+(x.version||'')+'</td>'+
   '<td class="'+(x.online?'on':'off')+'">'+(x.online?'online':'offline')+'</td><td>'+(x.last_seen||'')+'</td>'+
   '<td>'+(x.threats_blocked||0)+'</td><td>'+(x.policy_id||'—')+'</td>';});
 }catch(e){document.getElementById('health').textContent=' — error (check admin token)';}
}
async function mkpolicy(){
 let body={};try{body=JSON.parse(document.getElementById('pb').value||'{}')}catch(e){alert('bad JSON');return}
 let p=await (await fetch('/api/v1/manager/policies',{method:'POST',headers:hdr(),
   body:JSON.stringify({name:document.getElementById('pn').value,body:body})})).json();
 if(p.policy_id){await fetch('/api/v1/manager/assign',{method:'POST',headers:hdr(),
   body:JSON.stringify({appliance_id:'*',policy_id:p.policy_id})});load();}
}
document.getElementById('tok').value=tok();load();setInterval(load,10000);
</script></body></html>)HTML";

ManagerServer::ManagerServer(FleetStore* store, QObject* parent)
    : QObject(parent), m_store(store) {}

void ManagerServer::setAdminToken(const QString& t) { m_adminToken = t; }

bool ManagerServer::listen(quint16 port, const QString& bindAddress)
{
    m_server = new QTcpServer(this);
    connect(m_server, &QTcpServer::newConnection, this, &ManagerServer::onNewConnection);
    const QHostAddress addr = bindAddress.isEmpty() ? QHostAddress(QHostAddress::Any)
                                                    : QHostAddress(bindAddress);
    if (!m_server->listen(addr, port)) {
        emit logMessage("ERROR", QString("[Manager] Failed to listen on %1:%2 — %3")
                        .arg(addr.toString()).arg(port).arg(m_server->errorString()));
        return false;
    }
    emit logMessage("INFO", QString("[Manager] Listening on %1:%2").arg(addr.toString()).arg(port));
    return true;
}

void ManagerServer::onNewConnection()
{
    while (m_server->hasPendingConnections()) {
        QTcpSocket* sock = m_server->nextPendingConnection();
        connect(sock, &QTcpSocket::readyRead,    this, [this, sock]() { onReadyRead(sock); });
        connect(sock, &QTcpSocket::disconnected,  this, [this, sock]() {
            m_buffers.remove(sock); sock->deleteLater();
        });
    }
}

QString ManagerServer::bearer(const QHash<QString,QString>& headers)
{
    const QString a = headers.value("authorization");
    if (a.startsWith("Bearer ", Qt::CaseInsensitive)) return a.mid(7).trimmed();
    return headers.value("x-admin-token");
}

bool ManagerServer::adminAuthorized(const QHash<QString,QString>& headers) const
{
    if (m_adminToken.isEmpty()) return false;          // no token configured ⇒ deny
    const QByteArray a = bearer(headers).toUtf8(), b = m_adminToken.toUtf8();
    if (a.size() != b.size()) return false;
    int diff = 0; for (int i = 0; i < a.size(); ++i) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

void ManagerServer::onReadyRead(QTcpSocket* sock)
{
    QByteArray& buf = m_buffers[sock];
    buf += sock->readAll();
    if (buf.size() > 4 * 1024 * 1024) { sock->disconnectFromHost(); return; }   // 4MB cap

    const int hdrEnd = buf.indexOf("\r\n\r\n");
    if (hdrEnd < 0) return;                              // headers incomplete — wait

    const QByteArray head = buf.left(hdrEnd);
    const QList<QByteArray> lines = head.split('\n');
    if (lines.isEmpty()) { sock->disconnectFromHost(); return; }
    const QList<QByteArray> rl = lines.first().trimmed().split(' ');
    if (rl.size() < 2) { sock->disconnectFromHost(); return; }
    const QString method = QString::fromLatin1(rl[0]).toUpper();
    const QString rawPath = QString::fromLatin1(rl[1]);

    QHash<QString,QString> headers;
    for (int i = 1; i < lines.size(); ++i) {
        const QByteArray l = lines[i].trimmed();
        const int c = l.indexOf(':');
        if (c > 0) headers.insert(QString::fromLatin1(l.left(c)).trimmed().toLower(),
                                  QString::fromLatin1(l.mid(c + 1)).trimmed());
    }
    const int contentLen = headers.value("content-length").toInt();
    const int bodyStart = hdrEnd + 4;
    if (buf.size() - bodyStart < contentLen) return;     // body incomplete — wait
    const QByteArray body = buf.mid(bodyStart, contentLen);
    m_buffers.remove(sock);                              // one request per connection (close after)

    const Reply r = route(method, rawPath, body, headers);

    static const QHash<int, QByteArray> reason{
        {200,"OK"},{400,"Bad Request"},{401,"Unauthorized"},{403,"Forbidden"},
        {404,"Not Found"},{500,"Internal Server Error"}};
    QByteArray resp = "HTTP/1.1 " + QByteArray::number(r.code) + " " +
                      reason.value(r.code, "OK") + "\r\n";
    resp += "Content-Type: "   + r.contentType + "\r\n";
    resp += "Content-Length: " + QByteArray::number(r.body.size()) + "\r\n";
    resp += "Connection: close\r\n\r\n";
    resp += r.body;
    sock->write(resp);
    sock->flush();
    sock->disconnectFromHost();
}

static ManagerServer::Reply jsonReply(int code, const QJsonObject& o)
{
    ManagerServer::Reply r; r.code = code;
    r.body = QJsonDocument(o).toJson(QJsonDocument::Compact);
    return r;
}

ManagerServer::Reply ManagerServer::route(const QString& method, const QString& rawPath,
                                          const QByteArray& body, const QHash<QString,QString>& headers)
{
    QString path = rawPath;
    QUrlQuery query;
    const int q = rawPath.indexOf('?');
    if (q >= 0) { path = rawPath.left(q); query = QUrlQuery(rawPath.mid(q + 1)); }

    const QJsonObject in = QJsonDocument::fromJson(body).object();

    // ── operator console ──
    if (method == "GET" && (path == "/" || path == "/index.html")) {
        Reply r; r.contentType = "text/html; charset=utf-8"; r.body = QByteArray(kConsoleHtml);
        return r;
    }

    // ── appliance-facing fleet contract (no admin token) ──
    if (method == "POST" && path == "/api/v1/fleet/enroll") {
        const QString token = in.value("token").toString();
        if (!m_store->validateEnrollToken(token))
            return jsonReply(401, {{"error","invalid enrollment token"}});
        const QString id = in.value("appliance_id").toString();
        if (id.isEmpty()) return jsonReply(400, {{"error","appliance_id required"}});
        const QString key = m_store->enroll(id, in.value("hostname").toString(),
                                            in.value("version").toString());
        emit logMessage("INFO", "[Manager] Enrolled appliance " + id.left(12));
        return jsonReply(200, {{"appliance_id", id}, {"appliance_key", key}});
    }
    if (method == "POST" && path == "/api/v1/fleet/heartbeat") {
        const QString id = in.value("appliance_id").toString();
        if (!m_store->authenticate(id, bearer(headers)))
            return jsonReply(401, {{"error","unauthorized"}});
        m_store->recordHeartbeat(id, in.value("status").toObject().toVariantMap());
        const bool hasPolicy = !m_store->policyFor(id).isEmpty();
        return jsonReply(200, {{"ok", true}, {"policy_available", hasPolicy}});
    }
    if (method == "GET" && path == "/api/v1/fleet/policy") {
        const QString id = query.queryItemValue("appliance_id");
        if (!m_store->authenticate(id, bearer(headers)))
            return jsonReply(401, {{"error","unauthorized"}});
        const QVariantMap p = m_store->policyFor(id);
        if (p.isEmpty()) { Reply r; r.code = 204; r.body = QByteArray(); return r; }
        return jsonReply(200, QJsonObject::fromVariantMap(p));
    }

    // ── operator API (admin token required) ──
    const bool isManagerApi = path.startsWith("/api/v1/manager/");
    if (isManagerApi && !adminAuthorized(headers))
        return jsonReply(403, {{"error","admin token required"}});

    if (method == "GET" && path == "/api/v1/manager/appliances")
        return jsonReply(200, {{"appliances", QJsonArray::fromVariantList(m_store->appliances())}});
    if (method == "GET" && path == "/api/v1/manager/appliance")
        return jsonReply(200, QJsonObject::fromVariantMap(m_store->appliance(query.queryItemValue("id"))));
    if (method == "GET" && path == "/api/v1/manager/policies")
        return jsonReply(200, {{"policies", QJsonArray::fromVariantList(m_store->policies())}});
    if (method == "GET" && path == "/api/v1/manager/health")
        return jsonReply(200, QJsonObject::fromVariantMap(m_store->health()));
    if (method == "POST" && path == "/api/v1/manager/policies") {
        const QString name = in.value("name").toString();
        if (name.isEmpty()) return jsonReply(400, {{"error","name required"}});
        const QString pid = m_store->upsertPolicy(name, in.value("body").toObject().toVariantMap());
        return jsonReply(200, {{"policy_id", pid}});
    }
    if (method == "POST" && path == "/api/v1/manager/assign") {
        const bool ok = m_store->assignPolicy(in.value("appliance_id").toString(),
                                              in.value("policy_id").toString());
        return jsonReply(ok ? 200 : 400, {{"status", ok ? "assigned" : "not_found"}});
    }

    return jsonReply(404, {{"error","not found"}});
}

