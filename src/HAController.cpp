// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "HAController.h"
#include <QNetworkDatagram>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QHostAddress>
#include <QDateTime>
#include <QCryptographicHash>
#include <QMessageAuthenticationCode>
#include <QThread>
#include <QMutexLocker>

HAController::HAController(QObject* parent) : QObject(parent)
{

    m_heartbeatSocket = new QUdpSocket(this);
    m_syncSocket      = new QUdpSocket(this);

    connect(m_heartbeatSocket, &QUdpSocket::readyRead, this, &HAController::onHeartbeatReady);
    connect(m_syncSocket,      &QUdpSocket::readyRead, this, &HAController::onSyncReady);

    m_heartbeatTimer = new QTimer(this);
    m_heartbeatTimer->setInterval(1000);  
    connect(m_heartbeatTimer, &QTimer::timeout, this, &HAController::heartbeatTimer);

    m_healthCheckTimer = new QTimer(this);
    m_healthCheckTimer->setInterval(3000);  
    connect(m_healthCheckTimer, &QTimer::timeout, this, &HAController::checkPeerHealth);

    m_statsTimer = new QTimer(this);
    m_statsTimer->setInterval(10000);
    connect(m_statsTimer, &QTimer::timeout, this,
            [this]{ emit statisticsUpdated(statistics()); });
    m_statsTimer->start();

    performStateTransition(HAState::INITIALIZING);
}

HAController::~HAController()
{
    stopMonitoring();
    leaveCluster();
    
}

void HAController::setMode(HAMode mode)
{
    QMutexLocker lk(&m_mutex);
    m_mode = mode;
    if (mode == HAMode::STANDALONE) {
        lk.unlock();
        leaveCluster();
    }
}

void HAController::setNodeRole(NodeRole role)
{
    QMutexLocker lk(&m_mutex);
    m_nodeRole = role;
    m_priority = (role == NodeRole::PRIMARY) ? 200 : 100;
}

void HAController::joinCluster(const QString& clusterId, const QString& peerAddress,
                                quint16 heartbeatPort)
{
    QMutexLocker lk(&m_mutex);
    m_clusterId    = clusterId;
    m_peerAddress  = peerAddress;
    m_heartbeatPort= heartbeatPort;

    // Fall back to the env var if no secret was set programmatically.
    if (m_clusterSecret.isEmpty() && qEnvironmentVariableIsSet("SENTINEL_HA_SECRET"))
        m_clusterSecret = qgetenv("SENTINEL_HA_SECRET");
    if (m_clusterSecret.isEmpty()) {
        emit logMessage("WARN", "[HA] No cluster secret set (SENTINEL_HA_SECRET) — heartbeats/sync are "
                                "UNAUTHENTICATED and spoofable. Set a shared secret for production HA.");
    } else {
        emit logMessage("INFO", "[HA] Heartbeat/sync authenticated with HMAC-SHA256 + replay window.");
    }

    // Hardening: HA heartbeat/sync is sensitive — an attacker who can reach
    // these UDP ports could spoof heartbeats or inject sync data, and the
    // messages are not authenticated. Bind to a specific local address when one
    // is configured (m_bindAddress) instead of all interfaces, and warn that HA
    // must run on a trusted, isolated management network. See HARDENING.md.
    const QHostAddress bindAddr = m_bindAddress.isEmpty()
        ? QHostAddress(QHostAddress::Any)
        : QHostAddress(m_bindAddress);
    if (m_bindAddress.isEmpty()) {
        emit logMessage("WARN", "[HA] heartbeat/sync binding to ALL interfaces and is "
                                "UNAUTHENTICATED — run HA only on a trusted, isolated "
                                "management network, or set a specific bind address.");
    }

    if (m_heartbeatSocket->state() != QAbstractSocket::BoundState) {
        if (!m_heartbeatSocket->bind(bindAddr, heartbeatPort,
                                      QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
            emit logMessage("WARN", QString("[HA] Failed to bind heartbeat port %1: %2")
                            .arg(heartbeatPort).arg(m_heartbeatSocket->errorString()));
        } else {
            emit logMessage("INFO", QString("[HA] Heartbeat socket bound on %1:%2")
                            .arg(bindAddr.toString()).arg(heartbeatPort));
        }
    }

    quint16 syncPort = heartbeatPort + 1;
    if (m_syncSocket->state() != QAbstractSocket::BoundState) {
        if (!m_syncSocket->bind(bindAddr, syncPort,
                                 QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
            emit logMessage("WARN", QString("[HA] Failed to bind sync port %1: %2")
                            .arg(syncPort).arg(m_syncSocket->errorString()));
        } else {
            emit logMessage("INFO", QString("[HA] Sync socket bound on %1:%2")
                            .arg(bindAddr.toString()).arg(syncPort));
        }
    }

    PeerInfo peer;
    peer.address  = peerAddress;
    peer.state    = HAState::INITIALIZING;
    peer.lastSeen = QDateTime::currentDateTime();
    m_peers[peerAddress] = peer;

    lk.unlock();
    emit peerJoined(peerAddress);
    emit logMessage("INFO", QString("[HA] Joined cluster '%1', peer: %2").arg(clusterId, peerAddress));
}

void HAController::leaveCluster()
{
    QMutexLocker lk(&m_mutex);
    if (m_heartbeatSocket->state() == QAbstractSocket::BoundState)
        m_heartbeatSocket->close();
    if (m_syncSocket->state() == QAbstractSocket::BoundState)
        m_syncSocket->close();
    m_peers.clear();
    m_clusterId.clear();
    lk.unlock();
    performStateTransition(HAState::INITIALIZING);
}

void HAController::startMonitoring()
{
    m_heartbeatTimer->start();
    m_healthCheckTimer->start();
    
    NodeRole role = [this]{ QMutexLocker lk(&m_mutex); return m_nodeRole; }();
    performStateTransition(role == NodeRole::PRIMARY ? HAState::ACTIVE : HAState::STANDBY);
    emit logMessage("INFO", QString("[HA] Monitoring started — node is %1")
                    .arg(currentState() == HAState::ACTIVE ? "ACTIVE" : "STANDBY"));
}

void HAController::stopMonitoring()
{
    m_heartbeatTimer->stop();
    m_healthCheckTimer->stop();
}

void HAController::heartbeatTimer()
{
    sendHeartbeat();
}

void HAController::sendHeartbeat()
{
    QMutexLocker lk(&m_mutex);
    if (m_peerAddress.isEmpty()) return;
    QByteArray payload = wrapAuthenticated(buildHeartbeatPayload());
    m_heartbeatSocket->writeDatagram(payload, QHostAddress(m_peerAddress), m_heartbeatPort);
    m_heartbeatsSent++;
}

QByteArray HAController::buildHeartbeatPayload() const
{
    QJsonObject hb{
        {"cluster_id",   m_clusterId},
        {"state",        static_cast<int>(m_state)},
        {"role",         static_cast<int>(m_nodeRole)},
        {"priority",     m_priority},
        {"timestamp",    QDateTime::currentDateTime().toString(Qt::ISODate)},
        {"version",      "4.0"},
    };
    return QJsonDocument(hb).toJson(QJsonDocument::Compact);
}

// Wrap an HA payload in an authenticated envelope {"p":<base64>,"m":<hmac-hex>}.
// With no cluster secret we send the bare payload (legacy mode, warned at join).
QByteArray HAController::wrapAuthenticated(const QByteArray& payload) const
{
    if (m_clusterSecret.isEmpty()) return payload;
    const QByteArray mac = QMessageAuthenticationCode::hash(
        payload, m_clusterSecret, QCryptographicHash::Sha256).toHex();
    QJsonObject env{ {"p", QString::fromLatin1(payload.toBase64())},
                     {"m", QString::fromLatin1(mac)} };
    return QJsonDocument(env).toJson(QJsonDocument::Compact);
}

// Verify + strip the envelope. Returns false (caller drops the datagram) on any
// tampering. With no secret we accept the bare payload (legacy mode).
bool HAController::unwrapAuthenticated(const QByteArray& datagram, QByteArray& payloadOut) const
{
    if (m_clusterSecret.isEmpty()) { payloadOut = datagram; return true; }
    const QJsonDocument env = QJsonDocument::fromJson(datagram);
    if (!env.isObject()) return false;
    const QByteArray payload = QByteArray::fromBase64(env.object().value("p").toString().toLatin1());
    const QByteArray gotMac  = env.object().value("m").toString().toLatin1();
    const QByteArray wantMac = QMessageAuthenticationCode::hash(
        payload, m_clusterSecret, QCryptographicHash::Sha256).toHex();
    if (gotMac.size() != wantMac.size() || gotMac.isEmpty()) return false;
    int diff = 0;                                  // constant-time compare
    for (int i = 0; i < gotMac.size(); ++i) diff |= (gotMac[i] ^ wantMac[i]);
    if (diff != 0) return false;
    payloadOut = payload;
    return true;
}

void HAController::onHeartbeatReady()
{
    while (m_heartbeatSocket->hasPendingDatagrams()) {
        QNetworkDatagram dg = m_heartbeatSocket->receiveDatagram();
        handleIncomingHeartbeat(dg.senderAddress().toString(), dg.data());
    }
}

void HAController::onSyncReady()
{
    while (m_syncSocket->hasPendingDatagrams()) {
        QNetworkDatagram dg = m_syncSocket->receiveDatagram();
        handleIncomingStateSync(dg.senderAddress().toString(), dg.data());
    }
}

void HAController::handleIncomingHeartbeat(const QString& peerId, const QByteArray& data)
{
    QByteArray payload;
    if (!unwrapAuthenticated(data, payload)) { m_msgsRejected++; return; }   // bad HMAC → drop
    QJsonDocument doc = QJsonDocument::fromJson(payload);
    if (!doc.isObject()) { m_msgsRejected++; return; }
    QJsonObject hb = doc.object();

    // Replay window: reject heartbeats whose timestamp is too old/future-dated so a
    // captured valid beat can't be replayed to force a state change.
    if (!m_clusterSecret.isEmpty()) {
        const QDateTime ts = QDateTime::fromString(hb["timestamp"].toString(), Qt::ISODate);
        if (!ts.isValid() || qAbs(ts.msecsTo(QDateTime::currentDateTime())) > 10000) { m_msgsRejected++; return; }
    }
    // Heartbeat must belong to OUR cluster.
    if (hb["cluster_id"].toString() != m_clusterId) { m_msgsRejected++; return; }

    QMutexLocker lk(&m_mutex);
    if (!m_peers.contains(peerId)) {
        PeerInfo newPeer;
        newPeer.address = peerId;
        m_peers[peerId] = newPeer;
        lk.unlock();
        emit peerJoined(peerId);
        lk.relock();
    }

    auto& peer          = m_peers[peerId];
    peer.lastSeen       = QDateTime::currentDateTime();
    peer.state          = static_cast<HAState>(hb["state"].toInt());
    peer.priority       = hb["priority"].toInt(100);
    peer.missedBeats    = 0;
    peer.version        = hb["version"].toString();
    m_heartbeatsRecv++;

    if (peer.priority > m_priority &&
        peer.state == HAState::ACTIVE &&
        m_state   == HAState::ACTIVE &&
        m_nodeRole == NodeRole::SECONDARY) {
        lk.unlock();
        performStateTransition(HAState::STANDBY);
        emit logMessage("INFO", "[HA] Yielding ACTIVE to higher-priority peer");
    }
}

void HAController::handleIncomingStateSync(const QString& peerId, const QByteArray& data)
{
    QByteArray payload;
    if (!unwrapAuthenticated(data, payload)) { m_msgsRejected++; return; }   // bad HMAC → drop
    QJsonDocument doc = QJsonDocument::fromJson(payload);
    if (!doc.isObject()) { m_msgsRejected++; return; }

    QMutexLocker lk(&m_mutex);
    if (m_state == HAState::STANDBY) {
        
        emit logMessage("INFO", QString("[HA] State sync received from %1").arg(peerId));
    }
}

void HAController::checkPeerHealth()
{
    QMutexLocker lk(&m_mutex);
    QDateTime now = QDateTime::currentDateTime();

    for (auto& peer : m_peers) {
        qint64 elapsed = peer.lastSeen.msecsTo(now);
        if (elapsed > 3000) {  
            peer.missedBeats++;
            if (peer.missedBeats >= m_missedBeatsThreshold) {
                peer.state = HAState::FAULT;
                QString reason = QString("Peer %1 missed %2 heartbeats")
                                 .arg(peer.address).arg(peer.missedBeats);
                lk.unlock();
                emit peerLost(peer.address);
                triggerFailover(reason);
                return;
            }
        }
    }
}

void HAController::triggerFailover(const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    if (m_state == HAState::ACTIVE) return;  
    lk.unlock();

    emit logMessage("CRIT", "[HA] FAILOVER: " + reason);
    performStateTransition(HAState::ACTIVE);

    QMutexLocker lk2(&m_mutex);
    m_failovers++;
    emit failoverTriggered(reason);
}

void HAController::performStateTransition(HAState newState)
{
    QMutexLocker lk(&m_mutex);
    HAState old = m_state;
    if (old == newState) return;
    m_state          = newState;
    m_stateChangedAt = QDateTime::currentDateTime();
    lk.unlock();

    static const QMap<HAState,QString> stateNames = {
        {HAState::INITIALIZING,"INITIALIZING"},
        {HAState::ACTIVE,      "ACTIVE"},
        {HAState::STANDBY,     "STANDBY"},
        {HAState::FAULT,       "FAULT"},
    };
    emit logMessage("INFO", QString("[HA] State: %1 → %2")
                    .arg(stateNames.value(old)).arg(stateNames.value(newState)));
    emit stateChanged(newState, old);
}

QByteArray HAController::buildSyncPayload(const QVariantMap& state) const
{
    return QJsonDocument(QJsonObject::fromVariantMap(state))
           .toJson(QJsonDocument::Compact);
}

HAState  HAController::currentState() const { QMutexLocker lk(&m_mutex); return m_state; }
HAMode   HAController::currentMode()  const { QMutexLocker lk(&m_mutex); return m_mode; }
NodeRole HAController::currentRole()  const { QMutexLocker lk(&m_mutex); return m_nodeRole; }
bool     HAController::isActive()     const { QMutexLocker lk(&m_mutex); return m_state == HAState::ACTIVE; }

QList<PeerInfo> HAController::peers() const
{
    QMutexLocker lk(&m_mutex);
    return m_peers.values();
}

QVariantMap HAController::statistics() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList peerList;
    for (const PeerInfo& p : m_peers)
        peerList.append(QVariantMap{
            {"address",      p.address},
            {"state",        (int)p.state},
            {"priority",     p.priority},
            {"missed_beats", p.missedBeats},
            {"last_seen",    p.lastSeen.toString(Qt::ISODate)},
        });
    return {
        {"state",             (int)m_state},
        {"mode",              (int)m_mode},
        {"role",              (int)m_nodeRole},
        {"priority",          m_priority},
        {"cluster_id",        m_clusterId},
        {"failovers",         m_failovers},
        {"heartbeats_sent",   m_heartbeatsSent},
        {"heartbeats_recv",   m_heartbeatsRecv},
        {"msgs_rejected",     m_msgsRejected},          // bad-HMAC / stale / wrong-cluster drops
        {"authenticated",     !m_clusterSecret.isEmpty()},
        {"peers",             peerList},
        {"state_changed_at",  m_stateChangedAt.toString(Qt::ISODate)},
    };
}
