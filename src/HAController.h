// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QUdpSocket>      
#include <QTcpServer>
#include <QVariantMap>
#include <QDateTime>

enum class HAState   { INITIALIZING, ACTIVE, STANDBY, FAULT };
enum class HAMode    { STANDALONE, ACTIVE_PASSIVE, ACTIVE_ACTIVE };
enum class NodeRole  { PRIMARY, SECONDARY };

struct PeerInfo {
    QString   address;
    HAState   state       = HAState::INITIALIZING;
    int       priority    = 100;
    QDateTime lastSeen;
    int       missedBeats = 0;
    QString   version;
    QVariantMap health;
};

class HAController : public QObject {
    Q_OBJECT
public:
    explicit HAController(QObject* parent = nullptr);
    ~HAController();

    void setMode(HAMode);
    void setNodeRole(NodeRole);
    void joinCluster(const QString& clusterId, const QString& peerAddress, quint16 heartbeatPort);
    void leaveCluster();
    void startMonitoring();
    // Restrict HA heartbeat/sync to a specific local address (recommended:
    // a dedicated management interface). Empty = all interfaces (logged warning).
    void setBindAddress(const QString& addr) { m_bindAddress = addr; }
    // Shared secret for HMAC-SHA256 authenticating HA heartbeat/sync. When set,
    // every incoming HA datagram must carry a valid tag and a fresh timestamp or
    // it is dropped — preventing heartbeat spoofing (forced failover/split-brain)
    // and sync poisoning. Falls back to the SENTINEL_HA_SECRET env var.
    void setClusterSecret(const QString& s) { m_clusterSecret = s.toUtf8(); }
    void stopMonitoring();

    HAState  currentState()    const;
    HAMode   currentMode()     const;
    NodeRole currentRole()     const;
    bool     isActive()        const;
    QVariantMap statistics()   const;
    QList<PeerInfo> peers()    const;

signals:
    void stateChanged(HAState newState, HAState oldState);
    void failoverTriggered(const QString& reason);
    void peerJoined(const QString& peerAddress);
    void peerLost(const QString& peerAddress);
    void statisticsUpdated(const QVariantMap& stats);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void heartbeatTimer();
    void checkPeerHealth();
    void onHeartbeatReady();
    void onSyncReady();

private:
    void performStateTransition(HAState newState);
    void sendHeartbeat();
    void handleIncomingHeartbeat(const QString& peerId, const QByteArray& data);
    void handleIncomingStateSync(const QString& peerId, const QByteArray& data);
    void triggerFailover(const QString& reason);
    QByteArray buildHeartbeatPayload() const;
    QByteArray buildSyncPayload(const QVariantMap& state) const;
    QByteArray wrapAuthenticated(const QByteArray& payload) const;     // add HMAC envelope
    bool       unwrapAuthenticated(const QByteArray& datagram, QByteArray& payloadOut) const; // verify+strip

    mutable QMutex  m_mutex;
    HAState         m_state      = HAState::INITIALIZING;
    HAMode          m_mode       = HAMode::STANDALONE;
    NodeRole        m_nodeRole   = NodeRole::PRIMARY;
    QString         m_clusterId;
    int             m_priority   = 100;
    int             m_missedBeatsThreshold = 3;

    QUdpSocket*     m_heartbeatSocket = nullptr;   
    QUdpSocket*     m_syncSocket      = nullptr;   
    quint16         m_heartbeatPort   = 0;
    QString         m_peerAddress;
    QString         m_bindAddress;   // HA bind address; empty = all interfaces (warned)
    QByteArray      m_clusterSecret; // HMAC key for HA messages; empty = legacy unauth (warned)

    QMap<QString, PeerInfo> m_peers;

    QTimer*         m_heartbeatTimer    = nullptr;
    QTimer*         m_healthCheckTimer  = nullptr;
    QTimer*         m_statsTimer        = nullptr;

    qint64          m_failovers         = 0;
    qint64          m_heartbeatsSent    = 0;
    qint64          m_heartbeatsRecv    = 0;
    qint64          m_msgsRejected      = 0;   // HA datagrams dropped: bad HMAC / stale / malformed
    QDateTime       m_stateChangedAt;
};
