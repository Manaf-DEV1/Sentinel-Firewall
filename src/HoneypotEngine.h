#pragma once
#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QSet>
#include <QTimer>

class FirewallEngine;
class AutoIsolation;
class ForensicTimeline;
class RuleEngine;
class PostExploitLogger;

enum class HoneypotPhase {
    INITIAL_CONNECT,
    BANNER_SENT,
    AWAITING_USER,
    AWAITING_PASS,
    POST_AUTH,
    PROTOCOL_PROBE,
    DROPPED
};

struct HoneypotEvent {
    QString id;
    QString srcIp;
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    QString protocol;
    QString sessionId;
    QString rawHex;
    QString interpreted;
    QString username;
    QString password;
    QStringList commandsTried;
    HoneypotPhase phase = HoneypotPhase::INITIAL_CONNECT;
    qint64 sessionDurationMs = 0;
    bool resultedInBlock = false;
    QDateTime ts;
};

struct HoneypotHit {
    QString srcIp;
    int     port = 0;
    QString protocol;
    QString payloadHex;
    QString credentialsTried;
    QDateTime ts;
};

struct HoneypotAttacker {
    QString srcIp;
    QSet<QString> servicesProbed;
    int totalConnections = 0;
    int credentialsAttempted = 0;
    QStringList allUsernamesTried;
    QStringList allPasswordsTried;
    QStringList commandsExecuted;
    QDateTime firstSeen;
    QDateTime lastSeen;
    bool blocked = false;
    QString blockReason;
    qint64 totalBytesReceived = 0;
    int sessionsCount = 0;
};


class HoneypotSession : public QObject {
    Q_OBJECT
public:
    explicit HoneypotSession(QTcpSocket* sock, const QString& protocol,
                             quint16 port, const QByteArray& banner,
                             int timeoutMs, QObject* parent = nullptr);
    ~HoneypotSession();

    void run();

signals:
    void finished(const HoneypotEvent& evt);
    void log(const QString& level, const QString& msg);

private slots:
    void onReadyRead();
    void onDisconnected();
    void onTimeout();

private:
    void handleSSH(const QByteArray& data);
    void handleHTTP(const QByteArray& data);
    void handleFTP(const QByteArray& data);
    void handleTelnet(const QByteArray& data);
    void handleMySQL(const QByteArray& data);
    void handleSMB(const QByteArray& data);
    void handleRedis(const QByteArray& data);
    void handlePostgres(const QByteArray& data);
    void handleElastic(const QByteArray& data);
    void handleHTTPS(const QByteArray& data);
    void handleRDP(const QByteArray& data);
    void writeAndFlush(const QByteArray& reply);
    void finalize();

    QTcpSocket*  m_sock;
    QString      m_protocol;
    quint16      m_port;
    QByteArray   m_banner;
    QByteArray   m_buffer;
    HoneypotEvent m_event;
    bool          m_finalized = false;
    int           m_timeoutMs;
    QTimer*       m_timer = nullptr;
    int           m_readsCount = 0;
    int           m_authStage = 0;
};


class HoneypotEngine : public QObject {
    Q_OBJECT
public:
    explicit HoneypotEngine(QObject* parent = nullptr);
    ~HoneypotEngine();

    void setFirewallEngine(FirewallEngine* fw);
    void setAutoIsolation(AutoIsolation* ai);
    void setForensicTimeline(ForensicTimeline* t);
    void setRuleEngine(RuleEngine* r);
    void setPostExploitLogger(PostExploitLogger* p);

    void enableSSHHoneypot(quint16 port = 2222);
    void enableHTTPHoneypot(quint16 port = 8080);
    void enableTelnetHoneypot(quint16 port = 2323);
    void enableFTPHoneypot(quint16 port = 2121);
    void enableSMBHoneypot(quint16 port = 4445);
    void enableMySQLHoneypot(quint16 port = 33060);
    void enableRDPHoneypot(quint16 port = 13389);
    void enableHTTPSHoneypot(quint16 port = 8453);
    void enablePostgresHoneypot(quint16 port = 54320);
    void enableRedisHoneypot(quint16 port = 6380);
    void enableElasticHoneypot(quint16 port = 9201);

    void setAutoBlockThreshold(int servicesHitThreshold);
    void setMaxSessionsPerIp(int max);
    void setSessionTimeoutMs(int ms);

    void start();
    void stop();
    bool isRunning() const;

    QList<HoneypotHit> recentHits(int limit = 200) const;
    QList<HoneypotEvent> recentEvents(int limit = 200) const;
    QList<HoneypotAttacker> attackers() const;
    QHash<QString, quint64> credentialAttempts() const;
    QHash<QString, quint64> commandFrequency() const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void honeypotTriggered(const HoneypotHit& hit);
    void connectionDetected(const HoneypotEvent& e);
    void credentialCaptured(const QString& srcIp, const QString& service,
                            const QString& user, const QString& pass);
    void persistentAttacker(const QString& srcIp, int servicesHit);
    void attackerAutoBlocked(const QString& srcIp, const QString& reason);

private slots:
    void onSessionFinished(const HoneypotEvent& evt);

private:
    struct ServiceConfig {
        QString name;
        quint16 port = 0;
        QByteArray banner;
        bool active = false;
        QTcpServer* server = nullptr;
        quint64 hitCount = 0;
    };

    bool spawnListener(ServiceConfig& cfg);
    void recordEvent(const HoneypotEvent& evt);
    void recordHit(const HoneypotHit& hit);
    void updateAttackerProfile(const HoneypotEvent& evt);
    void considerAutoBlock(const QString& srcIp);
    void notifyAutoIsolation(const QString& srcIp, const QString& reason);
    void recordToTimeline(const HoneypotEvent& evt);
    void reportPersistent(const QString& srcIp, const HoneypotAttacker& a);

    bool m_running = false;
    int  m_autoBlockThreshold = 3;
    int  m_maxSessionsPerIp = 50;
    int  m_sessionTimeoutMs = 30000;

    FirewallEngine*     m_fw = nullptr;
    AutoIsolation*      m_isolation = nullptr;
    ForensicTimeline*   m_timeline = nullptr;
    RuleEngine*         m_rules = nullptr;
    PostExploitLogger*  m_postExploit = nullptr;

    mutable QMutex m_mutex;
    QHash<QString, ServiceConfig>  m_services;
    QList<HoneypotEvent>           m_events;
    QList<HoneypotHit>             m_hits;
    QHash<QString, HoneypotAttacker> m_attackers;
    QHash<QString, quint64>        m_credentialAttempts;
    QHash<QString, quint64>        m_commandFreq;
    qint64 m_totalHits = 0;
    qint64 m_totalSessions = 0;
    qint64 m_totalCredentials = 0;
    qint64 m_totalAutoBlocks = 0;
};
