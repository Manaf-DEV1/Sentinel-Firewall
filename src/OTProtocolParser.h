#pragma once
#include <QObject>
#include <QString>
#include <QStringList>
#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <QList>

enum class OTProtocol {
    UNKNOWN, MODBUS_TCP, DNP3, IEC_61850_MMS, IEC_104, ETHERNET_IP, S7COMM, BACNET, OPC_UA, PROFINET
};

enum class OTSeverity { INFO, LOW, MEDIUM, HIGH, CRITICAL };

struct OTEvent {
    QString id;
    OTProtocol protocol;
    OTSeverity severity;
    QString srcIp;
    QString dstIp;
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    quint8  unitId = 0;
    quint8  functionCode = 0;
    QString functionName;
    quint16 referenceAddress = 0;
    quint16 quantity = 0;
    QString operation;
    QString anomaly;
    bool    blocked = false;
    QString rawHex;
    QDateTime timestamp;
};

struct OTAssetProfile {
    QString deviceIp;
    OTProtocol protocol;
    QString deviceType;
    QString vendor;
    QString firmware;
    QStringList commonFunctions;
    QHash<quint16, int> registerAccessFreq;
    QDateTime firstSeen;
    QDateTime lastSeen;
    int commandCount = 0;
    int writeCount = 0;
    int readCount = 0;
    int anomalyCount = 0;
};

class OTProtocolParser : public QObject {
    Q_OBJECT
public:
    explicit OTProtocolParser(QObject* parent = nullptr);
    ~OTProtocolParser();

    void start();
    void stop();
    bool isRunning() const;

    OTEvent inspectPacket(const QString& srcIp, const QString& dstIp,
                          quint16 srcPort, quint16 dstPort,
                          const QByteArray& payload);

    OTProtocol detectProtocol(quint16 dstPort, const QByteArray& payload) const;
    OTEvent parseModbusTCP(const QByteArray& payload) const;
    OTEvent parseDNP3(const QByteArray& payload) const;
    OTEvent parseIEC104(const QByteArray& payload) const;
    OTEvent parseS7Comm(const QByteArray& payload) const;
    OTEvent parseEthernetIP(const QByteArray& payload) const;
    OTEvent parseBACnet(const QByteArray& payload) const;

    QList<OTEvent>      recentEvents(int limit = 100) const;
    QList<OTAssetProfile> assets() const;

    void setProtectMode(bool enabled);
    void allowFunction(OTProtocol p, quint8 fc);
    void denyFunction(OTProtocol p, quint8 fc);

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void otEventDetected(const OTEvent& e);
    void otAnomalyBlocked(const OTEvent& e);

private:
    void   updateAssetProfile(const QString& ip, const OTEvent& e);
    void   detectAnomalies(OTEvent& e);
    bool   isFunctionAllowed(OTProtocol p, quint8 fc) const;

    bool   m_running = false;
    bool   m_protectMode = true;
    mutable QMutex m_mutex;
    QList<OTEvent> m_events;
    QHash<QString, OTAssetProfile> m_assets;
    QHash<QString, QSet<quint8>> m_allowedFunctions;
    QHash<QString, QSet<quint8>> m_deniedFunctions;
    qint64 m_total = 0;
    qint64 m_blocked = 0;
    qint64 m_anomalies = 0;
};
