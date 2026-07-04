#include "OTProtocolParser.h"
#include <QSet>
#include <QMutexLocker>
#include <QUuid>
#include <cstring>

static const QHash<quint8, QString> MODBUS_FUNCTIONS = {
    {0x01, "ReadCoils"}, {0x02, "ReadDiscreteInputs"},
    {0x03, "ReadHoldingRegisters"}, {0x04, "ReadInputRegisters"},
    {0x05, "WriteSingleCoil"}, {0x06, "WriteSingleRegister"},
    {0x07, "ReadExceptionStatus"}, {0x08, "Diagnostic"},
    {0x0B, "GetCommEventCounter"}, {0x0C, "GetCommEventLog"},
    {0x0F, "WriteMultipleCoils"}, {0x10, "WriteMultipleRegisters"},
    {0x11, "ReportServerID"}, {0x14, "ReadFileRecord"},
    {0x15, "WriteFileRecord"}, {0x16, "MaskWriteRegister"},
    {0x17, "ReadWriteMultipleRegisters"}, {0x18, "ReadFIFOQueue"},
    {0x2B, "EncapsulatedInterfaceTransport"}, {0x5A, "Programming"},
    {0x5B, "PollProgramming"}, {0x5C, "Direct"},
    {0x5D, "Save"}, {0x5E, "FileTransfer"}
};

// Write/control/programming/file-transfer function codes — all stored MASKED
// (exception bit cleared). 0x5C (Direct) and 0x5E (FileTransfer) are vendor
// programming/file ops that were previously scored INFO and passed.
static const QSet<quint8> MODBUS_DANGEROUS = {0x05, 0x06, 0x0F, 0x10, 0x16, 0x17,
                                              0x5A, 0x5B, 0x5C, 0x5D, 0x5E};

static const QHash<quint8, QString> DNP3_FUNCTIONS = {
    {0x00, "Confirm"}, {0x01, "Read"}, {0x02, "Write"},
    {0x03, "Select"}, {0x04, "Operate"}, {0x05, "DirectOperate"},
    {0x06, "DirectOperateNoAck"}, {0x07, "ImmedFreeze"},
    {0x09, "Freeze"}, {0x0A, "FreezeAtTime"}, {0x0D, "ColdRestart"},
    {0x0E, "WarmRestart"}, {0x0F, "InitializeData"},
    {0x10, "InitializeApplication"}, {0x11, "StartApplication"},
    {0x12, "StopApplication"}, {0x13, "SaveConfiguration"},
    {0x14, "EnableUnsolicited"}, {0x15, "DisableUnsolicited"},
    {0x17, "DelayMeasurement"}, {0x18, "RecordCurrentTime"}
};

static const QSet<quint8> DNP3_DANGEROUS = {0x02, 0x04, 0x05, 0x06, 0x0D, 0x0E, 0x12, 0x13};

static const QHash<quint8, QString> S7_FUNCTIONS = {
    {0x00, "CPU_Services"}, {0x04, "Read"}, {0x05, "Write"},
    {0x1A, "RequestDownload"}, {0x1B, "DownloadBlock"},
    {0x1C, "DownloadEnded"}, {0x1D, "StartUpload"},
    {0x1E, "Upload"}, {0x1F, "EndUpload"},
    {0x28, "PLCControl"}, {0x29, "PLCStop"}
};

static const QSet<quint8> S7_DANGEROUS = {0x05, 0x1A, 0x1B, 0x28, 0x29};

OTProtocolParser::OTProtocolParser(QObject* parent) : QObject(parent) {}
OTProtocolParser::~OTProtocolParser() { stop(); }

void OTProtocolParser::start()
{
    if (m_running) return;
    m_running = true;
    emit logMessage("INFO",
        QString("[OTProtocol] Started - protect_mode=%1 - parsing Modbus/DNP3/IEC104/S7/EtherNetIP/BACnet")
            .arg(m_protectMode ? "yes" : "no"));
}

void OTProtocolParser::stop() { m_running = false; }
bool OTProtocolParser::isRunning() const { return m_running; }
void OTProtocolParser::setProtectMode(bool e) { m_protectMode = e; }

OTProtocol OTProtocolParser::detectProtocol(quint16 dstPort, const QByteArray& payload) const
{
    if (dstPort == 502 && payload.size() >= 8) return OTProtocol::MODBUS_TCP;
    if (dstPort == 20000 && payload.size() >= 10 &&
        (unsigned char)payload[0] == 0x05 && (unsigned char)payload[1] == 0x64) return OTProtocol::DNP3;
    if (dstPort == 2404 && payload.size() >= 6 && (unsigned char)payload[0] == 0x68) return OTProtocol::IEC_104;
    if (dstPort == 102 && payload.size() >= 7) return OTProtocol::S7COMM;
    if (dstPort == 44818) return OTProtocol::ETHERNET_IP;
    if (dstPort == 47808) return OTProtocol::BACNET;
    if (dstPort == 4840) return OTProtocol::OPC_UA;
    if (dstPort == 102 || dstPort == 34962 || dstPort == 34963 || dstPort == 34964) return OTProtocol::PROFINET;
    if (dstPort == 102 && payload.size() >= 11) return OTProtocol::IEC_61850_MMS;
    return OTProtocol::UNKNOWN;
}

OTEvent OTProtocolParser::parseModbusTCP(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::MODBUS_TCP;
    if (p.size() < 8) return e;
    quint16 length = (quint8(p[4]) << 8) | quint8(p[5]);
    e.unitId = p[6];
    e.functionCode = p[7];
    const quint8 fc = e.functionCode & 0x7F;   // mask exception bit consistently
    e.functionName = MODBUS_FUNCTIONS.value(fc, QString("FC0x%1").arg(fc, 2, 16, QChar('0')));
    if (e.functionCode & 0x80) {
        e.operation = "EXCEPTION";
        e.severity = OTSeverity::MEDIUM;
        e.anomaly = "Modbus exception response";
    } else {
        // FAIL-CLOSED: decide dangerousness from the function code ALONE, BEFORE
        // any optional-field parsing. A truncated write command (e.g. FC 0x10/0x0F
        // at size 8-11) previously fell through as INFO and was allowed — but a PLC
        // that reassembles TCP may still act on it. Flag write intent regardless of
        // whether the reference/quantity bytes are present, and use the MASKED fc.
        if (MODBUS_DANGEROUS.contains(fc)) {
            e.operation = "WRITE";
            e.severity  = OTSeverity::HIGH;
            if (p.size() < 12) e.anomaly = "truncated/partial Modbus write command";
        } else {
            e.operation = "READ";
            e.severity  = OTSeverity::INFO;
        }
        if (p.size() >= 12) {
            e.referenceAddress = (quint8(p[8]) << 8) | quint8(p[9]);
            e.quantity         = (quint8(p[10]) << 8) | quint8(p[11]);
        }
    }
    Q_UNUSED(length);
    return e;
}

OTEvent OTProtocolParser::parseDNP3(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::DNP3;
    if (p.size() < 14) return e;
    if ((unsigned char)p[0] != 0x05 || (unsigned char)p[1] != 0x64) return e;
    quint8 ctrl = p[3];
    quint16 dst = quint8(p[4]) | (quint8(p[5]) << 8);
    quint16 src = quint8(p[6]) | (quint8(p[7]) << 8);
    Q_UNUSED(ctrl); Q_UNUSED(dst); Q_UNUSED(src);
    if (p.size() < 14) return e;
    quint8 appCtrl = p[12];
    e.functionCode = p[13];
    e.functionName = DNP3_FUNCTIONS.value(e.functionCode, QString("FC0x%1").arg(e.functionCode, 2, 16, QChar('0')));
    if (DNP3_DANGEROUS.contains(e.functionCode)) {
        e.operation = "CONTROL/WRITE";
        e.severity = OTSeverity::HIGH;
        if (e.functionCode == 0x0D || e.functionCode == 0x0E) {
            e.severity = OTSeverity::CRITICAL;
            e.anomaly = "DNP3 restart command";
        }
    } else {
        e.operation = "READ";
        e.severity = OTSeverity::INFO;
    }
    Q_UNUSED(appCtrl);
    return e;
}

OTEvent OTProtocolParser::parseIEC104(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::IEC_104;
    if (p.size() < 6) return e;
    if ((unsigned char)p[0] != 0x68) return e;
    quint8 apduLen = p[1];
    quint8 c1 = p[2];
    if ((c1 & 0x01) == 0) {
        e.operation = "I-frame";
        if (p.size() >= 9) {
            e.functionCode = p[6];
            e.functionName = QString("TypeID=0x%1").arg(e.functionCode, 2, 16, QChar('0'));
            quint8 cot = p[8];
            if (cot == 6 || cot == 8 || cot == 9 || cot == 10) {
                e.severity = OTSeverity::HIGH;
                e.operation = "ACTIVATION";
            }
        }
    } else if ((c1 & 0x03) == 1) {
        e.operation = "S-frame";
    } else {
        e.operation = "U-frame";
        if (c1 == 0x07) e.anomaly = "STARTDT activation";
        if (c1 == 0x13) e.anomaly = "STOPDT activation";
    }
    Q_UNUSED(apduLen);
    return e;
}

OTEvent OTProtocolParser::parseS7Comm(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::S7COMM;
    if (p.size() < 17) return e;
    if ((unsigned char)p[0] != 0x03 || (unsigned char)p[1] != 0x00) return e;
    if (p.size() < 8) return e;
    quint8 pduType = p[8];
    if (p.size() < 18) return e;
    e.functionCode = p[17];
    e.functionName = S7_FUNCTIONS.value(e.functionCode, QString("FC0x%1").arg(e.functionCode, 2, 16, QChar('0')));
    if (S7_DANGEROUS.contains(e.functionCode)) {
        e.severity = OTSeverity::CRITICAL;
        e.operation = "PROGRAM/CONTROL";
        if (e.functionCode == 0x29) e.anomaly = "S7 PLC STOP command";
        if (e.functionCode == 0x28) e.anomaly = "S7 PLC CONTROL operation";
        if (e.functionCode == 0x1A) e.anomaly = "S7 program download";
    } else {
        e.severity = OTSeverity::INFO;
        e.operation = "READ";
    }
    Q_UNUSED(pduType);
    return e;
}

OTEvent OTProtocolParser::parseEthernetIP(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::ETHERNET_IP;
    if (p.size() < 24) return e;
    quint16 cmd = quint8(p[0]) | (quint8(p[1]) << 8);
    e.functionCode = quint8(cmd & 0xFF);
    switch (cmd) {
        case 0x0001: e.functionName = "NOP"; break;
        case 0x0004: e.functionName = "ListServices"; break;
        case 0x0063: e.functionName = "ListIdentity"; break;
        case 0x0064: e.functionName = "ListInterfaces"; break;
        case 0x0065: e.functionName = "RegisterSession"; break;
        case 0x0066: e.functionName = "UnregisterSession"; break;
        case 0x006F: e.functionName = "SendRRData"; break;
        case 0x0070: e.functionName = "SendUnitData"; e.severity = OTSeverity::HIGH; e.operation = "CONTROL"; break;
        default: e.functionName = QString("CMD0x%1").arg(cmd, 4, 16, QChar('0'));
    }
    return e;
}

OTEvent OTProtocolParser::parseBACnet(const QByteArray& p) const
{
    OTEvent e;
    e.protocol = OTProtocol::BACNET;
    if (p.size() < 4) return e;
    quint8 type = p[0];
    if (type == 0x81) {
        e.operation = "BVLC";
    }
    return e;
}

OTEvent OTProtocolParser::inspectPacket(const QString& srcIp, const QString& dstIp,
                                         quint16 srcPort, quint16 dstPort,
                                         const QByteArray& payload)
{
    OTEvent e;
    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    e.timestamp = QDateTime::currentDateTimeUtc();
    e.srcIp = srcIp; e.dstIp = dstIp;
    e.srcPort = srcPort; e.dstPort = dstPort;
    e.protocol = detectProtocol(dstPort, payload);
    if (e.protocol == OTProtocol::UNKNOWN) return e;

    switch (e.protocol) {
        case OTProtocol::MODBUS_TCP:    e = parseModbusTCP(payload); break;
        case OTProtocol::DNP3:          e = parseDNP3(payload); break;
        case OTProtocol::IEC_104:       e = parseIEC104(payload); break;
        case OTProtocol::S7COMM:        e = parseS7Comm(payload); break;
        case OTProtocol::ETHERNET_IP:   e = parseEthernetIP(payload); break;
        case OTProtocol::BACNET:        e = parseBACnet(payload); break;
        default: break;
    }
    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    e.timestamp = QDateTime::currentDateTimeUtc();
    e.srcIp = srcIp; e.dstIp = dstIp;
    e.srcPort = srcPort; e.dstPort = dstPort;
    e.rawHex = payload.left(64).toHex();

    detectAnomalies(e);

    // FAIL-CLOSED: we positively identified an OT protocol but the dissector
    // produced no recognized operation (truncated/malformed frame). On a control
    // channel that is itself suspicious — surface it (MEDIUM) rather than letting
    // it pass as benign INFO. (MEDIUM alerts but doesn't block, so it won't break
    // quirky-but-legitimate devices; dangerous truncated WRITES are already HIGH.)
    if (e.severity < OTSeverity::MEDIUM && e.operation.isEmpty()) {
        e.severity = OTSeverity::MEDIUM;
        if (e.anomaly.isEmpty()) e.anomaly = "malformed/truncated OT frame";
    }

    if (m_protectMode && (e.severity >= OTSeverity::HIGH) && !isFunctionAllowed(e.protocol, e.functionCode)) {
        e.blocked = true;
        emit otAnomalyBlocked(e);
    }

    {
        QMutexLocker lk(&m_mutex);
        m_events.append(e);
        while (m_events.size() > 1000) m_events.removeFirst();
        m_total++;
        if (e.blocked) m_blocked++;
        if (!e.anomaly.isEmpty()) m_anomalies++;
    }
    updateAssetProfile(dstIp, e);
    emit otEventDetected(e);
    if (e.severity >= OTSeverity::HIGH) {
        emit logMessage(e.severity == OTSeverity::CRITICAL ? "CRIT" : "WARN",
            QString("[OT] %1 unit=%2 fc=%3 (%4) op=%5 %6 %7")
                .arg(e.protocol == OTProtocol::MODBUS_TCP ? "Modbus" :
                     e.protocol == OTProtocol::DNP3 ? "DNP3" :
                     e.protocol == OTProtocol::IEC_104 ? "IEC104" :
                     e.protocol == OTProtocol::S7COMM ? "S7" : "OT")
                .arg(e.unitId).arg(e.functionCode).arg(e.functionName, e.operation)
                .arg(e.blocked ? "BLOCKED" : "logged")
                .arg(e.anomaly.isEmpty() ? "" : "(" + e.anomaly + ")"));
    }
    return e;
}

void OTProtocolParser::detectAnomalies(OTEvent& e)
{
    QMutexLocker lk(&m_mutex);
    if (m_assets.contains(e.dstIp)) {
        const OTAssetProfile& p = m_assets[e.dstIp];
        if (p.commandCount > 100 && !p.commonFunctions.contains(e.functionName)) {
            e.anomaly = "uncommon function for this asset";
            if (e.severity < OTSeverity::MEDIUM) e.severity = OTSeverity::MEDIUM;
        }
        if (e.severity >= OTSeverity::HIGH && p.writeCount == 0 && p.commandCount > 50) {
            e.anomaly = "first write after read-only history";
            e.severity = OTSeverity::CRITICAL;
        }
    }
}

bool OTProtocolParser::isFunctionAllowed(OTProtocol p, quint8 fc) const
{
    QString key = QString::number(int(p));
    if (m_deniedFunctions.value(key).contains(fc)) return false;
    if (!m_allowedFunctions.value(key).isEmpty())
        return m_allowedFunctions.value(key).contains(fc);
    return true;
}

void OTProtocolParser::allowFunction(OTProtocol p, quint8 fc)
{
    QMutexLocker lk(&m_mutex);
    m_allowedFunctions[QString::number(int(p))].insert(fc);
}

void OTProtocolParser::denyFunction(OTProtocol p, quint8 fc)
{
    QMutexLocker lk(&m_mutex);
    m_deniedFunctions[QString::number(int(p))].insert(fc);
}

void OTProtocolParser::updateAssetProfile(const QString& ip, const OTEvent& e)
{
    QMutexLocker lk(&m_mutex);
    OTAssetProfile& p = m_assets[ip];
    if (p.deviceIp.isEmpty()) {
        p.deviceIp = ip;
        p.protocol = e.protocol;
        p.firstSeen = e.timestamp;
        switch (e.protocol) {
            case OTProtocol::MODBUS_TCP:  p.deviceType = "Modbus PLC"; break;
            case OTProtocol::DNP3:        p.deviceType = "DNP3 RTU"; break;
            case OTProtocol::IEC_104:     p.deviceType = "IEC 60870-5-104 SCADA"; break;
            case OTProtocol::S7COMM:      p.deviceType = "Siemens S7 PLC"; break;
            case OTProtocol::ETHERNET_IP: p.deviceType = "EtherNet/IP device"; break;
            case OTProtocol::BACNET:      p.deviceType = "BACnet building automation"; break;
            default: p.deviceType = "OT device"; break;
        }
    }
    p.lastSeen = e.timestamp;
    p.commandCount++;
    if (e.operation.contains("WRITE") || e.operation.contains("CONTROL")) p.writeCount++;
    else if (e.operation.contains("READ")) p.readCount++;
    if (!p.commonFunctions.contains(e.functionName) && !e.functionName.isEmpty())
        p.commonFunctions.append(e.functionName);
    p.registerAccessFreq[e.referenceAddress]++;
    if (!e.anomaly.isEmpty()) p.anomalyCount++;
}

QList<OTEvent> OTProtocolParser::recentEvents(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_events.size() <= limit) return m_events;
    return m_events.mid(m_events.size() - limit);
}

QList<OTAssetProfile> OTProtocolParser::assets() const
{
    QMutexLocker lk(&m_mutex);
    return m_assets.values();
}

QVariantMap OTProtocolParser::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_packets"] = (qulonglong)m_total;
    m["blocked"]       = (qulonglong)m_blocked;
    m["anomalies"]     = (qulonglong)m_anomalies;
    m["assets"]        = m_assets.size();
    m["protect_mode"]  = m_protectMode;
    return m;
}
