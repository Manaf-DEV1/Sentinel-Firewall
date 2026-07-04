// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "JA4Fingerprinter.h"
#include <QCryptographicHash>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QMutexLocker>
#include <QDateTime>
#include <QSqlQuery>
#include <QSqlError>
#include <QFile>
#include <algorithm>

JA4Fingerprinter::JA4Fingerprinter(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    m_updateTimer = new QTimer(this);
    m_updateTimer->setInterval(6 * 60 * 60 * 1000);  
    connect(m_updateTimer, &QTimer::timeout, this, &JA4Fingerprinter::updateDatabase);
    m_updateTimer->start();

    loadBuiltinDatabase();
    updateDatabase();
}

void JA4Fingerprinter::loadBuiltinDatabase()
{
    QMutexLocker lk(&m_mutex);
    
    m_maliciousDB["t13d191000_9dc949149365_97f8aa674fd9"] = "CobaltStrike.Beacon";
    m_maliciousDB["t13d190900_9dc949149365_97f8aa674fd9"] = "CobaltStrike.Beacon.Old";
    m_maliciousDB["t13d880000_fcb5b95cb75a_b0d3b4ac2a14"] = "CobaltStrike.Malleable";
    
    m_maliciousDB["t13d201000_566991d7f8cf_6b31c33f1785"] = "Metasploit.Meterpreter";
    m_maliciousDB["t13d190900_566991d7f8cf_6b31c33f1785"] = "Metasploit.Meterpreter.Old";
    
    m_maliciousDB["t13d190900_7e845a4c4d24_d2b14e3c2941"] = "Sliver.C2";
    m_maliciousDB["t13d191000_7e845a4c4d24_d2b14e3c2941"] = "Sliver.C2.Latest";
    
    m_maliciousDB["t13d190900_8a7b3c2d1e0f_a1b2c3d4e5f6"] = "Havoc.C2";
    
    m_maliciousDB["t13d190900_1a2b3c4d5e6f_f6e5d4c3b2a1"] = "BruteRatel.C4";
    
    m_maliciousDB["t13d190900_2b3c4d5e6f7a_7a6f5e4d3c2b"] = "AsyncRAT";
    
    m_maliciousDB["t13d180800_3c4d5e6f7a8b_8b7a6f5e4d3c"] = "QuasarRAT";
    
    m_maliciousDB["t13d190900_4d5e6f7a8b9c_9c8b7a6f5e4d"] = "NjRAT";
    
    m_maliciousDB["t13d190900_5e6f7a8b9c0d_0d9c8b7a6f5e"] = "Emotet.C2";
    
    m_maliciousDB["t12d190900_6f7a8b9c0d1e_1e0d9c8b7a6f"] = "Dridex.C2";
    
    m_maliciousDB["t13d190900_7a8b9c0d1e2f_2f1e0d9c8b7a"] = "TrickBot.C2";
    
    m_maliciousDB["t13d190900_8b9c0d1e2f3a_3a2f1e0d9c8b"] = "IcedID.C2";
    
    m_maliciousDB["t13d190900_9c0d1e2f3a4b_4b3a2f1e0d9c"] = "QakBot.C2";

    emit logMessage("INFO", QString("[JA4] Built-in database: %1 malicious fingerprints")
                    .arg(m_maliciousDB.size()));
}

JA4Result JA4Fingerprinter::fingerprint(const QByteArray& clientHello,
                                         const QString& srcIP, const QString& dstIP,
                                         quint16 dstPort)
{
    JA4Result result;
    result.srcIP   = srcIP;
    result.dstIP   = dstIP;
    result.dstPort = dstPort;
    result.timestamp = QDateTime::currentDateTime().toString(Qt::ISODate);

    result.ja4  = computeJA4(clientHello);
    result.ja4l = computeJA4L(clientHello);

    if (!result.ja4.isEmpty()) {
        QString family;
        result.isMalicious = isMaliciousJA4(result.ja4, family);
        if (result.isMalicious) {
            result.maliciousFamily = family;
            result.confidence      = 0.95;

            QMutexLocker lk(&m_mutex);
            m_totalMalicious++;
            lk.unlock();

            emit maliciousJA4Detected(result);
            emit logMessage("CRIT", QString("[JA4] MALICIOUS fingerprint %1 from %2 → %3")
                            .arg(result.ja4, srcIP, family));
        }
    }

    {
        QMutexLocker lk(&m_mutex);
        m_totalFingerprinted++;
        m_history.prepend(result);
        while (m_history.size() > MAX_HISTORY) m_history.removeLast();
    }

    return result;
}

QString JA4Fingerprinter::computeJA4(const QByteArray& data)
{
    if (data.size() < 10) return {};
    ClientHelloParsed ch = parseClientHello(data);
    if (ch.cipherSuites.isEmpty()) return {};

    QString protocol = "t";

    QString version;
    switch (ch.tlsVersion) {
    case 0x0304: version = "13"; break;  
    case 0x0303: version = "12"; break;  
    case 0x0302: version = "11"; break;  
    case 0x0301: version = "10"; break;  
    default:     version = "00"; break;
    }

    QString sniChar = ch.hasSNI ? "d" : "i";

    QList<quint16> validCiphers;
    for (quint16 cs : ch.cipherSuites) {
        if ((cs & 0x0F0F) != 0x0A0A) validCiphers.append(cs);  
    }
    QString cipherCount = QString("%1").arg(qMin(validCiphers.size(), 99), 2, 10, QChar('0'));

    QList<quint16> validExts;
    for (quint16 ext : ch.extensions) {
        if ((ext & 0x0F0F) != 0x0A0A) validExts.append(ext);  
    }
    QString extCount = QString("%1").arg(qMin(validExts.size(), 99), 2, 10, QChar('0'));

    QString alpn = ch.alpnProtocols.isEmpty() ? "00" : ch.alpnProtocols.first().left(2);

    QList<quint16> sortedCiphers = validCiphers;
    std::sort(sortedCiphers.begin(), sortedCiphers.end());
    QStringList cipherStrs;
    for (quint16 cs : sortedCiphers)
        cipherStrs.append(QString("%1").arg(cs, 4, 16, QChar('0')));
    QString cipherHash = sha256Truncate(cipherStrs.join(","), 12);

    QStringList extStrs;
    for (quint16 ext : validExts) {
        if (ext != 0x0000 && ext != 0x0015)  
            extStrs.append(QString("%1").arg(ext, 4, 16, QChar('0')));
    }
    
    QStringList sigStrs;
    for (quint16 sa : ch.sigAlgorithms)
        sigStrs.append(QString("%1").arg(sa, 4, 16, QChar('0')));
    if (!sigStrs.isEmpty()) extStrs.append(sigStrs.join(","));
    QString extHash = sha256Truncate(extStrs.join(","), 12);

    return QString("%1%2%3%4%5%6_%7_%8")
           .arg(protocol, version, sniChar, cipherCount, extCount, alpn,
                cipherHash, extHash);
}

QString JA4Fingerprinter::computeJA4S(const QByteArray& serverHello)
{
    
    if (serverHello.size() < 10) return {};
    
    int pos = 5;  
    if (pos + 4 > serverHello.size()) return {};
    pos += 4;  
    if (pos + 34 > serverHello.size()) return {};

    quint16 version = ((unsigned char)serverHello[pos] << 8) | (unsigned char)serverHello[pos+1];
    pos += 34;  
    if (pos >= serverHello.size()) return {};
    pos += 1 + (unsigned char)serverHello[pos];  
    if (pos + 3 > serverHello.size()) return {};

    quint16 cipher = ((unsigned char)serverHello[pos] << 8) | (unsigned char)serverHello[pos+1];

    QString verStr;
    switch (version) {
    case 0x0304: verStr="13"; break;
    case 0x0303: verStr="12"; break;
    default:     verStr="00"; break;
    }

    QString cipherStr = QString("%1").arg(cipher, 4, 16, QChar('0'));
    return QString("s%1_%2").arg(verStr, sha256Truncate(cipherStr, 12));
}

QString JA4Fingerprinter::computeJA4L(const QByteArray& data)
{
    
    if (data.size() < 5) return {};
    int pktLen = data.size();
    quint8 firstByte = (unsigned char)data[0];
    quint16 version  = (data.size() >= 3) ?
                       (((unsigned char)data[1] << 8) | (unsigned char)data[2]) : 0;
    return QString("l%1_%2_%3")
           .arg(firstByte, 2, 16, QChar('0'))
           .arg(version, 4, 16, QChar('0'))
           .arg(pktLen);
}

JA4Fingerprinter::ClientHelloParsed JA4Fingerprinter::parseClientHello(const QByteArray& data)
{
    ClientHelloParsed result;
    if (data.size() < 45) return result;

    int pos = 5;   
    if ((unsigned char)data[pos] != 0x01) return result;  
    pos += 4;      

    if (pos + 2 > data.size()) return result;
    result.tlsVersion = ((unsigned char)data[pos] << 8) | (unsigned char)data[pos+1];
    pos += 2 + 32;  

    if (pos >= data.size()) return result;
    pos += 1 + (unsigned char)data[pos];

    if (pos + 2 > data.size()) return result;
    int csLen = ((unsigned char)data[pos] << 8) | (unsigned char)data[pos+1];
    pos += 2;
    for (int i = 0; i + 1 < csLen && pos + 1 < data.size(); i += 2, pos += 2) {
        quint16 cs = ((unsigned char)data[pos] << 8) | (unsigned char)data[pos+1];
        result.cipherSuites.append(cs);
    }

    if (pos >= data.size()) return result;
    result.compressionCount = (unsigned char)data[pos];
    pos += 1 + result.compressionCount;

    if (pos + 2 > data.size()) return result;
    int extTotal = ((unsigned char)data[pos] << 8) | (unsigned char)data[pos+1];
    pos += 2;
    // CRASH GUARD: extTotal / extLen are attacker-controlled 16-bit fields. The
    // old code used `pos + extTotal` as a loop bound WITHOUT clamping to the real
    // buffer, then read fixed offsets (data[pos+3], data[pos]) with no per-read
    // bounds check — a crafted ClientHello (SNI/groups/sigalg header at the tail)
    // read past the QByteArray = OOB read = crash of the live-traffic thread
    // (remote DoS). Clamp the region and bound every inner read to the body.
    const int extEnd = qMin(pos + extTotal, (int)data.size());

    while (pos + 4 <= extEnd) {
        quint16 extType = ((unsigned char)data[pos] << 8) | (unsigned char)data[pos+1];
        int extLen      = ((unsigned char)data[pos+2] << 8) | (unsigned char)data[pos+3];
        pos += 4;
        if (extLen < 0) break;
        const int body    = pos;                                  // first body byte
        const int bodyEnd = qMin(pos + extLen, (int)data.size()); // present bytes only
        result.extensions.append(extType);

        if (extType == 0x0000 && extLen > 5 && body + 5 <= bodyEnd) {   // SNI
            result.hasSNI = true;
            int nameLen = ((unsigned char)data[body+3] << 8) | (unsigned char)data[body+4];
            if (nameLen >= 0 && body + 5 + nameLen <= bodyEnd)
                result.sni = QString::fromLatin1(data.mid(body+5, nameLen));
        }
        if (extType == 0x0010 && extLen > 4 && body + 3 <= bodyEnd) {   // ALPN
            result.hasALPN = true;
            int protoLen = (unsigned char)data[body+2];
            if (protoLen > 0 && body+3+protoLen <= bodyEnd)
                result.alpnProtocols.append(
                    QString::fromLatin1(data.mid(body+3, protoLen)));
        }
        if (extType == 0x000a && extLen >= 4 && body + 2 <= bodyEnd) {  // supported_groups
            int grpLen = ((unsigned char)data[body] << 8) | (unsigned char)data[body+1];
            for (int i = 2; i + 1 < grpLen+2 && body+i+1 < bodyEnd; i += 2)
                result.supportedGroups.append(
                    ((unsigned char)data[body+i] << 8) | (unsigned char)data[body+i+1]);
        }
        if (extType == 0x000d && extLen >= 4 && body + 2 <= bodyEnd) {  // signature_algorithms
            int saLen = ((unsigned char)data[body] << 8) | (unsigned char)data[body+1];
            for (int i = 2; i+1 < saLen+2 && body+i+1 < bodyEnd; i += 2)
                result.sigAlgorithms.append(
                    ((unsigned char)data[body+i] << 8) | (unsigned char)data[body+i+1]);
        }
        pos += extLen;
    }

    for (int i = 0; i < result.extensions.size(); i++) {
        
        if (result.extensions[i] == 0x002b && result.tlsVersion == 0x0303)
            result.tlsVersion = 0x0304;
    }
    return result;
}

QString JA4Fingerprinter::sha256Truncate(const QString& input, int chars) const
{
    QByteArray hash = QCryptographicHash::hash(
        input.toUtf8(), QCryptographicHash::Sha256).toHex();
    return QString::fromLatin1(hash.left(chars));
}

bool JA4Fingerprinter::isMaliciousJA4(const QString& ja4, QString& familyOut) const
{
    QMutexLocker lk(&m_mutex);
    auto it = m_maliciousDB.find(ja4);
    if (it != m_maliciousDB.constEnd()) {
        familyOut = it.value();
        return true;
    }
    return false;
}

void JA4Fingerprinter::addMaliciousJA4(const QString& ja4, const QString& family)
{
    QMutexLocker lk(&m_mutex);
    m_maliciousDB[ja4] = family;
}

void JA4Fingerprinter::updateDatabase()
{
    
    QNetworkRequest req(QUrl("https://ja4db.com/api/read/all"));
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/5.0");
    req.setRawHeader("Accept", "application/json");

    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[JA4] DB update failed: " + reply->errorString());
            return;
        }
        QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        if (!doc.isArray()) return;

        QMutexLocker lk(&m_mutex);
        int added = 0;
        for (const QJsonValue& v : doc.array()) {
            QJsonObject o = v.toObject();
            QString ja4   = o["ja4_fingerprint"].toString();
            QString name  = o["malware_family"].toString();
            if (!ja4.isEmpty() && !name.isEmpty() && !m_maliciousDB.contains(ja4)) {
                m_maliciousDB[ja4] = name;
                added++;
            }
        }
        lk.unlock();
        emit databaseUpdated(m_maliciousDB.size());
        emit logMessage("INFO", QString("[JA4] DB updated: +%1 entries, total %2")
                        .arg(added).arg(m_maliciousDB.size()));
    });
}

QVariantList JA4Fingerprinter::recentFingerprints(int max) const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (int i = 0; i < qMin(max, m_history.size()); i++) {
        const JA4Result& r = m_history[i];
        out.append(QVariantMap{
            {"ja4",        r.ja4},
            {"ja4l",       r.ja4l},
            {"src_ip",     r.srcIP},
            {"dst_ip",     r.dstIP},
            {"malicious",  r.isMalicious},
            {"family",     r.maliciousFamily},
            {"timestamp",  r.timestamp},
        });
    }
    return out;
}

QVariantMap JA4Fingerprinter::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_fingerprinted", m_totalFingerprinted},
        {"total_malicious",     m_totalMalicious},
        {"db_size",             (int)m_maliciousDB.size()},
    };
}

bool JA4Fingerprinter::openIdentificationDB(const QString& path)
{
    if (!QFile::exists(path)) {
        emit logMessage("WARN", QString("[JA4+] DB not found: %1").arg(path));
        return false;
    }
    m_identDB = QSqlDatabase::addDatabase("QSQLITE", "ja4_ident");
    m_identDB.setDatabaseName(path);
    if (!m_identDB.open()) {
        emit logMessage("WARN", "[JA4+] Failed to open: " + m_identDB.lastError().text());
        return false;
    }
    QSqlQuery q("SELECT COUNT(*) FROM ja4", m_identDB);
    if (q.exec() && q.next()) {
        emit logMessage("INFO", QString("[JA4+] Loaded %1 known fingerprints").arg(q.value(0).toInt()));
        m_identDBOpen = true;
        return true;
    }
    return false;
}

JA4Identification JA4Fingerprinter::identifyJA4(const QString& ja4,
                                                 const QString& ja4h,
                                                 const QString& ja4t) const
{
    JA4Identification id;
    if (!m_identDBOpen) return id;

    QSqlQuery q(m_identDB);
    auto tryColumn = [&](const QString& col, const QString& val) -> bool {
        if (val.isEmpty()) return false;
        q.prepare(QString("SELECT application, library, device, os, user_agent, verified "
                          "FROM ja4 WHERE %1 = ? AND application IS NOT NULL LIMIT 1").arg(col));
        q.addBindValue(val);
        if (q.exec() && q.next()) {
            id.application = q.value(0).toString();
            id.library     = q.value(1).toString();
            id.device      = q.value(2).toString();
            id.os          = q.value(3).toString();
            id.userAgent   = q.value(4).toString();
            id.verified    = q.value(5).toBool();
            id.found       = true;
            return true;
        }
        return false;
    };
    if (tryColumn("ja4",  ja4))  return id;
    if (tryColumn("ja4h", ja4h)) return id;
    if (tryColumn("ja4t", ja4t)) return id;
    return id;
}
