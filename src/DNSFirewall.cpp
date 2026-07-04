#include "DNSFirewall.h"
#include <QFile>
#include <QTextStream>
#include <QHostAddress>
#include <QMutexLocker>
#include <QtMath>

DNSFirewall::DNSFirewall(QObject* parent) : QObject(parent)
{
    m_socket = new QUdpSocket(this);
    m_refreshTimer = new QTimer(this);
    connect(m_socket, &QUdpSocket::readyRead, this, &DNSFirewall::onIncomingDNS);
    connect(m_refreshTimer, &QTimer::timeout, this, &DNSFirewall::onSinkholeRefresh);
}

DNSFirewall::~DNSFirewall() { stop(); }

void DNSFirewall::setBindAddress(const QString& addr, quint16 port) { m_bind = addr; m_port = port; }
void DNSFirewall::setUpstreamDoH(const QString& url) { m_doh = url; }

void DNSFirewall::start()
{
    if (!m_socket->bind(QHostAddress(m_bind), m_port)) {
        emit logMessage("WARN", QString("[DNS] Cannot bind %1:%2 — %3")
            .arg(m_bind).arg(m_port).arg(m_socket->errorString()));
        return;
    }
    emit logMessage("INFO", QString("[DNS] Firewall listening on %1:%2 — upstream %3")
        .arg(m_bind).arg(m_port).arg(m_doh));
    m_refreshTimer->start(15 * 60 * 1000);
}

void DNSFirewall::stop()
{
    m_socket->close();
    m_refreshTimer->stop();
}

void DNSFirewall::addBlocklist(const QString& path)
{
    QSet<QString> tmp;
    if (loadList(path, tmp)) {
        QMutexLocker lk(&m_mutex);
        m_blocklist.unite(tmp);
        emit logMessage("INFO", QString("[DNS] Loaded %1 blocked domains from %2")
            .arg(tmp.size()).arg(path));
    }
}

void DNSFirewall::addAllowlist(const QString& path)
{
    QSet<QString> tmp;
    if (loadList(path, tmp)) {
        QMutexLocker lk(&m_mutex);
        m_allowlist.unite(tmp);
    }
}

bool DNSFirewall::loadList(const QString& path, QSet<QString>& target)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly | QFile::Text)) return false;
    QTextStream ts(&f);
    while (!ts.atEnd()) {
        QString line = ts.readLine().trimmed();
        if (line.isEmpty() || line.startsWith('#')) continue;
        if (line.contains(' '))
            line = line.section(' ', 1).trimmed();
        target.insert(line.toLower());
    }
    return true;
}

void DNSFirewall::blockDomain(const QString& domain, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    m_dynamicBlocks.insert(domain.toLower(), reason);
    emit logMessage("WARN", QString("[DNS] Domain blocked: %1 — %2").arg(domain, reason));
}

void DNSFirewall::unblockDomain(const QString& domain)
{
    QMutexLocker lk(&m_mutex);
    m_dynamicBlocks.remove(domain.toLower());
    m_blocklist.remove(domain.toLower());
}

bool DNSFirewall::isBlocked(const QString& domain) const
{
    QMutexLocker lk(&m_mutex);
    QString d = domain.toLower();
    if (m_allowlist.contains(d)) return false;
    if (m_blocklist.contains(d)) return true;
    if (m_dynamicBlocks.contains(d)) return true;
    return false;
}

double DNSFirewall::dgaScore(const QString& domain) const
{
    QString name = domain.section('.', 0, 0).toLower();
    if (name.size() < 5) return 0.0;
    int len = name.size();
    int vowels = 0, consonants = 0, digits = 0, switches = 0;
    bool prevVowel = false;
    for (int i = 0; i < len; ++i) {
        QChar c = name[i];
        bool isV = QString("aeiou").contains(c);
        bool isC = c.isLetter() && !isV;
        bool isD = c.isDigit();
        if (isV) vowels++;
        if (isC) consonants++;
        if (isD) digits++;
        if (i > 0 && (isV != prevVowel)) switches++;
        if (isV || isC) prevVowel = isV;
    }
    QHash<QChar,int> freq;
    for (QChar c : name) freq[c]++;
    double entropy = 0.0;
    for (int n : freq) {
        double p = double(n) / len;
        entropy -= p * std::log2(p);
    }
    double consonantRatio = consonants ? double(consonants)/len : 0.0;
    double switchRatio    = switches ? double(switches)/len : 0.0;
    double digitRatio     = digits ? double(digits)/len : 0.0;
    double score = 0.0;
    if (entropy > 3.5) score += 0.3;
    if (consonantRatio > 0.7) score += 0.25;
    if (switchRatio < 0.3) score += 0.2;
    if (digitRatio > 0.3) score += 0.15;
    if (len > 12) score += 0.1;
    return qMin(1.0, score);
}

QString DNSFirewall::extractQueryName(const QByteArray& packet) const
{
    if (packet.size() < 13) return QString();
    int idx = 12;
    QString name;
    while (idx < packet.size() && packet[idx] != 0) {
        int len = (uchar)packet[idx];
        if (len == 0 || idx + len + 1 > packet.size()) break;
        if (!name.isEmpty()) name.append('.');
        name.append(QString::fromLatin1(packet.mid(idx + 1, len)));
        idx += len + 1;
    }
    return name.toLower();
}

void DNSFirewall::onIncomingDNS()
{
    while (m_socket->hasPendingDatagrams()) {
        QByteArray data;
        data.resize(int(m_socket->pendingDatagramSize()));
        QHostAddress sender;
        quint16 senderPort;
        m_socket->readDatagram(data.data(), data.size(), &sender, &senderPort);

        DNSQuery q;
        q.qname = extractQueryName(data);
        q.qtype = "A";
        q.srcIp = sender.toString();
        q.ts    = QDateTime::currentDateTimeUtc();
        m_totalQueries++;

        if (isBlocked(q.qname)) {
            q.blocked = true;
            q.blockReason = "blocklist";
            m_totalBlocked++;
            emit queryBlocked(q.qname, q.srcIp, q.blockReason);
        } else {
            double dga = dgaScore(q.qname);
            if (dga > 0.7) {
                q.blocked = true;
                q.blockReason = QString("DGA score=%1").arg(QString::number(dga, 'f', 2));
                m_totalBlocked++;
                m_dgaDetected++;
                blockDomain(q.qname, q.blockReason);
                emit dgaDetected(q.qname, dga);
                emit queryBlocked(q.qname, q.srcIp, q.blockReason);
            }
        }

        QMutexLocker lk(&m_mutex);
        m_history.append(q);
        while (m_history.size() > 1000)
            m_history.removeFirst();
    }
}

void DNSFirewall::onSinkholeRefresh()
{
    emit logMessage("INFO", QString("[DNS] Sinkhole refresh — %1 blocked, %2 DGA detected")
        .arg(m_totalBlocked).arg(m_dgaDetected));
}

QList<DNSQuery> DNSFirewall::recentQueries(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_history.size() <= limit) return m_history;
    return m_history.mid(m_history.size() - limit);
}

QVariantMap DNSFirewall::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["queries_total"]    = (qulonglong)m_totalQueries;
    m["queries_blocked"]  = (qulonglong)m_totalBlocked;
    m["dga_detected"]     = (qulonglong)m_dgaDetected;
    m["blocklist_size"]   = m_blocklist.size();
    m["dynamic_blocks"]   = m_dynamicBlocks.size();
    m["allowlist_size"]   = m_allowlist.size();
    return m;
}
