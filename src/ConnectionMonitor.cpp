#include "ConnectionMonitor.h"
#include "BeaconDetector.h"
#include "UEBAEngine.h"
#include "SSLInspector.h"

#include <QFile>
#include <QTextStream>
#include <QRegularExpression>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QHostInfo>

ConnectionMonitor::ConnectionMonitor(QObject* parent) : QObject(parent)
{
    m_pollTimer = new QTimer(this);
    connect(m_pollTimer, &QTimer::timeout, this, &ConnectionMonitor::onPollTick);
}

ConnectionMonitor::~ConnectionMonitor() { stop(); }

void ConnectionMonitor::start()
{
    if (m_running) return;
    m_running = true;
    m_startedAt = QDateTime::currentDateTimeUtc();
    m_pollTimer->start(m_pollIntervalMs);
    // Kick an immediate first sample shortly after start.
    QTimer::singleShot(2000, this, &ConnectionMonitor::onPollTick);
    emit logMessage("INFO",
        QString("[ConnectionMonitor] Started — polling /proc/net/tcp every %1ms; "
                "feeding BeaconDetector%2%3")
            .arg(m_pollIntervalMs)
            .arg(m_ueba ? " + UEBAEngine" : "")
            .arg(m_ssl ? " + SSLInspector" : ""));
}

void ConnectionMonitor::stop()
{
    if (!m_running) return;
    m_running = false;
    if (m_pollTimer) m_pollTimer->stop();
}

bool ConnectionMonitor::isTlsPort(int port) const
{
    return port == 443 || port == 8443 || port == 993 || port == 995 ||
           port == 465 || port == 990 || port == 636 || port == 989 ||
           port == 5061 || port == 6697;
}

// Coarse allowlist of well-known CDN / cloud / OS-telemetry ranges. Connections
// to these are overwhelmingly benign background traffic (software updates, CDN
// asset fetches, telemetry) and persistent ones otherwise produce beacon-shaped
// false positives. We still FEED UEBA/SSL for these (visibility), but we do NOT
// feed them to BeaconDetector. This is a pragmatic false-positive reducer, not a
// security boundary — a determined attacker could domain-front through a CDN, so
// this is documented as a tradeoff, not a guarantee.
bool ConnectionMonitor::isLikelyBenignInfra(const QString& ip) const
{
    // Common CDN / cloud prefixes (coarse /8-/16 heuristics).
    static const QStringList kBenignPrefixes = {
        // Cloudflare
        "1.1.1.", "1.0.0.", "104.16.", "104.17.", "104.18.", "104.19.",
        "104.20.", "104.21.", "104.22.", "104.23.", "104.24.", "104.25.",
        "104.26.", "104.27.", "172.64.", "172.65.", "172.66.", "172.67.",
        // Fastly / GitHub Pages
        "151.101.", "185.199.108.", "185.199.109.", "185.199.110.", "185.199.111.",
        "199.232.",
        // Akamai
        "23.0.", "23.1.", "23.2.", "23.3.", "23.32.", "23.64.", "23.192.",
        "23.206.", "104.64.", "104.96.", "184.24.", "184.50.", "184.84.",
        // Microsoft / Azure / Windows telemetry
        "13.107.", "20.", "40.", "52.", "104.40.", "104.208.", "204.79.197.",
        // Amazon / AWS / CloudFront
        "13.32.", "13.224.", "13.249.", "18.", "54.", "99.84.", "143.204.",
        // Google
        "8.8.8.", "8.8.4.", "142.250.", "172.217.", "216.58.", "34.", "35.",
        // Apple
        "17.",
        // Cloudflare DNS / common resolvers
        "9.9.9.", "208.67.222.", "208.67.220."
    };
    for (const QString& p : kBenignPrefixes) {
        if (ip.startsWith(p)) return true;
    }
    return false;
}

QString ConnectionMonitor::localEntity() const
{
    QString host = QHostInfo::localHostName();
    if (!host.isEmpty()) return host;
    for (const QHostAddress& a : QNetworkInterface::allAddresses()) {
        if (!a.isLoopback() && a.protocol() == QAbstractSocket::IPv4Protocol)
            return a.toString();
    }
    return "localhost";
}

QList<ConnectionMonitor::ConnSample> ConnectionMonitor::readProcNetTcp() const
{
    QList<ConnSample> out;
    for (const QString& path : {QStringLiteral("/proc/net/tcp"),
                                QStringLiteral("/proc/net/tcp6")}) {
        QFile f(path);
        if (!f.open(QFile::ReadOnly)) continue;
        QTextStream ts(&f);
        ts.readLine(); // header
        static const QRegularExpression ws("\\s+");
        while (!ts.atEnd()) {
            QString line = ts.readLine().trimmed();
            QStringList parts = line.split(ws);
            if (parts.size() < 12) continue;

            // Column 3 is the TCP state (hex). 01 = ESTABLISHED. We focus on
            // established connections (active flows), which is what beaconing
            // and egress look like. (SYN_SENT=02 is also interesting but noisy.)
            bool stOk = false;
            int st = parts[3].toInt(&stOk, 16);
            if (!stOk) continue;
            const int TCP_ESTABLISHED = 0x01;
            if (st != TCP_ESTABLISHED) continue;

            auto hexToIP = [](const QString& hex) -> QString {
                bool ok;
                quint32 ip = hex.section(':', 0, 0).toUInt(&ok, 16);
                if (!ok) return QString();
                return QString("%1.%2.%3.%4")
                    .arg(ip & 0xFF).arg((ip >> 8) & 0xFF)
                    .arg((ip >> 16) & 0xFF).arg((ip >> 24) & 0xFF);
            };
            auto hexToPort = [](const QString& hex) -> int {
                return hex.section(':', 1).toInt(nullptr, 16);
            };

            ConnSample c;
            c.localIP    = hexToIP(parts[1]);
            c.localPort  = hexToPort(parts[1]);
            c.remoteIP   = hexToIP(parts[2]);
            c.remotePort = hexToPort(parts[2]);
            c.proto      = path.contains("6") ? "TCP6" : "TCP";

            if (c.remoteIP.isEmpty() || c.remotePort <= 0) continue;
            // Skip the IPv6-mapped/zero placeholder rows that tcp6 emits as 0.0.0.0
            if (c.remoteIP == "0.0.0.0") continue;

            QHostAddress ra(c.remoteIP);
            c.isExternal = !ra.isLoopback() && !ra.isLinkLocal() &&
                           !c.remoteIP.startsWith("10.") &&
                           !c.remoteIP.startsWith("192.168.") &&
                           !c.remoteIP.startsWith("172.") &&
                           !c.remoteIP.startsWith("127.");
            out.append(c);
        }
    }
    return out;
}

void ConnectionMonitor::onPollTick()
{
    if (!m_running) return;
    m_pollCount++;

    const QString entity = localEntity();
    QList<ConnSample> conns = readProcNetTcp();

    // Build the set of currently-active external flows this poll.
    QSet<QString> activeNow;
    for (const ConnSample& c : conns) {
        m_connectionsObserved++;
        if (!c.isExternal) continue;
        m_externalConnectionsObserved++;

        QString flowKey = c.remoteIP + ":" + QString::number(c.remotePort);
        activeNow.insert(flowKey);

        // UEBAEngine: behavioral baseline of which entity talks to which dest.
        // Fine to record every poll — UEBA aggregates volume per entity.
        if (m_ueba) {
            m_ueba->recordNetworkEvent(entity, c.remoteIP, c.remotePort, 0);
        }

        // SSLInspector: route new TLS-port flows once per unique flow.
        if (m_ssl && isTlsPort(c.remotePort)) {
            if (!m_seenTlsFlows.contains(flowKey)) {
                m_seenTlsFlows.insert(flowKey);
                m_ssl->processConnection(c.localIP.isEmpty() ? entity : c.localIP,
                                         c.remoteIP, (quint16)c.remotePort);
            }
        }

        // BeaconDetector: feed ONLY on a NEW connection event for this flow —
        // i.e. the flow was NOT active in the previous poll but is now. A real
        // beacon opens a fresh connection each callback (appear→close→reappear),
        // so new-connection events track the true callback interval. A
        // persistent CDN/keep-alive stays as ONE connection and produces NO
        // repeated events — so it is NOT mislabeled as a 5s beacon. This
        // removes the poll-rate sampling artifact at its source.
        if (m_beacon) {
            bool wasActive = m_prevActiveFlows.contains(flowKey);
            // Skip well-known CDN/cloud/telemetry destinations — persistent
            // connections to those otherwise look like beacons. Documented
            // tradeoff: reduces false positives, but a domain-fronted C2 via a
            // CDN would also be skipped (so this is not a security guarantee).
            if (!wasActive && !isLikelyBenignInfra(c.remoteIP)) {
                m_beacon->recordPacket(c.localIP.isEmpty() ? entity : c.localIP,
                                       c.remoteIP, c.remotePort, c.proto, 0);
                m_beaconEventsFed++;
            } else if (isLikelyBenignInfra(c.remoteIP)) {
                m_benignSkipped++;
            }
        }
    }

    m_prevActiveFlows = activeNow;

    // Heartbeat (~every 12 polls).
    if (m_pollCount % 12 == 0) {
        emit logMessage("INFO",
            QString("[ConnectionMonitor] polls=%1 ext_conns_observed=%2 tls_flows=%3 beacon_events=%4")
                .arg(m_pollCount)
                .arg(m_externalConnectionsObserved)
                .arg(m_seenTlsFlows.size())
                .arg(m_beaconEventsFed));
    }
}

QHash<QString, QVariant> ConnectionMonitor::stats() const
{
    QHash<QString, QVariant> m;
    m["running"]                       = m_running;
    m["poll_interval_ms"]              = m_pollIntervalMs;
    m["polls"]                         = (qulonglong)m_pollCount;
    m["connections_observed"]          = (qulonglong)m_connectionsObserved;
    m["external_connections_observed"] = (qulonglong)m_externalConnectionsObserved;
    m["beacon_events_fed"]             = (qulonglong)m_beaconEventsFed;
    m["benign_infra_skipped"]          = (qulonglong)m_benignSkipped;
    m["unique_tls_flows"]              = m_seenTlsFlows.size();
    return m;
}
