// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "VPNTorDetector.h"
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QHostInfo>
#include <QTcpSocket>
#include <QMutexLocker>
#include <QDateTime>
#include <QUrl>
#include <QRegularExpression>
#include <QtConcurrent>

const QList<int> VPNTorDetector::VPN_PORTS = {
    1080,  
    3128,  
    8080,  
    8888,  
    9050,  
    9051,  
    1194,  
    1723,  
    4500,  
    500,   
    51820, 
    8388,  
    443,   
    10000, 
};

VPNTorDetector::VPNTorDetector(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    m_updateTimer = new QTimer(this);
    connect(m_updateTimer, &QTimer::timeout, this, &VPNTorDetector::scheduledUpdate);
    m_updateTimer->start(6 * 60 * 60 * 1000);  

    loadBuiltinRanges();
    updateTorExitList();
    updateVPNRanges();
}

VPNTorDetector::~VPNTorDetector() {}

void VPNTorDetector::setAutoUpdateEnabled(bool on)
{
    m_autoUpdate = on;
    if (on) m_updateTimer->start(); else m_updateTimer->stop();
}

void VPNTorDetector::loadBuiltinRanges()
{
    
    for (const QString& cidr : QStringList{
        "185.159.156.0/24","185.234.216.0/22","5.253.206.0/23",
        "37.120.131.0/24","37.120.143.0/24","193.138.218.0/24",
        "194.165.16.0/22","45.141.84.0/22","45.84.228.0/22"})
        m_vpnRanges[cidr] = "NordVPN";

    for (const QString& cidr : QStringList{
        "3.208.0.0/13","216.244.72.0/21","45.58.156.0/22",
        "178.162.192.0/20","217.138.192.0/21"})
        m_vpnRanges[cidr] = "ExpressVPN";

    for (const QString& cidr : QStringList{
        "185.213.154.0/22","185.213.155.0/24","45.83.220.0/22",
        "193.32.126.0/23","193.32.127.0/24","185.246.188.0/22"})
        m_vpnRanges[cidr] = "Mullvad";

    for (const QString& cidr : QStringList{
        "185.159.156.0/24","185.230.124.0/22","185.107.80.0/22"})
        m_vpnRanges[cidr] = "ProtonVPN";

    for (const QString& cidr : QStringList{
        "185.195.232.0/22","194.165.16.0/22","45.139.50.0/23"})
        m_vpnRanges[cidr] = "Surfshark";

    for (const QString& cidr : QStringList{
        "3.0.0.0/8","13.0.0.0/8","18.0.0.0/8","52.0.0.0/8",  
        "34.0.0.0/8","35.0.0.0/8","104.196.0.0/14",           
        "20.0.0.0/8","40.0.0.0/8","51.0.0.0/8","104.40.0.0/13",
        "45.32.0.0/13","66.135.0.0/16","198.11.0.0/16",       
        "64.227.0.0/16","159.65.0.0/16","167.99.0.0/16",      
        "185.220.100.0/22","185.220.101.0/24",                  
        "104.21.0.0/16","172.64.0.0/13",                       
        "199.19.54.0/24","199.19.56.0/24","199.19.57.0/24",   
        "176.10.99.0/24","176.9.0.0/16",                       
        "95.216.0.0/16","95.217.0.0/16"})                      
        m_datacenterRanges[cidr] = "Datacenter/Hosting";

    emit logMessage("INFO", QString("[VPNDet] Loaded %1 VPN ranges, %2 datacenter ranges")
                    .arg(m_vpnRanges.size()).arg(m_datacenterRanges.size()));
}

AnonResult VPNTorDetector::detect(const QString& ip) const
{
    AnonResult r;

    QHostAddress addr(ip);
    if (addr.isLoopback() || addr.isLinkLocal() ||
        addr.isInSubnet(QHostAddress("10.0.0.0"),8)    ||
        addr.isInSubnet(QHostAddress("172.16.0.0"),12)  ||
        addr.isInSubnet(QHostAddress("192.168.0.0"),16)) {
        return r;
    }

    if (isTorExit(ip)) {
        r.isAnonymous = true;
        r.type        = AnonType::TOR_EXIT;
        r.provider    = "Tor Network";
        r.confidence  = 99;
        r.detectionMethods.append("TorExitList");
    }

    QString vpnProvider;
    if (isVPNRange(ip, vpnProvider)) {
        r.isAnonymous = true;
        if (r.type == AnonType::UNKNOWN) r.type = AnonType::VPN_PROVIDER;
        r.provider   = vpnProvider;
        r.confidence = qMax(r.confidence, 95);
        r.detectionMethods.append("VPNCIDRRange");
    }

    if (isDatacenterIP(ip)) {
        if (!r.isAnonymous) {
            r.isAnonymous = true;
            r.type        = AnonType::DATACENTER;
            r.confidence  = qMax(r.confidence, 70);
        }
        r.detectionMethods.append("DatacenterCIDR");
    }

    if (reverseDNSLooksLikeVPN(ip)) {
        r.isAnonymous = true;
        r.confidence  = qMax(r.confidence, 80);
        r.detectionMethods.append("ReverseDNS");
        if (r.type == AnonType::UNKNOWN) r.type = AnonType::VPN_PROVIDER;
    }

    QMutexLocker lk(&m_mutex);
    const_cast<VPNTorDetector*>(this)->m_totalChecked++;
    if (r.isAnonymous) {
        const_cast<VPNTorDetector*>(this)->m_totalAnon++;
        if (r.type == AnonType::TOR_EXIT) const_cast<VPNTorDetector*>(this)->m_totalTor++;
        if (r.type == AnonType::VPN_PROVIDER) const_cast<VPNTorDetector*>(this)->m_totalVPN++;
    }
    return r;
}

QVariantMap VPNTorDetector::detectAsMap(const QString& ip) const
{
    AnonResult r = detect(ip);
    QVariantMap m;
    m["ip"]               = ip;
    m["is_anonymous"]     = r.isAnonymous;
    m["type"]             = static_cast<int>(r.type);
    m["type_name"]        = [&]{
        switch(r.type) {
        case AnonType::TOR_EXIT:          return "Tor Exit Node";
        case AnonType::TOR_RELAY:         return "Tor Relay";
        case AnonType::VPN_PROVIDER:      return "VPN";
        case AnonType::DATACENTER:        return "Datacenter";
        case AnonType::OPEN_PROXY:        return "Open Proxy";
        case AnonType::RESIDENTIAL_PROXY: return "Residential Proxy";
        case AnonType::HOSTING_PROVIDER:  return "Hosting";
        default:                          return "Unknown";
        }
    }();
    m["provider"]         = r.provider;
    m["confidence"]       = r.confidence;
    m["detection_methods"]= r.detectionMethods;
    m["checked_at"]       = QDateTime::currentDateTime().toString(Qt::ISODate);
    return m;
}

void VPNTorDetector::detectAsync(const QStringList& ips)
{
    (void)QtConcurrent::run([this, ips] {
        for (const QString& ip : ips) {
            AnonResult r = detect(ip);
            if (r.isAnonymous) {
                emit anonymousIPDetected(ip, r);
                if (r.type == AnonType::TOR_EXIT)     emit torExitDetected(ip);
                if (r.type == AnonType::VPN_PROVIDER) emit vpnDetected(ip, r.provider);
                recordDetection(ip, r);
            }
        }
    });
}

bool VPNTorDetector::ipInCIDR(const QString& ipStr, const QString& cidr) const
{
    if (cidr == "any" || cidr.isEmpty()) return true;
    if (!cidr.contains('/')) return ipStr == cidr;
    QHostAddress ip(ipStr);
    QHostAddress network(cidr.section('/', 0, 0));
    int prefix = cidr.section('/', 1).toInt();
    return ip.isInSubnet(network, prefix);
}

bool VPNTorDetector::isTorExit(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_torExits.contains(ip);
}

bool VPNTorDetector::isVPNRange(const QString& ip, QString& providerOut) const
{
    QMutexLocker lk(&m_mutex);
    for (auto it = m_vpnRanges.constBegin(); it != m_vpnRanges.constEnd(); ++it) {
        if (ipInCIDR(ip, it.key())) {
            providerOut = it.value();
            return true;
        }
    }
    return false;
}

bool VPNTorDetector::isDatacenterIP(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    for (auto it = m_datacenterRanges.constBegin(); it != m_datacenterRanges.constEnd(); ++it) {
        if (ipInCIDR(ip, it.key())) return true;
    }
    return false;
}

bool VPNTorDetector::reverseDNSLooksLikeVPN(const QString& ip) const
{
    QString rdns = resolveReverseDNS(ip);
    if (rdns.isEmpty()) return false;
    rdns = rdns.toLower();
    
    static const QStringList vpnKeywords = {
        "vpn","proxy","socks","exit","relay","anonymizer","tunnel","private",
        "nord","express","proton","mullvad","pia","surfshark","hideip",
        "anonymize","anonym","anonymous","tor-exit","torproject",
        "hosting","vps","vserver","dedicated","datacenter","server",
        "cloud","linode","digitalocean","vultr","hetzner","ovh",
        "amazonaws","googlecloud","azure","contabo"
    };
    for (const QString& kw : vpnKeywords)
        if (rdns.contains(kw)) return true;
    return false;
}

QString VPNTorDetector::resolveReverseDNS(const QString& ip) const
{
    
    QHostInfo info = QHostInfo::fromName(ip);
    return info.hostName();
}

bool VPNTorDetector::hasOpenProxyPorts(const QString& ip)
{
    
    for (int port : VPN_PORTS) {
        QTcpSocket sock;
        sock.connectToHost(ip, port);
        if (sock.waitForConnected(400)) {
            sock.disconnectFromHost();
            emit logMessage("INFO", QString("[VPNDet] Open proxy port %1 on %2").arg(port).arg(ip));
            return true;
        }
    }
    return false;
}

void VPNTorDetector::updateTorExitList()
{
    
    QNetworkRequest req(QUrl("https://check.torproject.org/torbulkexitlist"));
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/4.0");
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        static bool warnedFail = false;      // warn once per failure streak, not every retry
        if (reply->error() != QNetworkReply::NoError) {
            if (!warnedFail) { warnedFail = true;
                emit logMessage("WARN", "[VPNDet] Tor exit-list source unreachable: " + reply->errorString()
                                + " — retrying quietly (existing list kept)."); }
            return;
        }
        warnedFail = false;                  // recovered → a future outage may warn again
        QMutexLocker lk(&m_mutex);
        m_torExits.clear();
        QString body = QString::fromUtf8(reply->readAll());
        for (const QString& line : body.split('\n')) {
            QString ip = line.trimmed();
            if (!ip.isEmpty() && !ip.startsWith('#'))
                m_torExits.insert(ip);
        }
        int count = m_torExits.size();
        lk.unlock();
        emit logMessage("INFO", QString("[VPNDet] Updated Tor exit list: %1 nodes").arg(count));
        emit updateComplete(count, m_vpnRanges.size());
    });
}

void VPNTorDetector::updateVPNRanges()
{
    
    QNetworkRequest req(QUrl("https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"));
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/4.0");
    QNetworkReply* reply = m_nam->get(req);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", "[VPNDet] VPN range update failed: " + reply->errorString());
            return;
        }
        QMutexLocker lk(&m_mutex);
        QString body = QString::fromUtf8(reply->readAll());
        int added = 0;
        for (const QString& line : body.split('\n')) {
            QString cidr = line.trimmed();
            if (!cidr.isEmpty() && !cidr.startsWith('#') && cidr.contains('/')) {
                if (!m_vpnRanges.contains(cidr)) {
                    m_vpnRanges[cidr] = "VPN (X4B feed)";
                    added++;
                }
            }
        }
        lk.unlock();
        emit logMessage("INFO", QString("[VPNDet] Added %1 VPN ranges from X4B feed").arg(added));
    });
}

void VPNTorDetector::scheduledUpdate()
{
    if (m_autoUpdate) { updateTorExitList(); updateVPNRanges(); }
}

void VPNTorDetector::addKnownTorExit(const QString& ip)
{
    QMutexLocker lk(&m_mutex); m_torExits.insert(ip);
}

void VPNTorDetector::addKnownVPNRange(const QString& cidr, const QString& provider)
{
    QMutexLocker lk(&m_mutex); m_vpnRanges[cidr] = provider;
}

void VPNTorDetector::addKnownDatacenterRange(const QString& cidr, const QString& asn)
{
    QMutexLocker lk(&m_mutex); m_datacenterRanges[cidr] = asn;
}

void VPNTorDetector::recordDetection(const QString& ip, const AnonResult& r)
{
    QMutexLocker lk(&m_mutex);
    m_detectionLog.prepend(QVariantMap{
        {"timestamp",  QDateTime::currentDateTime().toString(Qt::ISODate)},
        {"ip",         ip},
        {"type",       r.provider.isEmpty() ? "Anonymous" : r.provider},
        {"confidence", r.confidence},
        {"methods",    r.detectionMethods.join(", ")},
    });
    if (m_detectionLog.size() > 2000) m_detectionLog.removeLast();
}

QVariantList VPNTorDetector::recentDetections(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_detectionLog.mid(0, max);
}

QVariantMap VPNTorDetector::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"total_checked",    m_totalChecked},
        {"total_anonymous",  m_totalAnon},
        {"total_tor",        m_totalTor},
        {"total_vpn",        m_totalVPN},
        {"tor_exits_loaded", (int)m_torExits.size()},
        {"vpn_ranges",       (int)m_vpnRanges.size()},
        {"dc_ranges",        (int)m_datacenterRanges.size()},
    };
}

void VPNTorDetector::onTorListReady()
{
}

void VPNTorDetector::onVPNFeedReady()
{
}
