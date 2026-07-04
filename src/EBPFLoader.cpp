// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "EBPFLoader.h"
#include <QMutexLocker>
#include <QProcess>
#include <QFile>
#include <arpa/inet.h>

#ifdef HAS_LIBBPF
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#endif

EBPFLoader::EBPFLoader(QObject* parent) : QObject(parent) {}

EBPFLoader::~EBPFLoader() { unload(); }

bool EBPFLoader::load(const QString& interface)
{
    if (m_loaded) unload();
    m_interface = interface;

#ifdef HAS_LIBBPF
    
    if (!QFile::exists(XDP_OBJ_PATH)) {
        emit logMessage("WARN", QString("[eBPF] Object not found at %1 — compile with 'make'").arg(XDP_OBJ_PATH));
        emit logMessage("INFO", "[eBPF] Running in userspace-only mode");
        return false;
    }

    struct bpf_object* obj = bpf_object__open(XDP_OBJ_PATH);
    if (!obj) {
        emit logMessage("WARN", "[eBPF] bpf_object__open failed — check kernel version >= 5.15");
        return false;
    }
    m_bpfObj = obj;

    if (bpf_object__load(obj)) {
        emit logMessage("WARN", "[eBPF] bpf_object__load failed — check CAP_NET_ADMIN");
        bpf_object__close(obj);
        m_bpfObj = nullptr;
        return false;
    }

    struct bpf_program* prog = bpf_object__find_program_by_name(obj, "xdp_firewall");
    if (!prog) {
        emit logMessage("WARN", "[eBPF] Program 'xdp_firewall' not found in object");
        return false;
    }
    m_progFd = bpf_program__fd(prog);

    m_ifindex = if_nametoindex(interface.toLocal8Bit().constData());
    if (m_ifindex == 0) {
        emit logMessage("WARN", "[eBPF] Interface not found: " + interface);
        return false;
    }

    struct bpf_link* link = bpf_program__attach_xdp(prog, m_ifindex);
    if (!link) {
        emit logMessage("WARN", "[eBPF] Native XDP attach failed — trying generic mode");
        
        if (bpf_xdp_attach(m_ifindex, m_progFd, XDP_FLAGS_SKB_MODE, nullptr)) {
            emit logMessage("WARN", "[eBPF] Generic XDP attach also failed — userspace fallback");
            return false;
        }
    } else {
        m_bpfLink = link;
    }

    auto getMapFd = [&](const char* name) -> int {
        struct bpf_map* map = bpf_object__find_map_by_name(obj, name);
        return map ? bpf_map__fd(map) : -1;
    };
    m_fdBlockedIPs   = getMapFd("blocked_ips");
    m_fdPortACL      = getMapFd("port_acl");
    m_fdAllowlist    = getMapFd("allowlist_ips");
    m_fdConfig       = getMapFd("config_flags");
    m_fdPktCounters  = getMapFd("pkt_counters");
    m_fdByteCounters = getMapFd("byte_counters");

    setRateLimitEnabled(true);
    setSYNFloodProtection(true);
    setPortACLEnabled(true);
    setNullScanBlocking(true);
    setXmasScanBlocking(true);

    m_loaded = true;
    emit loaded(interface);
    emit logMessage("INFO", QString("[eBPF] XDP program loaded on %1 (ifindex=%2)")
                    .arg(interface).arg(m_ifindex));
    return true;

#else
    
    emit logMessage("INFO", "[eBPF] Compiled without libbpf — using iptables fallback");
    m_loaded = true;  
    emit loaded(interface);
    return true;
#endif
}

void EBPFLoader::unload()
{
    if (!m_loaded) return;
#ifdef HAS_LIBBPF
    if (m_bpfLink) {
        bpf_link__destroy(static_cast<struct bpf_link*>(m_bpfLink));
        m_bpfLink = nullptr;
    } else if (m_ifindex > 0) {
        bpf_xdp_detach(m_ifindex, XDP_FLAGS_SKB_MODE, nullptr);
    }
    if (m_bpfObj) {
        bpf_object__close(static_cast<struct bpf_object*>(m_bpfObj));
        m_bpfObj = nullptr;
    }
#endif
    m_loaded = false;
    emit unloaded();
    emit logMessage("INFO", "[eBPF] XDP program unloaded");
}

void EBPFLoader::blockIP(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    m_blockedIPs.insert(ip);

#ifdef HAS_LIBBPF
    if (m_fdBlockedIPs >= 0) {
        quint32 key = ipToUint32(ip);
        quint32 val = 1;
        bpf_map_update_elem(m_fdBlockedIPs, &key, &val, BPF_ANY);
    }
#else
    
    QProcess::execute("iptables", {"-A", "INPUT", "-s", ip, "-j", "DROP"});
    QProcess::execute("iptables", {"-A", "OUTPUT", "-d", ip, "-j", "DROP"});
#endif
    emit logMessage("INFO", "[eBPF] Blocked: " + ip);
}

void EBPFLoader::unblockIP(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    m_blockedIPs.remove(ip);

#ifdef HAS_LIBBPF
    if (m_fdBlockedIPs >= 0) {
        quint32 key = ipToUint32(ip);
        bpf_map_delete_elem(m_fdBlockedIPs, &key);
    }
#else
    QProcess::execute("iptables", {"-D", "INPUT", "-s", ip, "-j", "DROP"});
    QProcess::execute("iptables", {"-D", "OUTPUT", "-d", ip, "-j", "DROP"});
#endif
    emit logMessage("INFO", "[eBPF] Unblocked: " + ip);
}

void EBPFLoader::blockIPv6(const QString& ip6)
{
    QMutexLocker lk(&m_mutex);
#ifdef HAS_LIBBPF
    if (m_fdBlockedIPs >= 0) {
        struct in6_addr key6;
        inet_pton(AF_INET6, ip6.toLatin1().constData(), &key6);
        
        quint32 val = 1;
        
    }
#else
    QProcess::execute("ip6tables", {"-A", "INPUT", "-s", ip6, "-j", "DROP"});
#endif
    emit logMessage("INFO", "[eBPF] IPv6 Blocked: " + ip6);
}

void EBPFLoader::unblockIPv6(const QString& ip6)
{
#ifndef HAS_LIBBPF
    QProcess::execute("ip6tables", {"-D", "INPUT", "-s", ip6, "-j", "DROP"});
#endif
    emit logMessage("INFO", "[eBPF] IPv6 Unblocked: " + ip6);
}

void EBPFLoader::blockPort(int port, const QString& proto)
{
    quint8 protoNum = (proto.toUpper() == "UDP") ? 17 : 6;  
#ifdef HAS_LIBBPF
    if (m_fdPortACL >= 0) {
        quint32 key = ((quint32)protoNum << 16) | (quint16)port;
        quint32 val = 1;  
        bpf_map_update_elem(m_fdPortACL, &key, &val, BPF_ANY);
    }
#else
    QProcess::execute("iptables", {"-A","INPUT","-p",proto.toLower(),
                                   "--dport", QString::number(port),"-j","DROP"});
#endif
    emit logMessage("INFO", QString("[eBPF] Port blocked: %1/%2").arg(port).arg(proto));
}

void EBPFLoader::allowPort(int port, const QString& proto)
{
    quint8 protoNum = (proto.toUpper() == "UDP") ? 17 : 6;
#ifdef HAS_LIBBPF
    if (m_fdPortACL >= 0) {
        quint32 key = ((quint32)protoNum << 16) | (quint16)port;
        bpf_map_delete_elem(m_fdPortACL, &key);
    }
#endif
}

void EBPFLoader::allowlistIP(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    m_allowlistIPs.insert(ip);
#ifdef HAS_LIBBPF
    if (m_fdAllowlist >= 0) {
        quint32 key = ipToUint32(ip);
        quint32 val = 1;
        bpf_map_update_elem(m_fdAllowlist, &key, &val, BPF_ANY);
    }
#endif
}

void EBPFLoader::removeAllowlistIP(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    m_allowlistIPs.remove(ip);
#ifdef HAS_LIBBPF
    if (m_fdAllowlist >= 0) {
        quint32 key = ipToUint32(ip);
        bpf_map_delete_elem(m_fdAllowlist, &key);
    }
#endif
}

void EBPFLoader::setConfigFlag(int index, quint32 value)
{
#ifdef HAS_LIBBPF
    if (m_fdConfig >= 0)
        bpf_map_update_elem(m_fdConfig, &index, &value, BPF_ANY);
#endif
}

void EBPFLoader::setRateLimitEnabled(bool on)   { setConfigFlag(0, on ? 1 : 0); }
void EBPFLoader::setSYNFloodProtection(bool on)  { setConfigFlag(1, on ? 1 : 0); }
void EBPFLoader::setPortACLEnabled(bool on)      { setConfigFlag(2, on ? 1 : 0); }
void EBPFLoader::setNullScanBlocking(bool on)    { setConfigFlag(4, on ? 1 : 0); }
void EBPFLoader::setXmasScanBlocking(bool on)    { setConfigFlag(5, on ? 1 : 0); }

QVariantMap EBPFLoader::statistics() const
{
    QMutexLocker lk(&m_mutex);
    quint64 passed = 0, dropped = 0, rateLimited = 0, synFlooded = 0;

#ifdef HAS_LIBBPF
    
    auto readCounter = [&](int fd, quint32 idx) -> quint64 {
        if (fd < 0) return 0;
        int cpus = libbpf_num_possible_cpus();
        QVector<quint64> vals(cpus, 0);
        bpf_map_lookup_elem(fd, &idx, vals.data());
        quint64 sum = 0;
        for (quint64 v : vals) sum += v;
        return sum;
    };
    passed      = readCounter(m_fdPktCounters, 0);
    dropped     = readCounter(m_fdPktCounters, 1);
    rateLimited = readCounter(m_fdPktCounters, 2);
    synFlooded  = readCounter(m_fdPktCounters, 3);
#endif

    return {
        {"loaded",            m_loaded},
        {"interface",         m_interface},
        {"blocked_ips",       (int)m_blockedIPs.size()},
        {"allowlisted_ips",   (int)m_allowlistIPs.size()},
        {"packets_passed",    (qint64)passed},
        {"packets_dropped",   (qint64)dropped},
        {"rate_limited",      (qint64)rateLimited},
        {"syn_flood_dropped", (qint64)synFlooded},
    };
}

QStringList EBPFLoader::blockedIPs() const
{
    QMutexLocker lk(&m_mutex);
    return m_blockedIPs.values();
}

quint32 EBPFLoader::ipToUint32(const QString& ip) const
{
    struct in_addr addr;
    inet_pton(AF_INET, ip.toLatin1().constData(), &addr);
    return addr.s_addr;  
}
