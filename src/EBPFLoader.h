// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QSet>

class EBPFLoader : public QObject {
    Q_OBJECT
public:
    explicit EBPFLoader(QObject* parent = nullptr);
    ~EBPFLoader();

    bool   load(const QString& interface);
    void   unload();
    bool   isLoaded() const { return m_loaded; }

    void   blockIP(const QString& ip);
    void   unblockIP(const QString& ip);
    void   blockIPv6(const QString& ip6);
    void   unblockIPv6(const QString& ip6);
    QStringList blockedIPs() const;

    void   blockPort(int port, const QString& proto = "TCP");
    void   allowPort(int port, const QString& proto = "TCP");

    void   allowlistIP(const QString& ip);
    void   removeAllowlistIP(const QString& ip);

    void   setRateLimitEnabled(bool on);
    void   setSYNFloodProtection(bool on);
    void   setPortACLEnabled(bool on);
    void   setNullScanBlocking(bool on);
    void   setXmasScanBlocking(bool on);

    QVariantMap statistics() const;

signals:
    void loaded(const QString& interface);
    void unloaded();
    void logMessage(const QString& level, const QString& msg);

private:
    bool   updateMap(const QString& mapName, const void* key, int keySize,
                     const void* value, int valSize);
    bool   deleteFromMap(const QString& mapName, const void* key, int keySize);
    quint32 ipToUint32(const QString& ip) const;
    int    findMapFd(const QString& name) const;
    void   setConfigFlag(int index, quint32 value);

    bool            m_loaded    = false;
    QString         m_interface;
    mutable QMutex  m_mutex;
    QSet<QString>   m_blockedIPs;
    QSet<QString>   m_allowlistIPs;

    void*           m_bpfObj   = nullptr;  
    void*           m_bpfLink  = nullptr;  
    int             m_progFd   = -1;
    int             m_ifindex  = -1;

    mutable int     m_fdBlockedIPs   = -1;
    mutable int     m_fdPortACL      = -1;
    mutable int     m_fdAllowlist    = -1;
    mutable int     m_fdConfig       = -1;
    mutable int     m_fdPktCounters  = -1;
    mutable int     m_fdByteCounters = -1;

    static constexpr const char* XDP_OBJ_PATH = "/usr/local/lib/sentinel/xdp_firewall.o";
};
