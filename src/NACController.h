// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QTcpSocket>
#include <QSslSocket>
#include <QNetworkAccessManager>

enum class NACDecision { ALLOW, DENY, QUARANTINE, GUEST_VLAN };

struct NACRequest {
    QString  macAddress;
    QString  ipAddress;
    QString  username;
    QString  password;
    QString  eapMethod;   
    QVariantMap attributes;  
};

struct NACResult {
    NACDecision decision;
    int         vlanId    = 0;
    QString     reason;
    QStringList policies;
    QVariantMap radiusAttributes;
};

class NACController : public QObject {
    Q_OBJECT
public:
    explicit NACController(QObject* parent = nullptr);

    void   setRADIUSServer(const QString& host, quint16 port, const QString& secret);

    void   setLDAPServer(const QString& host, quint16 port,
                         const QString& bindDN, const QString& bindPass,
                         const QString& baseDN);

    NACResult authenticate(const NACRequest& req);
    bool      isAuthenticated(const QString& macAddress) const;
    void      deauthenticate(const QString& macAddress);

    QVariantList activeSessions() const;
    void         expireSessions(int maxAgeMinutes = 480);

    void         addMACAllowlist(const QString& mac, const QString& owner = "");
    void         addMACBlocklist(const QString& mac, const QString& reason = "");
    void         addGuestVLAN(int vlanId, const QString& network);

    QVariantMap  statistics() const;

signals:
    void authenticationSuccess(const QString& mac, const QString& user, int vlan);
    void authenticationFailed(const QString& mac, const QString& user, const QString& reason);
    void newDeviceDetected(const QString& mac, const QString& ip);
    void logMessage(const QString& level, const QString& msg);

private:
    NACResult  authenticateRADIUS(const NACRequest& req);
    NACResult  authenticateLDAP(const NACRequest& req);
    NACResult  checkLocalPolicy(const NACRequest& req);
    bool       sendRADIUSPacket(const QVariantMap& attrs, QVariantMap& response);
    bool       queryLDAP(const QString& filter, QVariantMap& result);

    struct Session {
        QString   macAddress;
        QString   ipAddress;
        QString   username;
        int       vlanId   = 0;
        QDateTime startTime;
        QDateTime lastSeen;
    };

    mutable QMutex      m_mutex;
    QString             m_radiusHost;
    quint16             m_radiusPort   = 1812;
    QString             m_radiusSecret;
    QString             m_ldapHost;
    quint16             m_ldapPort     = 389;
    QString             m_ldapBindDN;
    QString             m_ldapBindPass;
    QString             m_ldapBaseDN;

    QMap<QString, Session>  m_sessions;   
    QSet<QString>           m_macAllowlist;
    QMap<QString,QString>   m_macBlocklist;
    QMap<int,QString>       m_guestVLANs;
    int                     m_defaultVLAN = 10;
    int                     m_guestVLAN   = 100;
    int                     m_quarantineVLAN = 999;

    qint64  m_authSuccess = 0;
    qint64  m_authFailed  = 0;
};
