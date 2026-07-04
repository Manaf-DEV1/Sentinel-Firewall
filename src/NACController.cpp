// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "NACController.h"
#include <QUdpSocket>
#include <QSslSocket>
#include <QCryptographicHash>
#include <QMutexLocker>
#include <QDateTime>
#include <QHostAddress>

NACController::NACController(QObject* parent) : QObject(parent) {}

void NACController::setRADIUSServer(const QString& host, quint16 port, const QString& secret)
{
    QMutexLocker lk(&m_mutex);
    m_radiusHost   = host;
    m_radiusPort   = port;
    m_radiusSecret = secret;
    emit logMessage("INFO", QString("[NAC] RADIUS server: %1:%2").arg(host).arg(port));
}

void NACController::setLDAPServer(const QString& host, quint16 port,
                                   const QString& bindDN, const QString& bindPass,
                                   const QString& baseDN)
{
    QMutexLocker lk(&m_mutex);
    m_ldapHost     = host;
    m_ldapPort     = port;
    m_ldapBindDN   = bindDN;
    m_ldapBindPass = bindPass;
    m_ldapBaseDN   = baseDN;
    emit logMessage("INFO", QString("[NAC] LDAP server: %1:%2 base=%3").arg(host).arg(port).arg(baseDN));
}

NACResult NACController::authenticate(const NACRequest& req)
{
    
    {
        QMutexLocker lk(&m_mutex);
        if (m_macBlocklist.contains(req.macAddress)) {
            m_authFailed++;
            lk.unlock();
            emit authenticationFailed(req.macAddress, req.username,
                                       "MAC blocked: " + m_macBlocklist[req.macAddress]);
            return {NACDecision::DENY, 0, "MAC address is blocked"};
        }
        
        if (m_macAllowlist.contains(req.macAddress)) {
            m_authSuccess++;
            Session s{req.macAddress, req.ipAddress, "mac-auth",
                      m_defaultVLAN, QDateTime::currentDateTime(), QDateTime::currentDateTime()};
            m_sessions[req.macAddress] = s;
            lk.unlock();
            emit authenticationSuccess(req.macAddress, "mac-auth", m_defaultVLAN);
            return {NACDecision::ALLOW, m_defaultVLAN, "MAC allowlisted"};
        }
    }

    NACResult result;
    {
        QMutexLocker lk(&m_mutex);
        bool hasRadius = !m_radiusHost.isEmpty();
        lk.unlock();
        if (hasRadius) {
            result = authenticateRADIUS(req);
            if (result.decision == NACDecision::ALLOW) {
                QMutexLocker lk2(&m_mutex);
                m_authSuccess++;
                m_sessions[req.macAddress] = {
                    req.macAddress, req.ipAddress, req.username,
                    result.vlanId, QDateTime::currentDateTime(), QDateTime::currentDateTime()
                };
                lk2.unlock();
                emit authenticationSuccess(req.macAddress, req.username, result.vlanId);
                return result;
            }
        }
    }

    {
        QMutexLocker lk(&m_mutex);
        bool hasLdap = !m_ldapHost.isEmpty();
        lk.unlock();
        if (hasLdap && !req.username.isEmpty()) {
            result = authenticateLDAP(req);
            if (result.decision == NACDecision::ALLOW) {
                QMutexLocker lk2(&m_mutex);
                m_authSuccess++;
                m_sessions[req.macAddress] = {
                    req.macAddress, req.ipAddress, req.username,
                    result.vlanId, QDateTime::currentDateTime(), QDateTime::currentDateTime()
                };
                lk2.unlock();
                emit authenticationSuccess(req.macAddress, req.username, result.vlanId);
                return result;
            }
        }
    }

    result = checkLocalPolicy(req);

    QMutexLocker lk(&m_mutex);
    if (result.decision == NACDecision::ALLOW || result.decision == NACDecision::QUARANTINE) {
        m_authSuccess++;
        m_sessions[req.macAddress] = {
            req.macAddress, req.ipAddress, req.username.isEmpty() ? "guest" : req.username,
            result.vlanId, QDateTime::currentDateTime(), QDateTime::currentDateTime()
        };
    } else {
        m_authFailed++;
    }
    lk.unlock();

    if (result.decision == NACDecision::DENY || result.decision == NACDecision::QUARANTINE)
        emit authenticationFailed(req.macAddress, req.username, result.reason);
    else
        emit authenticationSuccess(req.macAddress, req.username, result.vlanId);

    return result;
}

NACResult NACController::authenticateRADIUS(const NACRequest& req)
{
    
    if (!sendRADIUSPacket({
            {"User-Name",     req.username},
            {"User-Password", req.password},
            {"NAS-IP-Address","127.0.0.1"},
            {"Calling-Station-Id", req.macAddress},
        }, const_cast<QVariantMap&>(req.attributes)))
    {
        return {NACDecision::DENY, 0, "RADIUS unreachable"};
    }

    QString response = req.attributes.value("_radius_response","").toString();
    if (response == "Access-Accept") {
        int vlan = req.attributes.value("Tunnel-Private-Group-ID", m_defaultVLAN).toInt();
        return {NACDecision::ALLOW, vlan, "RADIUS accepted"};
    }
    return {NACDecision::DENY, 0, "RADIUS rejected: " + response};
}

bool NACController::sendRADIUSPacket(const QVariantMap& attrs, QVariantMap& response)
{

    QUdpSocket sock;
    sock.bind(QHostAddress::LocalHost, 0);

    QByteArray pkt;
    pkt.append('\x01');  
    pkt.append('\x01');  
    pkt.append('\x00'); pkt.append('\x14');  
    pkt.append(QByteArray(16, '\x00'));  

    QByteArray user = attrs["User-Name"].toString().toUtf8();
    pkt.append('\x01');
    pkt.append((char)(2 + user.size()));
    pkt.append(user);

    quint16 len = (quint16)pkt.size();
    pkt[2] = (char)(len >> 8);
    pkt[3] = (char)(len & 0xFF);

    QMutexLocker lk(&m_mutex);
    sock.writeDatagram(pkt, QHostAddress(m_radiusHost), m_radiusPort);
    lk.unlock();

    if (!sock.waitForReadyRead(3000)) return false;

    QByteArray resp = sock.readAll();
    if (resp.size() < 4) return false;

    quint8 code = (quint8)resp[0];
    if      (code == 2) { response["_radius_response"] = "Access-Accept"; return true; }
    else if (code == 3) { response["_radius_response"] = "Access-Reject";  return true; }
    return false;
}

NACResult NACController::authenticateLDAP(const NACRequest& req)
{

    QSslSocket sock;
    QMutexLocker lk(&m_mutex);
    QString host = m_ldapHost;
    quint16 port = m_ldapPort;
    QString bindDN = QString("uid=%1,%2").arg(req.username, m_ldapBaseDN);
    lk.unlock();

    sock.connectToHost(host, port);
    if (!sock.waitForConnected(3000)) {
        emit logMessage("WARN", "[NAC] LDAP connect failed: " + host);
        return {NACDecision::DENY, 0, "LDAP unreachable"};
    }

    QByteArray bindReq;

    QByteArray dn   = bindDN.toUtf8();
    QByteArray pass = req.password.toUtf8();

    bindReq.append('\x30');  
    int seqLen = 10 + dn.size() + pass.size();
    bindReq.append((char)seqLen);
    
    bindReq.append('\x02'); bindReq.append('\x01'); bindReq.append('\x01');
    
    bindReq.append('\x60');
    int brLen = 5 + dn.size() + pass.size();
    bindReq.append((char)brLen);
    
    bindReq.append('\x02'); bindReq.append('\x01'); bindReq.append('\x03');
    
    bindReq.append('\x04'); bindReq.append((char)dn.size()); bindReq.append(dn);
    
    bindReq.append('\x80'); bindReq.append((char)pass.size()); bindReq.append(pass);

    sock.write(bindReq);
    if (!sock.waitForReadyRead(3000)) return {NACDecision::DENY, 0, "LDAP timeout"};

    QByteArray resp = sock.readAll();

    if (resp.contains("\x0a\x01\x00")) {
        
        return {NACDecision::ALLOW, m_defaultVLAN, "LDAP authenticated"};
    }
    return {NACDecision::DENY, 0, "LDAP authentication failed"};
}

NACResult NACController::checkLocalPolicy(const NACRequest& req)
{
    
    if (req.username.isEmpty()) {
        emit newDeviceDetected(req.macAddress, req.ipAddress);
        return {NACDecision::QUARANTINE, m_guestVLAN, "Unknown device — guest VLAN"};
    }
    return {NACDecision::DENY, 0, "No authentication method succeeded"};
}

bool NACController::isAuthenticated(const QString& mac) const
{
    QMutexLocker lk(&m_mutex);
    return m_sessions.contains(mac);
}

void NACController::deauthenticate(const QString& mac)
{
    QMutexLocker lk(&m_mutex);
    m_sessions.remove(mac);
}

void NACController::expireSessions(int maxAgeMinutes)
{
    QMutexLocker lk(&m_mutex);
    QDateTime cutoff = QDateTime::currentDateTime().addSecs(-maxAgeMinutes * 60);
    for (auto it = m_sessions.begin(); it != m_sessions.end(); ) {
        if (it.value().lastSeen < cutoff)
            it = m_sessions.erase(it);
        else
            ++it;
    }
}

QVariantList NACController::activeSessions() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const Session& s : m_sessions) {
        out.append(QVariantMap{
            {"mac",        s.macAddress},
            {"ip",         s.ipAddress},
            {"user",       s.username},
            {"vlan",       s.vlanId},
            {"start_time", s.startTime.toString(Qt::ISODate)},
            {"last_seen",  s.lastSeen.toString(Qt::ISODate)},
        });
    }
    return out;
}

void NACController::addMACAllowlist(const QString& mac, const QString&)
{
    QMutexLocker lk(&m_mutex);
    m_macAllowlist.insert(mac.toLower().remove(':').remove('-'));
}

void NACController::addMACBlocklist(const QString& mac, const QString& reason)
{
    QMutexLocker lk(&m_mutex);
    m_macBlocklist[mac.toLower()] = reason;
}

void NACController::addGuestVLAN(int vlanId, const QString&)
{
    QMutexLocker lk(&m_mutex);
    m_guestVLANs[vlanId] = QString("guest-vlan-%1").arg(vlanId);
}

QVariantMap NACController::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"active_sessions", (int)m_sessions.size()},
        {"auth_success",    m_authSuccess},
        {"auth_failed",     m_authFailed},
        {"mac_allowlist",   (int)m_macAllowlist.size()},
        {"mac_blocklist",   (int)m_macBlocklist.size()},
        {"radius_server",   m_radiusHost},
        {"ldap_server",     m_ldapHost},
    };
}
