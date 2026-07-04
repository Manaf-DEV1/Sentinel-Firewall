// ============================================================================
//  SentinelManager — ManagerServer
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  Compact HTTP/1.1 server (QTcpServer + minimal parser, Connection: close)
//  exposing two surfaces:
//    • appliance-facing fleet contract: /api/v1/fleet/{enroll,heartbeat,policy}
//    • operator API: /api/v1/manager/{appliances,appliance,policies,assign,health}
//  plus a minimal embedded console at "/". Operator endpoints require an admin
//  bearer token; appliance endpoints authenticate via the issued appliance key.
//
//  This is the v1 transport (plain HTTP, intended behind a TLS-terminating
//  reverse proxy / on an isolated mgmt network). Native TLS is a follow-up.
// ============================================================================
#pragma once

#include <QObject>
#include <QTcpServer>
#include <QHash>
#include <QByteArray>
#include <QString>

class FleetStore;
class QTcpSocket;

class ManagerServer : public QObject {
    Q_OBJECT
public:
    explicit ManagerServer(FleetStore* store, QObject* parent = nullptr);

    void setAdminToken(const QString& t);
    bool listen(quint16 port, const QString& bindAddress = QString());

    struct Reply { int code = 200; QByteArray contentType = "application/json"; QByteArray body; };

signals:
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onNewConnection();

private:
    void   onReadyRead(QTcpSocket* sock);
    Reply  route(const QString& method, const QString& path, const QByteArray& body,
                 const QHash<QString,QString>& headers);
    bool   adminAuthorized(const QHash<QString,QString>& headers) const;
    static QString bearer(const QHash<QString,QString>& headers);

    FleetStore*                       m_store = nullptr;
    QTcpServer*                       m_server = nullptr;
    QString                           m_adminToken;
    QHash<QTcpSocket*, QByteArray>    m_buffers;     // per-connection accumulation
};
