// ============================================================================
//  SentinelManager — central fleet manager for SentinelFirewall
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
//
//  Headless service. Appliances enroll + heartbeat in; operators drive it via
//  the console at "/" or the /api/v1/manager/* API. Configuration via env:
//    SENTINEL_MANAGER_PORT          (default 9700)
//    SENTINEL_MANAGER_BIND          (default all interfaces)
//    SENTINEL_MANAGER_ENROLL_TOKEN  (shared one-time token new appliances present)
//    SENTINEL_MANAGER_ADMIN_TOKEN   (operator API / console bearer token)
//    SENTINEL_MANAGER_STORE         (default /var/lib/sentinel-manager/fleet.json)
// ============================================================================
#include "FleetStore.h"
#include "ManagerServer.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QTextStream>

static void logLine(const QString& level, const QString& msg)
{
    QTextStream(stdout) << '[' << QDateTime::currentDateTime().toString(Qt::ISODate)
                        << "][" << level << "] " << msg << '\n';
    QTextStream(stdout).flush();
}

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("SentinelManager");

    const quint16 port = static_cast<quint16>(qEnvironmentVariableIntValue("SENTINEL_MANAGER_PORT"));
    const QString  bind       = qEnvironmentVariable("SENTINEL_MANAGER_BIND").trimmed();
    const QString  enrollTok  = qEnvironmentVariable("SENTINEL_MANAGER_ENROLL_TOKEN").trimmed();
    const QString  adminTok   = qEnvironmentVariable("SENTINEL_MANAGER_ADMIN_TOKEN").trimmed();
    const QString  storePath  = qEnvironmentVariable("SENTINEL_MANAGER_STORE",
                                    QStringLiteral("/var/lib/sentinel-manager/fleet.json"));

    FleetStore store;
    store.setPersistPath(storePath);
    store.setEnrollmentToken(enrollTok);
    QObject::connect(&store, &FleetStore::logMessage, &logLine);
    store.load();

    ManagerServer server(&store);
    server.setAdminToken(adminTok);
    QObject::connect(&server, &ManagerServer::logMessage, &logLine);

    if (enrollTok.isEmpty())
        logLine("WARN", "SENTINEL_MANAGER_ENROLL_TOKEN not set — appliance enrollment is DISABLED.");
    if (adminTok.isEmpty())
        logLine("WARN", "SENTINEL_MANAGER_ADMIN_TOKEN not set — operator API/console is DISABLED.");

    if (!server.listen(port == 0 ? 9700 : port, bind))
        return 1;

    logLine("INFO", "SentinelManager ready.");
    return app.exec();
}
