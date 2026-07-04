// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QSet>
#include <QMap>
#include <QVariantMap>
#include <QNetworkAccessManager>

struct GeoEntry {
    QString country;
    QString countryName;
    QString continent;
    quint32 ipStart;
    quint32 ipEnd;
};

// IPv6 range (128-bit, big-endian bytes) — without this the engine silently
// ignores ALL IPv6 traffic, so an attacker just uses an IPv6 address to bypass
// country blocking entirely.
struct GeoEntry6 {
    QString country;
    quint8  start[16];
    quint8  end[16];
};

class GeoBlocker : public QObject {
    Q_OBJECT
public:
    explicit GeoBlocker(QObject* parent = nullptr);
    ~GeoBlocker();

    void   blockCountry(const QString& countryCode);
    void   allowCountry(const QString& countryCode);
    void   blockContinent(const QString& continent);  

    QString lookupCountry(const QString& ip) const;
    bool    isBlocked(const QString& ip) const;

    void   updateDatabase();
    void   loadDatabase(const QString& path);

    QSet<QString> blockedCountries() const;
    QVariantMap   statistics() const;

signals:
    void countryBlocked(const QString& ip, const QString& country);
    void databaseUpdated(int entries);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void onDatabaseDownloaded();

private:
    quint32             ipToUint32(const QString& ip) const;
    void                parseCSVDatabase(const QByteArray& data);
    void                loadBuiltinTable();
    // Download the monthly db-ip CSV, trying each candidate month in turn (the
    // current month's file 404s early each month) with a size cap + timeout.
    void                fetchGeoDb(const QStringList& months, int idx);

    mutable QMutex      m_mutex;
    QSet<QString>       m_blockedCountries;
    QList<GeoEntry>     m_entries;           // IPv4 ranges, sorted by ipStart
    QList<GeoEntry6>    m_entries6;          // IPv6 ranges, sorted by start[]
    QNetworkAccessManager* m_nam = nullptr;
    QTimer*             m_updateTimer = nullptr;

    mutable qint64  m_lookups  = 0;
    mutable qint64  m_blocked  = 0;
    QString         m_dbSource = "none";   // none | builtin-stub | csv
};
