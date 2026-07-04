// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "GeoBlocker.h"
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QMutexLocker>
#include <QHostAddress>
#include <QProcess>
#include <QDate>
#include <QFile>
#include <QTextStream>
#include <QJsonDocument>
#include <QJsonObject>
#include <algorithm>
#include <cstring>
#include <arpa/inet.h>

GeoBlocker::GeoBlocker(QObject* parent) : QObject(parent)
{
    m_nam = new QNetworkAccessManager(this);

    m_updateTimer = new QTimer(this);
    m_updateTimer->setInterval(7 * 24 * 60 * 60 * 1000);
    connect(m_updateTimer, &QTimer::timeout, this, &GeoBlocker::updateDatabase);
    // BUG: this timer was created but never started, and nothing triggered the
    // FIRST download — so unless an operator manually placed geoip.csv, the
    // engine ran forever on the 4-range builtin stub and "didn't work".
    m_updateTimer->start();

    loadDatabase("/var/lib/sentinel/geoip.csv");

    // No real database on disk → fetch one shortly after startup (delay lets
    // the network come up; the weekly timer keeps it fresh afterwards).
    if (m_dbSource != "csv") {
        QTimer::singleShot(30'000, this, [this]{
            if (m_dbSource != "csv") {
                emit logMessage("INFO", "[Geo] No GeoIP database on disk — downloading db-ip country-lite now");
                updateDatabase();
            }
        });
    }
}

GeoBlocker::~GeoBlocker() {}

void GeoBlocker::blockCountry(const QString& code)
{
    QMutexLocker lk(&m_mutex);
    m_blockedCountries.insert(code.toUpper());
    emit logMessage("INFO", "[Geo] Blocking country: " + code);
}

void GeoBlocker::allowCountry(const QString& code)
{
    QMutexLocker lk(&m_mutex);
    m_blockedCountries.remove(code.toUpper());
    emit logMessage("INFO", "[Geo] Allowing country: " + code);
}

void GeoBlocker::blockContinent(const QString& continent)
{
    
    static const QMap<QString, QStringList> continentMap = {
        {"AS", {"CN","RU","KP","IR","SY","AF","IQ","YE","PK","MM","LA","KZ","UZ","TM","TJ","KG"}},
        {"EU", {}},  
        {"NA", {}},
        {"AF", {"LY","SD","SO","ER","SS","CF","CD","ML","NE","TD","NG"}},
    };
    for (const QString& cc : continentMap.value(continent.toUpper()))
        blockCountry(cc);
    emit logMessage("INFO", "[Geo] Blocking continent: " + continent);
}

QString GeoBlocker::lookupCountry(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    m_lookups++;

    QHostAddress addr(ip);
    if (addr.isNull()) return {};

    // IPv4 (incl. v4-mapped v6 like ::ffff:1.2.3.4, which toIPv4Address resolves).
    bool okV4 = false;
    const quint32 ipInt = addr.toIPv4Address(&okV4);
    if (okV4) {
        int lo = 0, hi = m_entries.size() - 1, result = -1;
        while (lo <= hi) {
            int mid = (lo + hi) / 2;
            if (m_entries[mid].ipStart <= ipInt) { result = mid; lo = mid + 1; }
            else                                  { hi = mid - 1; }
        }
        if (result >= 0 && ipInt <= m_entries[result].ipEnd)
            return m_entries[result].country;
        return {};
    }

    // IPv6 — closes the bypass where any IPv6 address evaded geoblocking entirely.
    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
        const Q_IPV6ADDR a = addr.toIPv6Address();
        int lo = 0, hi = m_entries6.size() - 1, result = -1;
        while (lo <= hi) {
            int mid = (lo + hi) / 2;
            if (memcmp(m_entries6[mid].start, a.c, 16) <= 0) { result = mid; lo = mid + 1; }
            else                                              { hi = mid - 1; }
        }
        if (result >= 0 && memcmp(a.c, m_entries6[result].end, 16) <= 0)
            return m_entries6[result].country;
    }
    return {};
}

bool GeoBlocker::isBlocked(const QString& ip) const
{
    QString country = lookupCountry(ip);
    if (country.isEmpty()) return false;
    bool blocked;
    {
        QMutexLocker lk(&m_mutex);
        blocked = m_blockedCountries.contains(country);
        if (blocked) m_blocked++;                 // m_blocked is mutable
    }
    // Emit OUTSIDE the lock: a slot that calls back into GeoBlocker (statistics /
    // isBlocked / blockedCountries) would otherwise re-lock m_mutex and deadlock.
    if (blocked) emit const_cast<GeoBlocker*>(this)->countryBlocked(ip, country);
    return blocked;
}

void GeoBlocker::updateDatabase()
{
    const QDate today = QDate::currentDate();
    // db-ip publishes monthly; the current month's file 404s until it's published,
    // so fall back to the previous month.
    fetchGeoDb({ today.toString("yyyy-MM"), today.addMonths(-1).toString("yyyy-MM") }, 0);
}

void GeoBlocker::fetchGeoDb(const QStringList& months, int idx)
{
    if (idx >= months.size()) {
        emit logMessage("WARN", "[Geo] GeoIP DB download failed for all candidate months — "
                                "keeping current database");
        return;
    }
    const QString url = "https://download.db-ip.com/free/dbip-country-lite-" +
                        months[idx] + ".csv.gz";
    QNetworkRequest req{QUrl(url)};
    req.setHeader(QNetworkRequest::UserAgentHeader, "SentinelFirewall/4.0");
    QNetworkReply* reply = m_nam->get(req);

    // DoS GUARD: a malicious/compromised mirror could stream forever. Abort if the
    // response blows past a sane ceiling (the lite gz is a few MB).
    connect(reply, &QNetworkReply::downloadProgress, reply,
            [reply](qint64 recv, qint64){ if (recv > 512LL * 1024 * 1024) reply->abort(); });
    // Don't hang on a stalled download.
    QTimer* to = new QTimer(reply);
    to->setSingleShot(true);
    connect(to, &QTimer::timeout, reply, [reply]{ reply->abort(); });
    to->start(60'000);

    connect(reply, &QNetworkReply::finished, this, [this, reply, months, idx] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            emit logMessage("WARN", QString("[Geo] DB download failed (%1): %2 — trying fallback")
                            .arg(months[idx], reply->errorString()));
            fetchGeoDb(months, idx + 1);                 // try the previous month
            return;
        }
        const QByteArray data = reply->readAll();
        QFile f("/var/lib/sentinel/geoip.csv.gz");
        if (f.open(QFile::WriteOnly | QFile::Truncate)) { f.write(data); f.close(); }
        QProcess::execute("gzip", {"-df", "/var/lib/sentinel/geoip.csv.gz"});
        loadDatabase("/var/lib/sentinel/geoip.csv");      // parse swaps in only on success
    });
}

void GeoBlocker::loadDatabase(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) {
        emit logMessage("WARN", "[Geo] Database not found: " + path +
                        " — run update or place a db-ip/GeoLite2 CSV at this path");
        loadBuiltinTable();
        return;
    }
    // Cap the read — never slurp an unbounded local file into RAM.
    const QByteArray data = f.read(256LL * 1024 * 1024);
    parseCSVDatabase(data);               // swaps the live tables in ONLY if it parsed a real DB
    bool empty;
    { QMutexLocker lk(&m_mutex); empty = m_entries.isEmpty() && m_entries6.isEmpty(); }
    if (empty) loadBuiltinTable();        // never be left with no data at all
}

void GeoBlocker::loadBuiltinTable()
{

    static const QList<std::tuple<quint32,quint32,const char*>> builtinRanges = {
        
        {0x3E000000, 0x3E00FFFF, "KP"},  
        
        {0x2E000000, 0x2EFFFFFF, "IR"},
        
        {0x5F000000, 0x5FFFFFFF, "RU"},
        
        {0x76000000, 0x77FFFFFF, "CN"},
    };
    QMutexLocker lk(&m_mutex);
    m_entries.clear();
    m_entries6.clear();
    for (const auto& [start, end, cc] : builtinRanges) {
        GeoEntry e;
        e.ipStart = start;
        e.ipEnd   = end;
        e.country = cc;
        m_entries.append(e);
    }
    m_dbSource = "builtin-stub";
    emit logMessage("WARN", QString("[Geo] Built-in GeoIP STUB loaded (%1 ranges only — NOT a real database; "
        "country blocking is ineffective until the db-ip download completes)").arg(m_entries.size()));
}

void GeoBlocker::parseCSVDatabase(const QByteArray& data)
{
    // Parse into LOCAL lists first; swap into the live tables only if the result is
    // a plausible database. The old code cleared m_entries up front, so a corrupt /
    // truncated / HTML-error download (or a MITM) wiped a working DB and silently
    // disabled geoblocking — a fail-open.
    QList<GeoEntry>  local4;
    QList<GeoEntry6> local6;
    static const int kMaxEntries = 6'000'000;     // DoS cap on attacker-influenced input

    QTextStream ts(data);
    while (!ts.atEnd()) {
        if (local4.size() + local6.size() >= kMaxEntries) break;
        QString line = ts.readLine().trimmed();
        if (line.isEmpty() || line.startsWith('#')) continue;

        QStringList parts = line.split(',');
        if (parts.size() < 3) continue;

        const QString first = parts[0].trimmed().remove('"');
        const QString last  = parts[1].trimmed().remove('"');
        const QString cc    = parts.last().trimmed().remove('"');
        if (cc.length() != 2) continue;

        QHostAddress firstAddr(first), lastAddr(last);
        bool okF = false, okL = false;
        const quint32 f4 = firstAddr.toIPv4Address(&okF);
        const quint32 l4 = lastAddr.toIPv4Address(&okL);
        if (okF && okL) {
            GeoEntry e; e.ipStart = f4; e.ipEnd = l4; e.country = cc.toUpper();
            local4.append(e);
        } else if (firstAddr.protocol() == QAbstractSocket::IPv6Protocol &&
                   lastAddr.protocol()  == QAbstractSocket::IPv6Protocol) {
            GeoEntry6 e; e.country = cc.toUpper();
            const Q_IPV6ADDR fa = firstAddr.toIPv6Address();
            const Q_IPV6ADDR la = lastAddr.toIPv6Address();
            memcpy(e.start, fa.c, 16);
            memcpy(e.end,   la.c, 16);
            local6.append(e);
        }
    }

    std::sort(local4.begin(), local4.end(),
              [](const GeoEntry& a, const GeoEntry& b){ return a.ipStart < b.ipStart; });
    std::sort(local6.begin(), local6.end(),
              [](const GeoEntry6& a, const GeoEntry6& b){ return memcmp(a.start, b.start, 16) < 0; });

    const int total = local4.size() + local6.size();
    // A real GeoIP DB has tens of thousands+ of ranges. Refuse to install a result
    // small enough to be a failed/garbage download — keep whatever we already had.
    if (total < 1000) {
        emit logMessage("WARN", QString("[Geo] Parsed only %1 ranges — looks like a bad "
            "download; keeping existing database").arg(total));
        return;
    }

    {
        QMutexLocker lk(&m_mutex);
        m_entries  = std::move(local4);
        m_entries6 = std::move(local6);
        m_dbSource = "csv";
    }
    emit logMessage("INFO", QString("[Geo] GeoIP database loaded: %1 IPv4 + %2 IPv6 ranges")
                    .arg(m_entries.size()).arg(m_entries6.size()));
    emit databaseUpdated(total);
}

QSet<QString> GeoBlocker::blockedCountries() const
{
    QMutexLocker lk(&m_mutex);
    return m_blockedCountries;
}

QVariantMap GeoBlocker::statistics() const
{
    QMutexLocker lk(&m_mutex);
    return {
        {"entries",           (int)m_entries.size()},
        {"entries_v6",        (int)m_entries6.size()},
        {"blocked_countries", (int)m_blockedCountries.size()},
        {"lookups",           m_lookups},
        {"blocked_total",     m_blocked},
        // honesty: "builtin-stub" means decisions are near-meaningless;
        // "csv" means a real db-ip/GeoLite2 database is loaded.
        {"database_source",   m_dbSource},
    };
}

void GeoBlocker::onDatabaseDownloaded()
{
    
}
