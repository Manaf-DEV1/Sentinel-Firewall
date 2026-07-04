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
#include <QNetworkAccessManager>
#include <QDateTime>

class SignatureUpdater : public QObject {
    Q_OBJECT
public:
    explicit SignatureUpdater(QObject* parent = nullptr);
    ~SignatureUpdater();

    void start();
    void stop();

    void updateAll();
    void updateETOpen();
    void updateCommunityRules();
    void updateSSLBL();
    void updateFeodoTracker();

    QString generateCVERule(const QString& cveId, const QString& description,
                             double cvss, const QString& product,
                             const QString& exploitPayload = "");

    bool deployRule(const QString& rule);

    QVariantMap statistics() const;
    QDateTime   lastUpdateTime() const { return m_lastUpdate; }
    int         totalRulesLoaded() const;

signals:
    void updateComplete(int totalRules, int newRules);
    void ruleDeployed(const QString& rule);
    void logMessage(const QString& level, const QString& msg);

private slots:
    void scheduledUpdate();
    void onETOpenReply();

private:
    void  writeRulesFile(const QString& path, const QByteArray& data);
    bool  reloadSuricata();
    int   countRules(const QString& path) const;
    void  purgeOldRules(int retentionDays = 30);
    QString rulesDirPath() const { return "/etc/suricata/rules"; }

    mutable QMutex          m_mutex;
    bool                    m_running   = false;
    QNetworkAccessManager*  m_nam       = nullptr;
    QTimer*                 m_timer     = nullptr;
    QDateTime               m_lastUpdate;
    int                     m_totalRules= 0;
    int                     m_autoRulesSid = 9000000;  

    static constexpr const char* ET_OPEN_URL  =
        "https://rules.emergingthreats.net/open/suricata-6.0/emerging-all.rules.tar.gz";
    static constexpr const char* COMMUNITY_URL=
        "https://www.snort.org/downloads/community/community-rules.tar.gz";
    static constexpr const char* SSLBL_URL    =
        "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules";
    static constexpr const char* FEODO_URL    =
        "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.rules";
    static constexpr const char* CUSTOM_RULES =
        "/etc/suricata/rules/sentinel-auto.rules";
};
