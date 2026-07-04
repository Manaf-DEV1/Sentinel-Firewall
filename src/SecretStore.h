// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QMutex>
#include <QString>
#include <QVariantMap>

class SecretStore : public QObject {
    Q_OBJECT
public:
    explicit SecretStore(const QString& storePath = "/var/lib/sentinel/secrets.enc",
                         QObject* parent = nullptr);
    ~SecretStore();

    bool    set(const QString& key, const QString& value);
    QString get(const QString& key) const;
    bool    remove(const QString& key);
    bool    contains(const QString& key) const;
    QStringList keys() const;
    void    clear();

    bool    isOpen()    const { return m_open; }
    QString storePath() const { return m_storePath; }

signals:
    void logMessage(const QString& level, const QString& msg);

private:
    bool    load();
    bool    save() const;
    QByteArray deriveKey() const;
    QByteArray encrypt(const QByteArray& plaintext, const QByteArray& key) const;
    QByteArray decrypt(const QByteArray& ciphertext, const QByteArray& key) const;
    QString machineId() const;

    mutable QMutex      m_mutex;
    QString             m_storePath;
    QMap<QString,QString> m_store;
    bool                m_open = false;
    QByteArray          m_derivedKey;   
    static constexpr int PBKDF2_ITERS = 200000;
    static constexpr int KEY_LEN      = 32;   
    static constexpr int IV_LEN       = 12;   
    static constexpr int TAG_LEN      = 16;   
};
