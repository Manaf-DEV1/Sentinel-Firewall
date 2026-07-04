// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "SecretStore.h"
#include <QFile>
#include <QMutexLocker>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QRandomGenerator>
#include <QCryptographicHash>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

SecretStore::SecretStore(const QString& storePath, QObject* parent)
    : QObject(parent), m_storePath(storePath)
{
    
    m_derivedKey = deriveKey();
    if (m_derivedKey.isEmpty()) {
        emit logMessage("WARN", "[SecretStore] Key derivation failed");
        return;
    }
    load();
}

SecretStore::~SecretStore()
{
    save();
    
    m_derivedKey.fill(0);
}

QString SecretStore::machineId() const
{
    QFile f("/etc/machine-id");
    if (f.open(QFile::ReadOnly))
        return QString::fromUtf8(f.readAll()).trimmed();
    
    QFile hf("/etc/hostname");
    if (hf.open(QFile::ReadOnly))
        return QCryptographicHash::hash(hf.readAll(), QCryptographicHash::Sha256).toHex();
    return "sentinel-default-machine-id";
}

QByteArray SecretStore::deriveKey() const
{
    QString id = machineId();

    static const QByteArray SALT = QByteArray::fromHex(
        "a3f2c1d8e4b5967f234ab10cd87654321fedcba9876543210abcdef1234567890");

    QByteArray key(KEY_LEN, '\0');
    int ok = PKCS5_PBKDF2_HMAC(
        id.toUtf8().constData(), id.toUtf8().size(),
        reinterpret_cast<const unsigned char*>(SALT.constData()), SALT.size(),
        PBKDF2_ITERS, EVP_sha256(),
        KEY_LEN, reinterpret_cast<unsigned char*>(key.data()));

    return ok ? key : QByteArray();
}

QByteArray SecretStore::encrypt(const QByteArray& plaintext, const QByteArray& key) const
{
    
    QByteArray iv(IV_LEN, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(iv.data()), IV_LEN) != 1)
        return {};

    QByteArray ciphertext(plaintext.size(), '\0');
    QByteArray tag(TAG_LEN, '\0');

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};

    int len = 0, clen = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                       reinterpret_cast<const unsigned char*>(key.constData()),
                       reinterpret_cast<const unsigned char*>(iv.constData()));
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()),
                      &len,
                      reinterpret_cast<const unsigned char*>(plaintext.constData()),
                      plaintext.size());
    clen = len;
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()) + clen, &len);
    clen += len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN,
                        reinterpret_cast<void*>(tag.data()));
    EVP_CIPHER_CTX_free(ctx);

    ciphertext.resize(clen);
    
    return iv + tag + ciphertext;
}

QByteArray SecretStore::decrypt(const QByteArray& data, const QByteArray& key) const
{
    if (data.size() < IV_LEN + TAG_LEN) return {};

    QByteArray iv         = data.left(IV_LEN);
    QByteArray tag        = data.mid(IV_LEN, TAG_LEN);
    QByteArray ciphertext = data.mid(IV_LEN + TAG_LEN);

    QByteArray plaintext(ciphertext.size(), '\0');
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};

    int len = 0, plen = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                       reinterpret_cast<const unsigned char*>(key.constData()),
                       reinterpret_cast<const unsigned char*>(iv.constData()));
    EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plaintext.data()),
                      &len,
                      reinterpret_cast<const unsigned char*>(ciphertext.constData()),
                      ciphertext.size());
    plen = len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN,
                        const_cast<void*>(reinterpret_cast<const void*>(tag.constData())));
    int ok = EVP_DecryptFinal_ex(ctx,
                                  reinterpret_cast<unsigned char*>(plaintext.data()) + plen, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ok != 1) return {};  
    plen += len;
    plaintext.resize(plen);
    return plaintext;
}

bool SecretStore::load()
{
    QFile f(m_storePath);
    if (!f.exists()) { m_open = true; return true; }  
    if (!f.open(QFile::ReadOnly)) { m_open = true; return false; }

    QByteArray fileContents = f.readAll();
    f.close();
    if (fileContents.trimmed().isEmpty()) {
        m_open = true;
        return true;
    }

    QByteArray blob      = QByteArray::fromBase64(fileContents.trimmed());
    if (blob.isEmpty()) {
        emit logMessage("WARN", "[SecretStore] Empty/invalid base64 in secrets store. Starting fresh.");
        QFile::remove(m_storePath);
        m_open = true;
        return true;
    }

    QByteArray plaintext = decrypt(blob, m_derivedKey);
    if (plaintext.isEmpty()) {
        emit logMessage("WARN", "[SecretStore] Decryption failed — wrong machine or tampered file. Starting fresh.");
        QFile::remove(m_storePath);
        m_open = true;
        return true;
    }

    QJsonParseError perr;
    QJsonDocument doc = QJsonDocument::fromJson(plaintext, &perr);
    if (perr.error != QJsonParseError::NoError || !doc.isObject()) {
        emit logMessage("WARN", QString("[SecretStore] Invalid JSON in secrets store (%1). Starting fresh.")
            .arg(perr.errorString()));
        QFile::remove(m_storePath);
        m_open = true;
        return true;
    }

    const QJsonObject obj = doc.object();
    QMutexLocker lk(&m_mutex);
    m_store.clear();
    for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
        const QJsonValue v = it.value();
        if (v.isString())
            m_store[it.key()] = v.toString();
    }
    m_open = true;
    return true;
}

bool SecretStore::save() const
{
    if (!m_open || m_derivedKey.isEmpty()) return false;

    QMutexLocker lk(&m_mutex);
    QJsonObject obj;
    for (auto it = m_store.constBegin(); it != m_store.constEnd(); ++it)
        obj[it.key()] = it.value();
    lk.unlock();

    QByteArray plaintext = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    QByteArray ciphertext= encrypt(plaintext, m_derivedKey);
    if (ciphertext.isEmpty()) return false;

    QFile f(m_storePath);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
    f.write(ciphertext.toBase64());
    return true;
}

bool SecretStore::set(const QString& key, const QString& value)
{
    QMutexLocker lk(&m_mutex);
    m_store[key] = value;
    lk.unlock();
    return save();
}

QString SecretStore::get(const QString& key) const
{
    QMutexLocker lk(&m_mutex);
    return m_store.value(key);
}

bool SecretStore::remove(const QString& key)
{
    QMutexLocker lk(&m_mutex);
    m_store.remove(key);
    lk.unlock();
    return save();
}

bool SecretStore::contains(const QString& key) const
{
    QMutexLocker lk(&m_mutex);
    return m_store.contains(key);
}

QStringList SecretStore::keys() const
{
    QMutexLocker lk(&m_mutex);
    return m_store.keys();
}

void SecretStore::clear()
{
    QMutexLocker lk(&m_mutex);
    m_store.clear();
    lk.unlock();
    save();
}
