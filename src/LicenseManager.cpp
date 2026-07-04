// ============================================================================
//  SentinelFirewall — LicenseManager implementation
// ============================================================================
#include "LicenseManager.h"
#include "LicensePublicKey.h"

#include <QFile>
#include <QCryptographicHash>
#include <QNetworkInterface>
#include <QStringList>

#include <openssl/evp.h>

namespace {

QString readTrimmed(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return QString();
    QString s = QString::fromUtf8(f.readAll()).trimmed();
    f.close();
    return s;
}

// Lowest (sorted) non-loopback, non-virtual hardware MAC — a stable hardware id.
// Sorting makes the choice DETERMINISTIC across reboots / multi-NIC / USB-NIC /
// interface re-enumeration, so the fingerprint doesn't drift and lock out the owner.
QString primaryMac()
{
    static const QStringList virt = {
        "docker","veth","br-","virbr","vmnet","vboxnet","wg","tun","tap",
        "bond","wlan","cni","flannel","kube","zt","tailscale","ham","gre","sit"
    };
    // NB: "wlan" is skipped on purpose — Wi-Fi MACs are randomized per-SSID/per-
    // association by default on modern Linux (NetworkManager MAC randomization),
    // so anchoring the node-lock on them would drift and lock out the owner.
    QStringList macs;
    for (const QNetworkInterface& ni : QNetworkInterface::allInterfaces()) {
        if (ni.flags() & QNetworkInterface::IsLoopBack) continue;
        const QString hw = ni.hardwareAddress().toLower();
        if (hw.isEmpty() || hw == "00:00:00:00:00:00") continue;
        const QString name = ni.name();
        bool skip = false;
        for (const QString& p : virt) if (name.startsWith(p)) { skip = true; break; }
        if (skip) continue;
        macs << hw;
    }
    macs.sort();
    return macs.isEmpty() ? QString() : macs.first();
}

}  // namespace

namespace LicenseManager {

bool licensingConfigured()
{
    for (unsigned char b : SENTINEL_LICENSE_PUBKEY)
        if (b != 0x00) return true;
    return false;
}

FingerprintInfo fingerprintInfo()
{
    const QString machineId = readTrimmed("/etc/machine-id");
    const QString uuid      = readTrimmed("/sys/class/dmi/id/product_uuid");   // root-only
    const QString serial    = readTrimmed("/sys/class/dmi/id/product_serial"); // root-only
    const QString mac       = primaryMac();

    FingerprintInfo fi;
    fi.machineId     = !machineId.isEmpty();
    fi.productUuid   = !uuid.isEmpty();
    fi.productSerial = !serial.isEmpty();
    fi.mac           = !mac.isEmpty();
    fi.strong        = fi.productUuid || fi.productSerial;   // a real DMI node-lock anchor

    // Minimum-entropy guard: refuse a degenerate hash (e.g. "|||" on a container
    // with no machine-id/DMI/MAC). Empty fingerprint == "cannot fingerprint" —
    // callers MUST treat it as an error, never bind a license to it.
    if (!fi.machineId && !fi.productUuid && !fi.mac) {
        fi.fingerprint = QString();
        return fi;
    }
    const QByteArray joined = (machineId + '|' + uuid + '|' + serial + '|' + mac).toUtf8();
    fi.fingerprint = QString::fromLatin1(
        QCryptographicHash::hash(joined, QCryptographicHash::Sha256).toHex());
    return fi;
}

QString hardwareFingerprint() { return fingerprintInfo().fingerprint; }

bool verifyEd25519(const QByteArray& pub32, const QByteArray& msg, const QByteArray& sig)
{
    if (pub32.size() != 32 || sig.size() != 64) return false;
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, nullptr,
        reinterpret_cast<const unsigned char*>(pub32.constData()),
        static_cast<size_t>(pub32.size()));
    if (!pkey) return false;

    bool ok = false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1) {
        ok = (EVP_DigestVerify(
                  ctx,
                  reinterpret_cast<const unsigned char*>(sig.constData()),
                  static_cast<size_t>(sig.size()),
                  reinterpret_cast<const unsigned char*>(msg.constData()),
                  static_cast<size_t>(msg.size())) == 1);
    }
    if (ctx) EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

LicenseStatus check(const QString& licensePath)
{
    LicenseStatus st;

    // Licensing not activated (placeholder key) → run UNLOCKED so development /
    // pre-activation use isn't blocked. Once gen-keypair.sh writes a real key,
    // this branch is gone and the gate is enforced.
    if (!licensingConfigured()) {
        st.valid = true;
        st.configured = false;
        st.reason = "licensing not configured (development/unlocked build)";
        return st;
    }
    st.fingerprint = hardwareFingerprint();
    if (st.fingerprint.isEmpty()) {
        st.reason = "cannot compute a hardware fingerprint on this host (no machine-id/DMI/MAC)";
        return st;
    }

    QFile f(licensePath);
    if (!f.open(QFile::ReadOnly)) {
        st.reason = "license file not found at " + licensePath;
        return st;
    }
    // Parse simple "key: value" lines.
    QString customer, hwfp, issued, expires, edition, sigB64;
    const QList<QByteArray> lines = f.readAll().split('\n');
    f.close();
    for (const QByteArray& raw : lines) {
        const QString line = QString::fromUtf8(raw).trimmed();
        if (line.isEmpty() || line.startsWith('#')) continue;
        const int c = line.indexOf(':');
        if (c < 0) continue;
        const QString k = line.left(c).trimmed().toLower();
        const QString v = line.mid(c + 1).trimmed();
        if      (k == "customer") customer = v;
        else if (k == "hwfp")     hwfp     = v;
        else if (k == "issued")   issued   = v;
        else if (k == "expires")  expires  = v;
        else if (k == "edition")  edition  = v;
        else if (k == "sig")      sigB64   = v;
    }
    if (customer.isEmpty() || hwfp.isEmpty() || sigB64.isEmpty()) {
        st.reason = "license file malformed (missing customer/hwfp/sig)";
        return st;
    }

    // Verify signature over the canonical message (MUST match issue-license.sh).
    const QByteArray msg = (customer + '|' + hwfp + '|' + issued + '|' +
                            expires + '|' + edition).toUtf8();
    const QByteArray sig = QByteArray::fromBase64(sigB64.toUtf8());
    const QByteArray pub(reinterpret_cast<const char*>(SENTINEL_LICENSE_PUBKEY), 32);
    if (!verifyEd25519(pub, msg, sig)) {
        st.reason = "license signature INVALID (not issued by this vendor, or tampered)";
        return st;
    }

    // Node-lock: the license must be bound to THIS machine.
    if (hwfp.compare(st.fingerprint, Qt::CaseInsensitive) != 0) {
        st.reason = "license is for a different machine (hardware fingerprint mismatch)";
        return st;
    }

    // Expiry (blank / "never" / "perpetual" = no expiry).
    const QString e = expires.toLower();
    if (!e.isEmpty() && e != "never" && e != "perpetual") {
        const QDateTime exp = QDateTime::fromString(expires, Qt::ISODate);
        if (!exp.isValid()) {
            // Fail CLOSED: a license meant to be time-limited whose date we can't
            // parse must NOT silently become perpetual.
            st.reason = "license has an unparseable expiry date ('" + expires + "')";
            return st;
        }
        st.expires = exp;
        if (QDateTime::currentDateTime() > exp) {
            st.reason = "license EXPIRED on " + expires;
            return st;
        }
    }

    st.valid    = true;
    st.customer = customer;
    st.edition  = edition;
    st.reason   = "valid";
    return st;
}

}  // namespace LicenseManager
