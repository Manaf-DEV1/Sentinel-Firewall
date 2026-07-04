// ============================================================================
//  SentinelFirewall — LicenseManager
//
//  Signed-license + hardware-lock anti-theft. The firewall verifies an Ed25519
//  signature (made with the seller's private key) over a license that is BOUND
//  to a specific machine's hardware fingerprint and optional expiry. A copied
//  binary/appliance on different hardware computes a different fingerprint, so
//  its license no longer validates → it refuses to start.
//
//  Self-contained (QtCore/QtNetwork + OpenSSL). No dependency on the engine.
// ============================================================================
#pragma once

#include <QString>
#include <QByteArray>
#include <QDateTime>

struct LicenseStatus {
    bool      valid      = false;
    bool      configured = true;   // false → licensing not set up (placeholder key); run unlocked
    QString   reason;              // human-readable (for logs)
    QString   customer;
    QString   edition;
    QString   fingerprint;         // the machine fingerprint the license is bound to
    QDateTime expires;             // invalid QDateTime → perpetual
};

namespace LicenseManager {

// Diagnostic breakdown of the inputs that feed hardwareFingerprint(). Lets a
// caller tell the difference between a value that is merely WEAK (no strong DMI
// anchor present — e.g. a VM/container without SMBIOS) and one that is BOGUS
// (the root-only DMI components dropped out because we aren't root, so it won't
// match what the service computes). Without this, `--print-fingerprint` run
// without sudo silently emits a different-but-still-64-hex value, the vendor
// binds a license to it, and the real owner is locked out.
struct FingerprintInfo {
    QString fingerprint;          // identical to hardwareFingerprint()
    bool machineId     = false;   // /etc/machine-id was present
    bool productUuid   = false;   // /sys/class/dmi/id/product_uuid (root-only) present
    bool productSerial = false;   // /sys/class/dmi/id/product_serial (root-only) present
    bool mac           = false;   // a stable hardware MAC was found
    bool strong        = false;   // productUuid || productSerial (a real node-lock anchor)
};

// Compute the fingerprint AND report which components contributed. The hash is
// byte-for-byte identical to hardwareFingerprint() for the same inputs.
FingerprintInfo fingerprintInfo();

// Stable per-machine fingerprint: sha256 hex of machine-id + DMI product UUID +
// product serial + primary MAC. Hardware-bound parts (UUID/MAC) change when an
// image is copied to different hardware — that's the node-lock. Thin wrapper
// over fingerprintInfo().
QString hardwareFingerprint();

// Full check: file present? signature valid (embedded pubkey)? bound to THIS
// machine? not expired? Returns configured=false (and valid=true) when the
// embedded public key is the all-zero placeholder (licensing not yet activated).
LicenseStatus check(const QString& licensePath = QStringLiteral("/etc/sentinel/license.key"));

// Low-level Ed25519 one-shot verify (OpenSSL). pub must be 32 raw bytes.
bool verifyEd25519(const QByteArray& pub32, const QByteArray& msg, const QByteArray& sig);

// True if the embedded public key is the placeholder (all zeros).
bool licensingConfigured();

}  // namespace LicenseManager
