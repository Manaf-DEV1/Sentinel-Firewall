// ============================================================================
//  SentinelFirewall — embedded license public key
//
//  This is the SELLER's Ed25519 PUBLIC key (32 raw bytes). The firewall verifies
//  every license against it; only licenses signed with the matching PRIVATE key
//  (which YOU keep secret) will validate.
//
//  Until you run  tools/license/gen-keypair.sh  this stays all-zeros (the
//  "placeholder"), and LicenseManager treats licensing as NOT CONFIGURED — the
//  firewall runs unlocked so development is friction-free. The moment the keygen
//  script writes your real public key here and you rebuild, the license gate is
//  LIVE: no valid, machine-bound license → the firewall refuses to start.
//
//  GENERATED — do not hand-edit; re-run gen-keypair.sh to change it.
// ============================================================================
#pragma once

static const unsigned char SENTINEL_LICENSE_PUBKEY[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
};
