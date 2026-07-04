# SentinelFirewall
https://www.youtube.com/watch?v=NRCJt-MJZbE
A firewall that holds files mid-flight, reverse-engineers them, and lets an AI (Claude) decide BLOCK or ALLOW. Built solo in C++/Qt for Linux.
but it can handle it without claude as well .
 What it actually does:

Instead of just pattern-matching, it runs a full analyst workflow on every suspicious file: signature scan → unpack/decode recursively → disassembly → decompilation → sandbox detonation → behavioral check → then escalates to Claude if it's still unsure.

Clean stuff gets through in under a second. Real threats get caught, attributed, and quarantined.

 Scores (real, from the test suite)

Detection: 40/40 (100%)** — including polymorphic and AI-mutated samples
False positives: 0/5 (0%)** — clean JPEGs, PDFs, ZIPs never flagged
Fuzz / robustness: 103 malformed inputs → 0 crashes**
Attack surface: control plane loopback-only**, only honeypot decoys exposed to network

Tests are all benign (EICAR stand-in payloads). I also test it with real malwares from malware bazaar and it stopped all of it except some apk's and ELF's but it did worked very well . 

 Why it's different

 The final verdict comes from Claude, weighing decompiled code, sandbox behavior, and import analysis — not a static classifier. If Claude is unreachable, it fails closed (file gets held, never blindly released).
Format-aware: it won't mistake a compressed JPEG or PDF for packed malware. That's why false positives are zero.
Catches hash-changing polymorphic junk by recursively unpacking and looking at what's actually there.
Built-in self-red-team: a PenTester agent attacks the firewall's own posture and suggests fixes.

 Quick start

```bash
sudo ./install.sh
sudo systemctl start sentinel
./run-gui.sh



The AI arbiter needs your own Anthropic key (BYO). Without it, the deterministic pipeline still works fine.

Not built for enterprise throughput — it's a single-host engine (~8 concurrent analyses).

Still in test version, rough edges exist.

Built by Manaf AL-Dulaimi. More in the docs if you want the deep dive.
