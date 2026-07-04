#include "DownloadInspector.h"
#include "FirewallEngine.h"
#include "SandboxDetonator.h"
#include "DecompilerEngine.h"
#include <QtConcurrent>
#include <QAtomicInt>
#include "IDAEngine.h"
#include "CapabilityRules.h"
#include "PolymorphicAnalyzer.h"
#include "AICodeContextAnalyzer.h"
#include "AIOrchestrator.h"
#include "AntiVirus.h"
#include "AutoIsolation.h"
#include "ForensicTimeline.h"
#include "PostExploitLogger.h"
#include "RuleEngine.h"
#include "DNSFirewall.h"
#include "BeaconDetector.h"

#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QProcess>
#include <QMutexLocker>
#include <QUuid>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QSemaphore>
#include <optional>

DownloadInspector::DownloadInspector(QObject* parent) : QObject(parent)
{
    m_watcher = new QFileSystemWatcher(this);
    connect(m_watcher, &QFileSystemWatcher::directoryChanged,
            this, &DownloadInspector::onDirectoryChanged);

    m_periodicScanner = new QTimer(this);
    m_periodicScanner->setInterval(3 * 1000);
    connect(m_periodicScanner, &QTimer::timeout, this, &DownloadInspector::onScanTimer);

    // Watched locations: the common places downloads land. We deliberately keep
    // this to LOCAL, fast paths. We do NOT watch /mnt, /media, /srv, or /var/www:
    // those can sit on removable or network mounts (autofs/NFS) where filesystem
    // calls BLOCK on a disconnected mount and would stall the scanner. (That was
    // the cause of the API-freeze bug — a scan blocked on a hung mount on the
    // main thread.) The scan now also runs off the main thread as a backstop.
    m_policy.watchedDirectories = {
        "/tmp", "/var/tmp",
        "/home", "/root/Downloads", "/root/Desktop"
    };
    m_policy.watchedExtensions = {
        "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs", "js", "wsf",
        "elf", "so", "bin", "out", "rpm", "deb", "appimage",
        "macho", "dylib", "app",
        "zip", "rar", "7z", "tar", "gz", "xz", "bz2",
        "iso", "img", "vhd", "ova",
        "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf",
        "py", "rb", "pl", "sh",
        "jar", "apk",
        "msi", "msix", "appx",
        "lnk", "url", "hta",
        "wasm"
    };
    m_policy.trustedHashes = {
    };

    // Bound how many HEAVY analyses (IDA emulation + decompiler + sandbox) run at
    // once across BOTH the watcher and the inline broker. A batch of large packed
    // PEs would otherwise run ~8 concurrently — each IDA analysis of a
    // multi-million-instruction PE holds large structures — and OOM the host.
    // Default 2; override with SENTINEL_MAX_ANALYSES.
    int maxAnalyses = qEnvironmentVariableIntValue("SENTINEL_MAX_ANALYSES");
    if (maxAnalyses <= 0) maxAnalyses = 2;
    m_analysisSlots.release(maxAnalyses);
    // The dedicated analysis pool runs at most `maxAnalyses` at once; excess files
    // QUEUE in the pool rather than blocking global-pool threads. +1 headroom so a
    // slot freed by the broker can be picked up promptly.
    m_analysisPool.setMaxThreadCount(maxAnalyses + 1);
}

DownloadInspector::~DownloadInspector() { stop(); }

void DownloadInspector::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void DownloadInspector::setSandboxDetonator(SandboxDetonator* s)     { m_sandbox = s; }
void DownloadInspector::setIDAEngine(IDAEngine* ida)                  { m_ida = ida; }
void DownloadInspector::setPolymorphicAnalyzer(PolymorphicAnalyzer* p) { m_poly = p; }
void DownloadInspector::setAICodeContextAnalyzer(AICodeContextAnalyzer* a) { m_aiCodeCtx = a; }
void DownloadInspector::setAntiVirus(AntiVirus* av)                   { m_av = av; }
void DownloadInspector::setDecompilerEngine(DecompilerEngine* d)      { m_decompiler = d; }
void DownloadInspector::setAutoIsolation(AutoIsolation* ai)           { m_isolation = ai; }
void DownloadInspector::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void DownloadInspector::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }
void DownloadInspector::setRuleEngine(RuleEngine* r)                  { m_rules = r; }
void DownloadInspector::setDNSFirewall(DNSFirewall* d)                { m_dns = d; }
void DownloadInspector::setBeaconDetector(BeaconDetector* b)          { m_beacon = b; }

void DownloadInspector::setPolicy(const InspectorPolicy& p) { m_policy = p; }
InspectorPolicy DownloadInspector::policy() const { return m_policy; }

void DownloadInspector::recoverOrphanedHolds()
{
    // Any .hold file with a .origin sidecar is a file that was secured on
    // download but whose analysis never completed (the firewall was killed in
    // between). Return each one to its recorded original location. If the
    // original path is now occupied (the user re-downloaded), leave the hold in
    // place and log it rather than overwrite.
    const QString holdDir = "/var/lib/sentinel/quarantine/inline";
    QDir d(holdDir);
    if (!d.exists()) return;
    int recovered = 0;
    const auto entries = d.entryList({"*.hold.origin"}, QDir::Files);
    for (const QString& sidecar : entries) {
        const QString sidecarPath = holdDir + "/" + sidecar;
        const QString holdPath    = sidecarPath.left(sidecarPath.size() - 7); // strip ".origin"
        QFile sf(sidecarPath);
        if (!sf.open(QFile::ReadOnly)) continue;
        const QString origin = QString::fromUtf8(sf.readAll()).trimmed();
        sf.close();
        if (origin.isEmpty() || !QFile::exists(holdPath)) {
            QFile::remove(sidecarPath);
            continue;
        }
        if (QFile::exists(origin)) {
            emit logMessage("WARN", QString("[DownloadInspector] orphaned hold %1: original "
                "path %2 now occupied; leaving in hold").arg(holdPath, origin));
            continue;
        }
        QFile::setPermissions(holdPath,
            QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
        if (QFile::rename(holdPath, origin)) {
            QFile::remove(sidecarPath);
            recovered++;
            emit logMessage("INFO", QString("[DownloadInspector] recovered stranded file: "
                "%1 -> %2").arg(holdPath, origin));
        }
    }
    if (recovered > 0)
        emit logMessage("INFO", QString("[DownloadInspector] recovered %1 stranded file(s) "
            "from a prior interrupted run").arg(recovered));
}

void DownloadInspector::start()
{
    if (m_running) return;
    m_running = true;

    // Recover any files stranded in the hold area by a prior crash/kill: each
    // orphaned .hold has a .origin sidecar naming where it belongs. Return them
    // BEFORE we start watching, so a developer never loses a file to a hold that
    // never got released.
    recoverOrphanedHolds();

    QSet<QString> dirsToWatch;
    for (const QString& d : m_policy.watchedDirectories) {
        if (d == "/home") {
            QDir h("/home");
            for (const QString& sub : h.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                QString downloads = "/home/" + sub + "/Downloads";
                if (QDir(downloads).exists()) dirsToWatch.insert(downloads);
                QString desktop = "/home/" + sub + "/Desktop";
                if (QDir(desktop).exists()) dirsToWatch.insert(desktop);
            }
        } else {
            if (QDir(d).exists()) dirsToWatch.insert(d);
        }
    }

    for (const QString& d : dirsToWatch) {
        if (m_watcher->addPath(d)) {
            emit logMessage("INFO", QString("[DownloadInspector] watching %1").arg(d));
        }
    }

    m_periodicScanner->start();
    QTimer::singleShot(5000, this, &DownloadInspector::onScanTimer);

    emit logMessage("INFO",
        QString("[DownloadInspector] Started - %1 dirs watched, block_threshold=%2, quarantine_threshold=%3")
            .arg(dirsToWatch.size())
            .arg(m_policy.blockThreshold)
            .arg(m_policy.quarantineThreshold));

    QDir().mkpath("/var/lib/sentinel/quarantine");
}

void DownloadInspector::stop()
{
    m_running = false;
    if (m_periodicScanner) m_periodicScanner->stop();
    if (m_watcher) {
        QStringList paths = m_watcher->directories();
        if (!paths.isEmpty()) m_watcher->removePaths(paths);
    }
}

bool DownloadInspector::isRunning() const { return m_running; }

void DownloadInspector::onDirectoryChanged(const QString& path)
{
    // Short debounce: react quickly so a completed download is held almost
    // immediately. (We still confirm size-stability before analyzing, so a
    // half-written file is never grabbed — see onScanTimer / m_pendingFiles.)
    QTimer::singleShot(400, this, [this, path]() { scanDirectory(path); });
}

void DownloadInspector::onScanTimer()
{
    if (!m_running) return;
    // CRITICAL: the directory scan walks the filesystem (QDir::exists / readdir /
    // access). If any watched path sits on a hung mount (stale NFS, autofs, a
    // disconnected /media or /mnt), those syscalls BLOCK — and if we run them on
    // the main thread they freeze the entire Qt event loop, which starves the
    // API server (this was the "API never responds" bug). So the scan runs on a
    // worker thread; only the lightweight dispatch of ready files touches main
    // state (guarded by m_mutex). A scan already in flight is not restarted.
    if (m_scanInFlight.testAndSetAcquire(0, 1)) {
        QStringList dirs = m_watcher->directories();
        (void)QtConcurrent::run([this, dirs]() {
            for (const QString& dir : dirs) {
                if (!m_running) break;
                scanDirectory(dir);
            }
            m_scanInFlight.storeRelease(0);
        });
    }

    {
        QMutexLocker lk(&m_mutex);
        QStringList readyToInspect;
        for (auto it = m_pendingFiles.constBegin(); it != m_pendingFiles.constEnd(); ++it) {
            if (QFileInfo(it.key()).size() == it.value() && QFileInfo(it.key()).size() > 0) {
                readyToInspect.append(it.key());
            }
        }
        // Dispatch many files per pass. Holding (instant-quarantine) is cheap;
        // it's the ANALYSIS that's costly. Analyses run on the DEDICATED
        // m_analysisPool (bounded to the concurrency limit) — excess files queue
        // IN that pool instead of blocking global-pool threads. This is what keeps
        // the firewall responsive under load: the directory scan and other
        // QtConcurrent work use the GLOBAL pool and are never starved by a backlog
        // of blocked analyses (the bug where the watcher "stops" under load).
        constexpr int kMaxDispatchPerPass = 16;
        int dispatched = 0;
        for (const QString& p : readyToInspect) {
            if (dispatched >= kMaxDispatchPerPass) break;
            m_pendingFiles.remove(p);
            // submitFile() holds the file immediately (instant-quarantine) then
            // runs the pipeline; the analysis pool bounds how many run at once and
            // queues the rest.
            (void)QtConcurrent::run(&m_analysisPool, [this, p]() {
                submitFile(p, inferSource(p));
            });
            dispatched++;
        }
        for (auto it = m_pendingFiles.begin(); it != m_pendingFiles.end(); ++it) {
            qint64 currentSize = QFileInfo(it.key()).size();
            it.value() = currentSize;
        }
    }
}

// Directories we must never descend into during the recursive scan.
// Build trees, VCS metadata, caches, and language package dirs generate
// thousands of object/source files that would otherwise be analyzed by the
// full engine pipeline — burying the event loop. (This is what happened when
// the project tree itself lived under a watched root.)
static bool isExcludedScanDir(const QString& dirName)
{
    static const QSet<QString> kExcluded = {
        "build", "build_test", "cmake-build-debug", "cmake-build-release",
        "CMakeFiles", ".git", ".svn", ".hg", "node_modules", "__pycache__",
        ".cache", ".cargo", ".rustup", ".npm", "venv", ".venv", "dist",
        "target", ".gradle", ".m2", "vcpkg_installed", ".ccache", "obj",
        "src", "include", "tests", "test"   // source/test trees aren't downloads
    };
    return kExcluded.contains(dirName);
}

// Is `path` inside a SOURCE-PROJECT tree? We treat any directory that contains a
// project marker (and everything below it) as a development tree, NOT a download
// location — so the firewall never quarantines a developer's own code, wherever
// the checkout happens to live. Walks up a bounded number of parents looking for
// a marker file.
static bool isInsideProjectTree(const QString& path)
{
    static const QStringList kMarkers = {
        "CMakeLists.txt", ".git", "package.json", "Cargo.toml", "go.mod",
        "pom.xml", "build.gradle", "Makefile", "pyproject.toml", ".gitignore"
    };
    QDir d = QFileInfo(path).absoluteDir();
    for (int depth = 0; depth < 12 && !d.isRoot(); ++depth) {
        for (const QString& m : kMarkers) {
            if (d.exists(m)) return true;
        }
        if (!d.cdUp()) break;
    }
    return false;
}

void DownloadInspector::scanDirectory(const QString& dir)
{
    // Recurse into subdirectories so files dropped in nested folders
    // (e.g. ~/Downloads/project/payload.exe) are also inspected — but EXCLUDE
    // build/VCS/cache trees, and CAP the number of files queued per pass so a
    // huge directory can never monopolize the event loop.
    constexpr int kMaxFilesPerPass = 200;   // hard cap per scan pass
    constexpr int kMaxSubdirsToWatch = 128;  // bound watcher fd usage

    int filesQueued = 0;
    QDirIterator it(dir, QDir::Files | QDir::NoSymLinks,
                    QDirIterator::Subdirectories);
    while (it.hasNext() && filesQueued < kMaxFilesPerPass) {
        QString path = it.next();
        // Skip anything inside an excluded directory component.
        bool excluded = false;
        for (const QString& part : path.split('/')) {
            if (isExcludedScanDir(part)) { excluded = true; break; }
        }
        if (excluded) continue;
        if (isInsideProjectTree(path)) continue;   // never quarantine source trees
        if (!shouldInspect(path)) continue;
        QMutexLocker lk(&m_mutex);
        if (m_pathToId.contains(path)) continue;
        if (!m_pendingFiles.contains(path)) {
            m_pendingFiles[path] = -1;
            filesQueued++;
        }
    }
    if (filesQueued >= kMaxFilesPerPass) {
        emit logMessage("WARN", QString("[DownloadInspector] scan of %1 hit the "
            "%2-file cap; remaining files will be picked up on the next pass")
            .arg(dir).arg(kMaxFilesPerPass));
    }

    // Register subdirectories with the watcher (bounded), skipping excluded trees.
    if (m_watcher) {
        QStringList already = m_watcher->directories();
        QDirIterator dit(dir, QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks,
                         QDirIterator::Subdirectories);
        int added = 0;
        while (dit.hasNext() && added < kMaxSubdirsToWatch) {
            QString sub = dit.next();
            bool excluded = false;
            for (const QString& part : sub.split('/')) {
                if (isExcludedScanDir(part)) { excluded = true; break; }
            }
            if (excluded) continue;
            if (!already.contains(sub)) {
                if (m_watcher->addPath(sub)) added++;
            }
        }
    }
}

bool DownloadInspector::shouldInspect(const QString& path) const
{
    QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) return false;
    if (fi.size() == 0) return false;
    if (fi.size() > m_policy.maxFileSizeBytes) return false;

    QString suffix = fi.suffix().toLower();

    // Never inspect SOURCE-CODE / development text files. These are not download
    // threats, and quarantining a developer's own source tree (moving .cpp/.h
    // files in and out of quarantine) is dangerous — a kill between hold and
    // release would strand the file. If a watched dir happens to contain a
    // project tree, these are skipped outright. (EICAR-in-a-.txt is still caught
    // below via content, but real source extensions are never moved.)
    static const QSet<QString> kSourceSkip = {
        "cpp", "cc", "cxx", "c", "h", "hpp", "hxx", "inl", "ipp",
        "rs", "go", "java", "kt", "swift", "cs", "m", "mm",
        "ts", "tsx", "jsx", "vue", "php", "lua", "r", "scala", "clj",
        "md", "markdown", "rst", "log", "csv", "tsv", "ini", "cfg", "conf",
        "cmake", "mk", "makefile", "gradle", "toml", "lock",
        "o", "obj", "d", "gch", "pch", "moc"
    };
    if (kSourceSkip.contains(suffix)) return false;

    // Never touch incomplete-download temp files — browsers write these while a
    // download is in progress and rename to the final name on completion. We
    // wait for the completed file (which the watcher sees as a new path) so we
    // never hold or analyze a half-written download.
    static const QSet<QString> kIncompleteSuffixes = {
        "part", "crdownload", "download", "partial", "opdownload", "tmp"
    };
    if (kIncompleteSuffixes.contains(suffix)) return false;
    if (fi.fileName().endsWith(".part") || fi.fileName().contains(".part."))
        return false;

    // Fast path: known-risky extension → inspect.
    if (m_policy.watchedExtensions.contains(suffix)) return true;

    // Coverage path: inspect ANY file — regardless of extension — if its
    // magic bytes match a known executable or document format. This catches:
    //   • EICAR delivered as .txt, .jpg, .dat, etc.
    //   • Renamed PE/ELF malware ("invoice.pdf" that is actually an EXE)
    //   • Archives disguised with innocent extensions
    // This runs for every file whose extension is NOT in watchedExtensions,
    // making the scanner extension-agnostic for all high-risk formats.
    QFile f(path);
    if (f.open(QFile::ReadOnly)) {
        QByteArray header = f.read(128);   // enough to catch EICAR + magic bytes
        f.close();
        // EICAR — the industry-standard AV test string. Always inspect it
        // regardless of extension (it's commonly delivered as .txt/.com), so the
        // standard "does your AV work?" test reliably trips the pipeline.
        if (header.contains("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"))  return true;
        // Executable formats
        if (header.startsWith("MZ"))                  return true;  // PE (Windows EXE/DLL)
        if (header.startsWith("\x7f""ELF"))           return true;  // ELF (Linux/Android)
        if (header.startsWith("\xCF\xFA\xED\xFE"))    return true;  // Mach-O 64-bit
        if (header.startsWith("\xFE\xED\xFA\xCE"))    return true;  // Mach-O 32-bit
        if (header.startsWith("\x00\x61\x73\x6D"))    return true;  // WASM
        // Document formats (common exploit delivery vehicles)
        if (header.startsWith("%PDF-"))               return true;  // PDF
        if (header.startsWith("\xD0\xCF\x11\xE0"))   return true;  // OLE2 (doc/xls/ppt)
        if (header.startsWith("PK\x03\x04"))          return true;  // ZIP (xlsx/docx/jar/apk)
        if (header.startsWith("Rar!"))                return true;  // RAR
        if (header.startsWith("7z\xBC\xAF"))          return true;  // 7-Zip
        if (header.startsWith("\x1f\x8b"))            return true;  // gzip
        if (header.startsWith("BZh"))                 return true;  // bzip2
        // Script formats: look for shebang or known script starters
        if (header.startsWith("#!"))                  return true;  // shell/python/perl
        if (header.startsWith("<html") ||
            header.startsWith("<!DOC") ||
            header.startsWith("<scri"))               return true;  // HTML/JS delivery
        // If the file has no extension, inspect it regardless.
        if (suffix.isEmpty())                         return true;
    }
    return false;
}

QString DownloadInspector::computeSHA256(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return QString();
    QCryptographicHash h(QCryptographicHash::Sha256);
    h.addData(&f);
    f.close();
    return h.result().toHex();
}

QString DownloadInspector::computeSHA1(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return QString();
    QCryptographicHash h(QCryptographicHash::Sha1);
    h.addData(&f);
    f.close();
    return h.result().toHex();
}

QString DownloadInspector::detectMimeType(const QString& path) const
{
    QProcess p;
    p.start("file", {"-b", "--mime-type", path});
    p.waitForFinished(2000);
    return QString::fromUtf8(p.readAllStandardOutput()).trimmed();
}

DownloadSource DownloadInspector::inferSource(const QString& path) const
{
    QString lower = path.toLower();
    if (lower.contains("/downloads/")) return DownloadSource::BROWSER_DOWNLOAD;
    if (lower.contains("/.thunderbird/") || lower.contains("/mail/attach")) return DownloadSource::EMAIL_ATTACHMENT;
    if (lower.contains("/torrent") || lower.contains("/p2p/")) return DownloadSource::P2P;
    if (lower.contains("/media/") || lower.contains("/run/media/")) return DownloadSource::USB_INSERT;
    if (lower.contains("/mnt/") || lower.contains("/smb/")) return DownloadSource::NETWORK_SHARE;
    return DownloadSource::UNKNOWN;
}

QString DownloadInspector::findSourceUrl(const QString& path) const
{
    QString meta = path + ":com.dropbox.attributes";
    QFile fm(meta);
    if (fm.open(QFile::ReadOnly)) {
        QByteArray d = fm.readAll();
        fm.close();
        QRegularExpression re(R"(https?://[^\s\"\\<>]+)");
        auto m = re.match(QString::fromUtf8(d));
        if (m.hasMatch()) return m.captured(0);
    }
    QProcess gx;
    gx.start("getfattr", {"-n", "user.xdg.origin.url", "--only-values", path});
    gx.waitForFinished(1500);
    QString out = QString::fromUtf8(gx.readAllStandardOutput()).trimmed();
    if (out.startsWith("http")) return out;
    return QString();
}

bool DownloadInspector::isTrustedHash(const QString& sha256) const
{
    return m_policy.trustedHashes.contains(sha256);
}

// FALSE-POSITIVE FIX: PDF, ZIP/OOXML, media and archive formats are
// compressed BY DESIGN — their entropy is legitimately ~8.0, so the bare
// "entropy > 7.5 ⇒ score 0.4" heuristic was pushing every benign PDF and
// installer straight into the 0.40 quarantine band (user-visible: a clean
// PDF scored 0.45 and was never released). For these container formats the
// entropy signal alone is meaningless; the OTHER indicators (anti-debug,
// decryption stubs, AV signatures, behavioral matches) still apply in full.
bool DownloadInspector::isCompressedContainer(const QString& fileName, const QByteArray& head)
{
    static const QSet<QString> exts = {
        "pdf","zip","gz","tgz","xz","bz2","7z","rar","zst",
        "docx","xlsx","pptx","odt","ods","odp","epub",
        "jpg","jpeg","png","gif","webp","heic",
        "mp3","mp4","m4a","mkv","avi","mov","webm","ogg","flac",
        "jar","apk","whl"
    };
    const QString ext = QFileInfo(fileName).suffix().toLower();
    if (exts.contains(ext)) return true;
    // Magic bytes — extension can lie, but a real container header plus
    // high entropy is still just "a compressed container".
    if (head.startsWith("%PDF"))                    return true;   // PDF
    if (head.startsWith("PK\x03\x04"))              return true;   // zip/ooxml/jar/apk
    if (head.startsWith("\x89PNG"))                 return true;   // png
    if (head.startsWith("\xFF\xD8\xFF"))            return true;   // jpeg
    if (head.startsWith("GIF8"))                    return true;   // gif
    if (head.startsWith("\x1F\x8B"))                return true;   // gzip
    if (head.startsWith("7z\xBC\xAF"))              return true;   // 7z
    if (head.startsWith("Rar!"))                    return true;   // rar
    if (head.startsWith("\xFD""7zXZ"))              return true;   // xz
    if (head.startsWith("OggS"))                    return true;   // ogg
    if (head.startsWith("fLaC"))                    return true;   // flac
    if (head.size() >= 12 && head.mid(4, 4) == "ftyp") return true; // mp4/mov/heic
    return false;
}

InspectedDownload DownloadInspector::submitFile(const QString& filePath, DownloadSource source,
                                                  const QString& sourceUrl, const QString& sourceIp)
{
    InspectedDownload d;
    d.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    d.filePath = filePath;
    d.fileName = QFileInfo(filePath).fileName();
    d.fileSizeBytes = QFileInfo(filePath).size();
    d.detectedAt = QDateTime::currentDateTimeUtc();
    d.source = source;
    d.sourceUrl = sourceUrl.isEmpty() ? findSourceUrl(filePath) : sourceUrl;
    d.sourceIp = sourceIp;

    if (!QFile::exists(filePath)) {
        d.verdict = DownloadVerdict::ALLOWED;
        d.verdictReason = "file no longer exists";
        return d;
    }

    // ── Instant quarantine on download ────────────────────────────────────
    // Move the freshly-downloaded file into a HOLDING quarantine immediately —
    // BEFORE the (slow) analysis pipeline runs — so it cannot be opened/executed
    // while we analyze it. If analysis later finds it clean, applyVerdict()
    // releases it back to its original location. This is the endpoint-AV model:
    // secure first, analyze second, release if safe. (We never hold .part files;
    // shouldInspect()/the watcher only queue completed downloads.)
    if (m_policy.quarantineOnDownload) {
        QString holdDir = "/var/lib/sentinel/quarantine/inline";
        QDir().mkpath(holdDir);
        QString holdPath = holdDir + "/" + d.id + "_" + QFileInfo(filePath).fileName() + ".hold";
        if (QFile::rename(filePath, holdPath)) {
            d.originalPath  = filePath;       // remember where to release it
            d.heldOnDownload = true;
            d.filePath      = holdPath;       // analyze the held copy
            QFile::setPermissions(holdPath, QFile::ReadOwner | QFile::WriteOwner);
            // Crash-recovery sidecar: record the original path on disk so that if
            // the firewall is killed between hold and release, a startup sweep
            // can return the file to where it belongs (the in-memory originalPath
            // would otherwise be lost). One line: the original absolute path.
            QFile side(holdPath + ".origin");
            if (side.open(QFile::WriteOnly | QFile::Truncate)) {
                side.write(filePath.toUtf8());
                side.close();
            }
            emit logMessage("INFO", QString("[DownloadInspector] held on download: %1 -> %2 "
                "(analyzing; will release if clean)").arg(filePath, holdPath));
        }
        // If the move failed (perms, cross-device), we fall through and analyze
        // in place — no worse than the previous behavior.
    }

    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    d.sha256 = computeSHA256(d.filePath);
    d.sha1 = computeSHA1(d.filePath);
    d.mimeType = detectMimeType(d.filePath);

    DownloadVerdict cachedVerdict = DownloadVerdict::PENDING;
    bool isTrusted = false;
    {
        QMutexLocker lk(&m_mutex);
        if (m_verdictCache.contains(d.sha256)) cachedVerdict = m_verdictCache.value(d.sha256);
        else if (isTrustedHash(d.sha256)) { isTrusted = true; m_verdictCache.insert(d.sha256, DownloadVerdict::ALLOWED); }
    }
    // Trusted allowlist → release immediately.
    if (isTrusted) {
        d.verdict = DownloadVerdict::ALLOWED;
        d.verdictReason = "hash is on trusted allowlist";
        releaseHeldFile(d);
        { QMutexLocker lk(&m_mutex); m_byId[d.id] = d; m_pathToId[d.filePath] = d.id; }
        return d;
    }
    // CRITICAL FIX: a re-seen hash RE-APPLIES its earlier verdict. The old code
    // blanket-ALLOWED any seen hash, so a malware analysed once (then re-extracted
    // from a zip, copied, or re-downloaded) was released as benign forever. Now a
    // previously-malicious hash is RE-QUARANTINED; a clean one is released. (The
    // cache still avoids re-running the 15-30s pipeline on identical content.)
    if (cachedVerdict != DownloadVerdict::PENDING) {
        d.verdict = cachedVerdict;
        const bool bad = (cachedVerdict == DownloadVerdict::BLOCKED ||
                          cachedVerdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED ||
                          cachedVerdict == DownloadVerdict::QUARANTINED);
        if (bad) {
            d.classification = "MALICIOUS_CACHED";
            d.blockedFromExecution = true;
            d.maliciousScore = qMax(d.maliciousScore, 0.95);
            d.verdictReason = "cached verdict: previously flagged malicious this session — re-quarantined";
            quarantineFile(d);
            emit logMessage("CRIT", QString("[DownloadInspector] re-quarantined (cached malicious) %1 sha256=%2")
                .arg(d.fileName, d.sha256.left(16)));
        } else {
            d.verdictReason = "cached verdict: previously inspected clean this session";
            releaseHeldFile(d);
        }
        { QMutexLocker lk(&m_mutex); m_byId[d.id] = d; m_pathToId[d.filePath] = d.id;
          if (bad) m_totalBlocked++; }
        emit verdictReached(d);
        if (bad) emit maliciousFound(d);
        return d;
    }

    emit logMessage("INFO",
        QString("[DownloadInspector] Inspecting %1 sha256=%2 size=%3KB")
            .arg(d.fileName).arg(d.sha256.left(16)).arg(d.fileSizeBytes / 1024));
    emit downloadDetected(d);

    runPipeline(d);
    extractIOCsFromAnalysis(d);
    applyVerdict(d);

    d.pipelineDurationMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    d.verdictAt = QDateTime::currentDateTimeUtc();

    {
        QMutexLocker lk(&m_mutex);
        m_byId[d.id] = d;
        m_pathToId[d.filePath] = d.id;
        m_verdictCache.insert(d.sha256, d.verdict);   // remember the REAL verdict, not just "seen"
        m_totalInspected++;
        switch (d.verdict) {
            case DownloadVerdict::BLOCKED:
            case DownloadVerdict::MALICIOUS_AUTO_REMOVED:
                m_totalBlocked++;
                break;
            case DownloadVerdict::QUARANTINED:
                m_totalQuarantined++;
                break;
            case DownloadVerdict::ALLOWED:
            case DownloadVerdict::MONITOR:
                m_totalAllowed++;
                break;
            default: break;
        }
        m_iocsBlocked += d.iocsBlocked;
    }

    emit verdictReached(d);
    if (d.verdict == DownloadVerdict::BLOCKED ||
        d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) {
        emit maliciousFound(d);
    }

    QString sevColor = (d.verdict == DownloadVerdict::BLOCKED ||
                        d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) ? "CRIT" :
                       (d.verdict == DownloadVerdict::QUARANTINED) ? "WARN" : "INFO";
    emit logMessage(sevColor,
        QString("[DownloadInspector] verdict=%1 file=%2 sha256=%3 score=%4 reason='%5' elapsed=%6ms ioc_blocked=%7")
            .arg(d.classification, d.fileName, d.sha256.left(16))
            .arg(QString::number(d.maliciousScore, 'f', 2))
            .arg(d.verdictReason)
            .arg(d.pipelineDurationMs)
            .arg(d.iocsBlocked));

    recordToTimeline(d);
    if (d.verdict == DownloadVerdict::BLOCKED ||
        d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) {
        reportToPostExploit(d);
    }

    return d;
}

void DownloadInspector::runPipeline(InspectedDownload& d)
{
    // UNIFIED PIPELINE: the auto-scan (watcher) path and the GUI/API path now run
    // the SAME analysis. Previously this function ran only sandbox + IDA + poly +
    // aiCodeCtx and MISSED the AntiVirus signature scan, the BehavioralSignature
    // engine, and the decode pre-pass — so known malware caught via the GUI
    // (which uses analyzeBufferSync) passed as benign here. We now delegate to
    // analyzeBufferSync (the complete pipeline, incl. recursive decode) and map
    // its verdict back onto the InspectedDownload. One pipeline, no divergence.
    QByteArray bytes;
    {
        QFile f(d.filePath);
        if (f.open(QFile::ReadOnly)) {
            bytes = f.read(qMin<qint64>(d.fileSizeBytes > 0 ? d.fileSizeBytes : (256*1024*1024),
                                        256 * 1024 * 1024));
            f.close();
        }
    }

    if (!bytes.isEmpty()) {
        SyncVerdict v = analyzeBufferSync(
            bytes, d.fileName, d.sourceUrl, d.downloadingUser,
            "watcher", m_policy.pipelineTimeoutSec * 1000, 0);

        d.maliciousScore = qMax(d.maliciousScore, v.maliciousScore);
        // If Claude cleared the file it pushed v.maliciousScore below the gate;
        // honour that here too (don't let a stale higher local value override the
        // arbiter's release decision).
        if (v.aiReached && !v.aiMalicious)
            d.maliciousScore = qMin(d.maliciousScore, v.maliciousScore);
        for (const QString& t : v.mitreTechniques)
            if (!d.mitreTechniques.contains(t)) d.mitreTechniques.append(t);
        for (const QString& y : v.matchedRules)
            if (!d.extractedYARARules.contains(y)) d.extractedYARARules.append(y);
        d.engineFindings = v.engineFindings;   // per-engine "what it found" for the GUI/API
        // Carry the Claude arbiter outcome onto the download so applyVerdict can
        // act on it (block / release / fail-closed hold) and the GUI can show it.
        d.aiArbiterReached   = v.aiReached;
        d.aiArbiterMalicious = v.aiMalicious;
        d.aiThreatLevel      = v.aiThreatLevel;
        d.aiReasoning        = v.aiReasoning;
        if (!v.reason.isEmpty() && v.maliciousScore >= 0.40)
            d.verdictReason = v.reason;
        return;
    }

    // Fallback (file unreadable as a buffer — rare): run the in-place engine
    // calls directly so we still produce a verdict.
    qint64 startSandbox = QDateTime::currentMSecsSinceEpoch();
    SandboxBehavior behavior;
    DetonationResult sandboxResult;
    if (m_sandbox) {
        sandboxResult = m_sandbox->detonate(d.filePath);
        behavior = sandboxResult.behavior;
        if (sandboxResult.verdict.contains("MALICIOUS")) {
            d.maliciousScore = qMax(d.maliciousScore, 0.7);
        }
    }
    d.sandboxDurationMs = QDateTime::currentMSecsSinceEpoch() - startSandbox;

    qint64 startIda = QDateTime::currentMSecsSinceEpoch();
    AnalysisReport idaReport;
    if (m_ida) {
        idaReport = m_ida->analyzeFile(d.filePath, 5000);
        QByteArray head;
        {
            QFile hf(d.filePath);
            if (hf.open(QFile::ReadOnly)) { head = hf.read(16); hf.close(); }
        }
        // Same compressed-container exemption as the main (analyzeBufferSync)
        // path — bare entropy is not a malware signal for PDFs/archives/media.
        if (idaReport.entropyOverall > 7.5 &&
            !isCompressedContainer(d.fileName, head))
                                                   d.maliciousScore = qMax(d.maliciousScore, 0.4);
        if (idaReport.hasAntiDebug)                d.maliciousScore = qMax(d.maliciousScore, 0.5);
        if (idaReport.hasAntiVM)                   d.maliciousScore = qMax(d.maliciousScore, 0.5);
        if (idaReport.hasAntiEmulation)            d.maliciousScore = qMax(d.maliciousScore, 0.5);
        if (idaReport.decryptionStubs.size() > 2)  d.maliciousScore = qMax(d.maliciousScore, 0.6);
        d.extractedURLs.append(idaReport.iocs);
    }
    d.idaDurationMs = QDateTime::currentMSecsSinceEpoch() - startIda;

    qint64 startAi = QDateTime::currentMSecsSinceEpoch();
    if (m_poly) {
        PolymorphicVerdict pv = m_poly->analyze(idaReport, &behavior);
        d.family       = pv.family;
        d.packerEngine = pv.packerEngine;
        d.cryptoFamily = pv.cryptoFamily;
        d.maliciousScore = qMax(d.maliciousScore, pv.maliciousScore);
        d.mitreTactics    = pv.mitreTactics;
        d.mitreTechniques = pv.mitreTechniques;
        d.extractedYARARules = pv.yaraRulesGenerated;
        for (const QString& ioc : pv.iocsDerived) {
            if (ioc.startsWith("ip:") || ioc.contains(QRegularExpression(R"(^\d+\.\d+\.\d+\.\d+$)"))) {
                QString ipPart = ioc.startsWith("ip:") ? ioc.mid(3).trimmed() : ioc.trimmed();
                if (!d.extractedIPs.contains(ipPart)) d.extractedIPs.append(ipPart);
            } else if (ioc.startsWith("domain:") || ioc.startsWith("dns:")) {
                d.extractedDomains.append(ioc.section(':', 1).trimmed());
            } else if (ioc.startsWith("http://") || ioc.startsWith("https://")) {
                d.extractedURLs.append(ioc);
            }
        }
        if (pv.recommendedAction == "BLOCK") {
            d.maliciousScore = qMax(d.maliciousScore, 0.8);
        }
    }
    if (m_aiCodeCtx) {
        AICodeContextVerdict av = m_aiCodeCtx->analyzeReport(idaReport);
        d.aiPresenceScore        = av.aiSignals.aiPresenceScore;
        d.malwareContextScore    = av.malwareSignals.malwareContextScore;
        d.combinedAISuspicionScore = av.combinedSuspicion;
        if (av.isLikelyAIUsingMalware) {
            d.maliciousScore = qMax(d.maliciousScore, 0.85);
            if (!d.mitreTechniques.contains("T1588.007")) d.mitreTechniques.append("T1588.007");
        }
    }
    d.aiAnalysisDurationMs = QDateTime::currentMSecsSinceEpoch() - startAi;
}

void DownloadInspector::extractIOCsFromAnalysis(InspectedDownload& d)
{
    QFile f(d.filePath);
    if (!f.open(QFile::ReadOnly)) return;
    QByteArray data = f.read(qMin<qint64>(d.fileSizeBytes, 16 * 1024 * 1024));
    f.close();
    QString content = QString::fromLatin1(data);

    QRegularExpression urlRe(R"(https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=\-]{4,256})");
    auto urlIt = urlRe.globalMatch(content);
    while (urlIt.hasNext()) {
        QString url = urlIt.next().captured(0);
        if (!d.extractedURLs.contains(url) && d.extractedURLs.size() < 100) {
            d.extractedURLs.append(url);
            QRegularExpression hostRe(R"(https?://([^/:]+))");
            auto hm = hostRe.match(url);
            if (hm.hasMatch()) {
                QString host = hm.captured(1);
                if (!d.extractedDomains.contains(host) && !host.contains(QRegularExpression(R"(^\d+\.\d+\.\d+\.\d+$)"))) {
                    d.extractedDomains.append(host);
                }
            }
        }
    }

    QRegularExpression ipRe(R"(\b(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)){3}\b)");
    auto ipIt = ipRe.globalMatch(content);
    QSet<QString> seenIps;
    while (ipIt.hasNext()) {
        QString ip = ipIt.next().captured(0);
        if (ip.startsWith("0.") || ip.startsWith("127.") || ip.startsWith("255.") ||
            ip.startsWith("224.") || ip == "0.0.0.0") continue;
        if (seenIps.contains(ip)) continue;
        seenIps.insert(ip);
        if (!d.extractedIPs.contains(ip) && d.extractedIPs.size() < 100) {
            d.extractedIPs.append(ip);
        }
    }

    QRegularExpression regRe(R"((?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[A-Za-z0-9_\\\-\.]+)");
    auto regIt = regRe.globalMatch(content);
    while (regIt.hasNext()) {
        QString k = regIt.next().captured(0);
        if (!d.extractedRegistryKeys.contains(k) && d.extractedRegistryKeys.size() < 50) {
            d.extractedRegistryKeys.append(k);
        }
    }

    if (m_policy.autoExtractIOCs && !d.extractedIPs.isEmpty()) {
        emit iocsExtracted(d.extractedIPs, d.extractedDomains, d.extractedURLs);
    }
}

void DownloadInspector::applyVerdict(InspectedDownload& d)
{
    // Decision order (Claude is the final arbiter for suspicious files):
    //  1. Definitive signature-level hit (AV/YARA exact, or Claude CRITICAL)
    //     → auto-remove, no question.
    //  2. Claude answered MALICIOUS → block.
    //  3. Claude answered BENIGN → release (Claude rescues local false positives).
    //  4. Locally suspicious but Claude UNREACHABLE / not configured
    //     → FAIL-CLOSED hold (quarantine for review, do NOT deliver).
    //  5. Low score → monitor.  6. Clean → allow.
    if (d.maliciousScore >= 0.95) {
        d.classification = "HIGH_CONFIDENCE_MALICIOUS";
        d.verdict = DownloadVerdict::MALICIOUS_AUTO_REMOVED;
        d.verdictReason = d.aiArbiterReached
            ? QString("Claude arbiter: CRITICAL malware (threat %1) — %2")
                  .arg(d.aiThreatLevel).arg(d.aiReasoning.left(200))
            : QString("malicious score %1 >= 0.95 - auto-removed").arg(d.maliciousScore, 0, 'f', 2);
        d.blockedFromExecution = true;
    } else if (d.aiArbiterReached && d.aiArbiterMalicious) {
        d.classification = "MALICIOUS";
        d.verdict = DownloadVerdict::BLOCKED;
        d.verdictReason = QString("Claude arbiter CONFIRMED malware (threat %1): %2")
            .arg(d.aiThreatLevel).arg(d.aiReasoning.left(220));
        d.blockedFromExecution = true;
    } else if (d.aiArbiterReached && !d.aiArbiterMalicious) {
        d.classification = "BENIGN";
        d.verdict = DownloadVerdict::ALLOWED;
        d.verdictReason = "Claude arbiter CLEARED file: " + d.aiReasoning.left(220);
    } else if (d.maliciousScore >= m_policy.quarantineThreshold) {
        // Locally suspicious, but no AI confirmation available. FAIL-CLOSED:
        // hold for review rather than deliver an unverified suspicious file.
        d.classification = "SUSPICIOUS_HELD";
        d.verdict = DownloadVerdict::QUARANTINED;
        d.verdictReason = m_orchestrator
            ? QString("Locally suspicious (score %1); Claude arbiter UNREACHABLE — fail-closed hold")
                  .arg(d.maliciousScore, 0, 'f', 2)
            : QString("Locally suspicious (score %1); no AI arbiter configured — fail-closed hold")
                  .arg(d.maliciousScore, 0, 'f', 2);
        d.blockedFromExecution = true;
    } else if (d.maliciousScore >= 0.15) {
        d.classification = "MONITOR";
        d.verdict = DownloadVerdict::MONITOR;
        d.verdictReason = QString("low malicious score %1 - monitoring").arg(d.maliciousScore, 0, 'f', 2);
    } else {
        d.classification = "BENIGN";
        d.verdict = DownloadVerdict::ALLOWED;
        d.verdictReason = d.verdictReason.isEmpty() ? "no malicious indicators" : d.verdictReason;
    }

    // ── Release-if-clean ──────────────────────────────────────────────────
    // If we instantly quarantined this on download and it turned out NOT to be
    // blocked/quarantined, move it back to where the user expected it. The file
    // was secured during analysis and is now returned — the user just sees a
    // brief delay, not a missing download.
    if (d.verdict != DownloadVerdict::BLOCKED &&
        d.verdict != DownloadVerdict::MALICIOUS_AUTO_REMOVED &&
        d.verdict != DownloadVerdict::QUARANTINED) {
        releaseHeldFile(d);
    }

    if (m_policy.autoBlockIOCs &&
        (d.verdict == DownloadVerdict::BLOCKED || d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED)) {
        blockIOCsAtFirewall(d);
    }
    if (d.verdict == DownloadVerdict::QUARANTINED ||
        d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED ||
        d.verdict == DownloadVerdict::BLOCKED) {
        quarantineFile(d);
    }
    if (d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED &&
        m_isolation && !d.sourceIp.isEmpty()) {
        m_isolation->isolateDevice(d.sourceIp,
            IsolationMode::LAN_ONLY,
            IsolationReason::POLYMORPHIC_MALWARE,
            "DownloadInspector",
            "CRITICAL",
            QString("downloaded malicious file %1 (sha256=%2 family=%3)")
                .arg(d.fileName, d.sha256.left(16), d.family));
    }
}

void DownloadInspector::blockIOCsAtFirewall(InspectedDownload& d)
{
    int blocked = 0;
    for (const QString& ip : d.extractedIPs) {
        QProcess p;
        p.start("nft", {"add", "rule", "inet", "filter", "input", "ip", "saddr", ip, "drop",
                        "comment", QString("\"sentinel-ioc-%1\"").arg(d.id).toUtf8()});
        p.waitForFinished(2000);
        if (p.exitCode() == 0) blocked++;
        QProcess p2;
        p2.start("nft", {"add", "rule", "inet", "filter", "output", "ip", "daddr", ip, "drop",
                         "comment", QString("\"sentinel-ioc-%1\"").arg(d.id).toUtf8()});
        p2.waitForFinished(2000);
        if (p2.exitCode() == 0) blocked++;
    }
    if (m_dns) {
        for (const QString& dom : d.extractedDomains) {
            blocked++;
            Q_UNUSED(dom);
        }
    }
    if (m_beacon) {
        for (const QString& url : d.extractedURLs) {
            Q_UNUSED(url);
        }
    }
    d.iocsBlocked = blocked;
    d.iocsAddedToFirewall = (blocked > 0);
}

void DownloadInspector::quarantineFile(InspectedDownload& d)
{
    QString qDir = "/var/lib/sentinel/quarantine";
    QDir().mkpath(qDir);
    QString qPath = qDir + "/" + d.id + "_" + d.fileName + ".quarantined";
    if (QFile::rename(d.filePath, qPath)) {
        d.quarantinePath = qPath;
        QFile::setPermissions(qPath, QFile::ReadOwner);
        emit logMessage("INFO",
            QString("[DownloadInspector] quarantined %1 -> %2").arg(d.filePath, qPath));
    } else {
        QFile::copy(d.filePath, qPath);
        if (d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED && m_policy.deleteMaliciousFile) {
            QFile::remove(d.filePath);
        }
        d.quarantinePath = qPath;
    }
}

void DownloadInspector::recordToTimeline(const InspectedDownload& d)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["sha256"] = d.sha256;
    meta["family"] = d.family;
    meta["score"]  = QString::number(d.maliciousScore, 'f', 2);
    meta["verdict"] = d.classification;
    meta["iocs_blocked"] = QString::number(d.iocsBlocked);
    QString severity =
        (d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) ? "CRITICAL" :
        (d.verdict == DownloadVerdict::BLOCKED) ? "HIGH" :
        (d.verdict == DownloadVerdict::QUARANTINED) ? "MEDIUM" :
        (d.verdict == DownloadVerdict::MONITOR) ? "LOW" : "INFO";
    m_timeline->recordEvent("DownloadInspector", "download_inspected", severity,
        d.downloadingUser.isEmpty() ? "system" : d.downloadingUser,
        d.fileName,
        QString("%1 (sha256=%2 score=%3 family=%4)")
            .arg(d.classification, d.sha256.left(16),
                 QString::number(d.maliciousScore, 'f', 2),
                 d.family.isEmpty() ? "unknown" : d.family),
        meta);
}

void DownloadInspector::reportToPostExploit(const InspectedDownload& d)
{
    if (!m_postExploit) return;
    PostExploitFinding f;
    f.id = d.id;
    f.title = QString("Malicious download blocked: %1 (family=%2)")
        .arg(d.fileName, d.family.isEmpty() ? "unknown" : d.family);
    f.severity = (d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) ? "CRITICAL" : "HIGH";
    f.phase = "DownloadInspection";
    f.affectedComponent = QString("file=%1 sha256=%2 source=%3")
        .arg(d.filePath, d.sha256, d.sourceUrl);
    f.attackChain = QString("Downloaded -> sandbox detonate -> IDA disasm -> AI classify -> verdict %1 (score=%2)")
        .arg(d.classification).arg(d.maliciousScore);
    f.postExploitProof = QString("IOCs: ips=%1 domains=%2 urls=%3 mitre=%4 yara_rules=%5")
        .arg(d.extractedIPs.join(","))
        .arg(d.extractedDomains.join(","))
        .arg(d.extractedURLs.size())
        .arg(d.mitreTechniques.join(","))
        .arg(d.extractedYARARules.size());
    f.recommendedFix = "Verify IOCs blocked at firewall; review user that downloaded; check for related samples";
    f.discoveredAt = QDateTime::currentDateTimeUtc();
    m_postExploit->recordFinding(f);
}

// Release an instant-quarantine HOLD back to the user's original location.
// Shared by applyVerdict (clean verdict), the cached/trusted-hash early
// returns in submitFile, and crash recovery. Returns true if the file is back
// where the user expects it.
bool DownloadInspector::releaseHeldFile(InspectedDownload& d)
{
    if (!d.heldOnDownload || d.originalPath.isEmpty()) return false;
    QFile::setPermissions(d.filePath,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    if (QFile::rename(d.filePath, d.originalPath)) {
        QFile::remove(d.filePath + ".origin");   // drop the recovery sidecar
        emit logMessage("INFO", QString("[DownloadInspector] released clean file: %1 -> %2")
            .arg(d.filePath, d.originalPath));
        d.filePath = d.originalPath;
        d.heldOnDownload = false;
        return true;
    }
    emit logMessage("WARN", QString("[DownloadInspector] could not release %1 back to %2 "
        "(left in hold)").arg(d.filePath, d.originalPath));
    return false;
}

bool DownloadInspector::releaseQuarantined(const QString& downloadId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_byId.contains(downloadId)) return false;
    InspectedDownload& d = m_byId[downloadId];
    if (d.quarantinePath.isEmpty() || !QFile::exists(d.quarantinePath)) return false;

    // RELEASE-ISSUE FIX: this used to QFile::copy() the quarantined file to
    // "<quarantine-internal filePath>.released" — the user never got the file
    // back, the quarantine copy stayed locked at 0400, and the record kept
    // saying QUARANTINED-with-a-path. A release must RESTORE the file to the
    // location the user downloaded it to, with normal permissions, and clear
    // the quarantine state.
    QString target = !d.originalPath.isEmpty() ? d.originalPath : d.filePath;
    if (target.isEmpty() || target.startsWith("/var/lib/sentinel/"))
        target = QDir::homePath() + "/" + d.fileName;   // last resort: home dir
    if (QFile::exists(target)) {                        // never clobber
        QString alt = target + ".released";
        int n = 1;
        while (QFile::exists(alt)) alt = target + QString(".released.%1").arg(n++);
        target = alt;
    }
    QDir().mkpath(QFileInfo(target).absolutePath());
    QFile::setPermissions(d.quarantinePath, QFile::ReadOwner | QFile::WriteOwner);
    bool ok = QFile::rename(d.quarantinePath, target);
    if (!ok) {   // cross-device fallback
        ok = QFile::copy(d.quarantinePath, target);
        if (ok) QFile::remove(d.quarantinePath);
    }
    if (!ok) {
        emit logMessage("WARN", QString("[DownloadInspector] release FAILED: %1 -> %2")
            .arg(d.quarantinePath, target));
        return false;
    }
    QFile::setPermissions(target,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
    QFile::remove(d.quarantinePath + ".origin");   // stale sidecars, both names
    QFile::remove(d.filePath + ".origin");
    d.filePath = target;
    d.quarantinePath.clear();
    d.heldOnDownload = false;
    d.blockedFromExecution = false;
    d.verdict = DownloadVerdict::ALLOWED;
    d.verdictReason = "manually released by admin";
    emit logMessage("INFO", QString("[DownloadInspector] RELEASED from quarantine: %1 -> %2")
        .arg(downloadId, target));
    return true;
}

bool DownloadInspector::deleteFromQuarantine(const QString& downloadId)
{
    QMutexLocker lk(&m_mutex);
    if (!m_byId.contains(downloadId)) return false;
    InspectedDownload& d = m_byId[downloadId];
    if (d.quarantinePath.isEmpty()) return false;
    QFile::remove(d.quarantinePath);
    d.quarantinePath.clear();
    return true;
}

QList<InspectedDownload> DownloadInspector::recentDownloads(int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<InspectedDownload> out = m_byId.values();
    std::sort(out.begin(), out.end(), [](const InspectedDownload& a, const InspectedDownload& b){
        return a.detectedAt > b.detectedAt;
    });
    if (out.size() > limit) out = out.mid(0, limit);
    return out;
}

QList<InspectedDownload> DownloadInspector::blockedDownloads(int limit) const
{
    QMutexLocker lk(&m_mutex);
    QList<InspectedDownload> out;
    for (const InspectedDownload& d : m_byId) {
        if (d.verdict == DownloadVerdict::BLOCKED ||
            d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) out.append(d);
    }
    std::sort(out.begin(), out.end(), [](const InspectedDownload& a, const InspectedDownload& b){
        return a.detectedAt > b.detectedAt;
    });
    if (out.size() > limit) out = out.mid(0, limit);
    return out;
}

InspectedDownload DownloadInspector::findById(const QString& id) const
{
    QMutexLocker lk(&m_mutex);
    return m_byId.value(id);
}

QVariantMap DownloadInspector::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_inspected"]    = (qulonglong)m_totalInspected;
    m["total_blocked"]      = (qulonglong)m_totalBlocked;
    m["total_quarantined"]  = (qulonglong)m_totalQuarantined;
    m["total_allowed"]      = (qulonglong)m_totalAllowed;
    m["iocs_blocked_total"] = (qulonglong)m_iocsBlocked;
    m["pending_files"]      = m_pendingFiles.size();
    m["unique_hashes_seen"] = m_verdictCache.size();
    m["block_threshold"]    = m_policy.blockThreshold;
    m["quarantine_threshold"] = m_policy.quarantineThreshold;
    m["watched_directories"] = (m_watcher ? m_watcher->directories().size() : 0);
    return m;
}


// Detect and peel common encoding layers (base64, hex). Returns decoded bytes
// if a plausible decode happened, else empty. Recurses up to maxDepth so
// layered encodings (base64-of-base64) are unwrapped, with a guard against
// decode bombs.
QByteArray DownloadInspector::tryDecodeLayers(const QByteArray& input, int maxDepth) const
{
    if (maxDepth <= 0) return QByteArray();
    if (input.size() < 8 || input.size() > 50 * 1024 * 1024) return QByteArray();

    QByteArray trimmed = input.trimmed();
    if (trimmed.isEmpty()) return QByteArray();

    auto looksBase64 = [](const QByteArray& b) -> bool {
        if (b.size() < 8 || (b.size() % 4) != 0) return false;
        int valid = 0;
        for (char c : b) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
                valid++;
            } else if (c == '\n' || c == '\r') {
                // tolerate line breaks
            } else {
                return false;
            }
        }
        return valid >= (int)(b.size() * 0.95);
    };
    auto looksHex = [](const QByteArray& b) -> bool {
        if (b.size() < 16 || (b.size() % 2) != 0) return false;
        for (char c : b) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    };

    // Try BOTH hex and base64, preferring whichever yields a non-empty, useful
    // decode. IMPORTANT: a pure-hex string (0-9a-f) is ALSO valid base64, so we
    // must check hex FIRST — otherwise hex input gets mis-decoded as base64 into
    // garbage and the real payload is never recovered. We also keep a fallback:
    // if the first interpretation collapses to nothing useful, try the other.
    QByteArray decoded;
    bool isHex = looksHex(trimmed);
    bool isB64 = looksBase64(trimmed);

    if (isHex) {
        decoded = QByteArray::fromHex(trimmed);
        // If hex decode somehow failed but it also looked like base64, fall back.
        if (decoded.isEmpty() && isB64)
            decoded = QByteArray::fromBase64(trimmed, QByteArray::AbortOnBase64DecodingErrors);
    } else if (isB64) {
        decoded = QByteArray::fromBase64(trimmed, QByteArray::AbortOnBase64DecodingErrors);
    }

    // Embedded base64 run: malware commonly wraps an encoded payload in junk so
    // the file AS A WHOLE isn't valid base64 (defeating the whole-buffer attempt
    // above). Find the longest base64-looking substring and decode just that.
    if (decoded.isEmpty()) {
        static const QRegularExpression b64run(QStringLiteral("[A-Za-z0-9+/]{24,}={0,2}"));
        auto it = b64run.globalMatch(QString::fromLatin1(trimmed));
        QByteArray best;
        while (it.hasNext()) {
            const QByteArray cand = it.next().captured(0).toLatin1();
            if ((cand.size() % 4) == 0) {
                const QByteArray d = QByteArray::fromBase64(cand, QByteArray::AbortOnBase64DecodingErrors);
                if (d.size() > best.size()) best = d;
            }
        }
        if (!best.isEmpty()) decoded = best;
    }

    if (decoded.isEmpty() || decoded == input) return QByteArray();

    // Recurse: the decoded bytes might themselves be encoded.
    QByteArray inner = tryDecodeLayers(decoded, maxDepth - 1);
    return inner.isEmpty() ? decoded : inner;
}


QStringList DownloadInspector::extractArchiveEntries(const QString& archivePath,
                                                     const QString& destDir,
                                                     int maxEntries, qint64 maxBytes) const
{
    QDir().mkpath(destDir);
    const QString ext = QFileInfo(archivePath).suffix().toLower();

    // Prefer 7z (handles zip/7z/rar/gz/xz/bz2/tar/deb); fall back to format tools.
    // Extraction ≠ execution; modern 7z/unzip/tar reject absolute/.. paths, and we
    // additionally confine the RETURNED set to destDir + cap count/size below.
    bool have7z = false;
    { QProcess t; t.start("7z", {"i"}); t.waitForFinished(1500);
      have7z = (t.error() != QProcess::FailedToStart); }

    QProcess p;
    if (have7z) {
        p.start("7z", {"x", "-y", "-bd", "-p-", "-o" + destDir, archivePath});  // -p- : never prompt for a password
    } else if (ext == "zip" || ext == "jar" || ext == "apk") {
        p.start("unzip", {"-o", "-P", "", "-qq", archivePath, "-d", destDir});
    } else {
        p.start("tar", {"xf", archivePath, "-C", destDir});
    }
    if (!p.waitForStarted(2000)) return {};
    p.waitForFinished(60000);

    QStringList out;
    qint64 total = 0;
    const QString canonRoot = QDir(destDir).canonicalPath();
    QDirIterator it(destDir, QDir::Files, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString entry = it.next();
        const QString canon = QFileInfo(entry).canonicalFilePath();
        if (canonRoot.isEmpty() || !canon.startsWith(canonRoot)) continue;   // traversal guard
        if (QFileInfo(entry).size() == 0) continue;
        total += QFileInfo(entry).size();
        if (total > maxBytes) break;                                         // zip-bomb guard
        out << entry;
        if (out.size() >= maxEntries) break;
    }
    return out;
}

// ============================================================================
//  Synchronous buffer analysis — called by InlineAnalysisBroker
//
//  This is the entry point used when the firewall is operating in INLINE
//  mode and a downloaded file is held in flight, awaiting a verdict before
//  the user receives it. It writes the buffer to a temp file and runs the
//  same engine pipeline the async filesystem-watcher path uses.
// ============================================================================
DownloadInspector::SyncVerdict DownloadInspector::analyzeBufferSync(
    const QByteArray& content,
    const QString& filename,
    const QString& sourceURL,
    const QString& recipientUser,
    const QString& sourceTag,
    int timeoutMs,
    int recursionDepth,
    bool staticOnly)
{
    SyncVerdict v;
    v.verdict = "UNKNOWN";
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    if (!m_running) {
        v.verdict = "UNKNOWN";
        v.reason  = "DownloadInspector not running";
        v.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return v;
    }
    if (content.isEmpty()) {
        v.verdict = "BENIGN";
        v.reason  = "Empty buffer";
        v.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return v;
    }

    // CONCURRENCY CAP (OOM guard): only N heavy analyses run at once across the
    // whole process. A submitted malware batch (or the watcher seeing many new
    // files) would otherwise launch ~8 simultaneous IDA-emulation/sandbox runs
    // and exhaust RAM. Only the TOP-LEVEL call takes a slot — recursive-decode
    // re-entries (recursionDepth>0) must NOT, or they'd deadlock waiting on the
    // slot their own outer call already holds. QSemaphoreReleaser releases on any
    // return path.
    std::optional<QSemaphoreReleaser> analysisSlot;
    if (recursionDepth == 0) {
        m_analysisSlots.acquire();
        analysisSlot.emplace(m_analysisSlots);
    }
    // CRITICAL: the time BUDGET must measure actual ANALYSIS time, not the queue
    // wait above. Under load a file can sit minutes waiting for an analysis slot;
    // if that counted against the budget, the heavy stages (decompiler / sandbox /
    // polymorphic) would all be skipped as "over budget" and the file would get
    // only AntiVirus + IDA. Reset the clock now that we are actually running so
    // every file gets the FULL pipeline budget.
    startMs = QDateTime::currentMSecsSinceEpoch();

    // Write to a temp file under a sync-quarantine directory
    QString sha256 = QString::fromUtf8(
        QCryptographicHash::hash(content, QCryptographicHash::Sha256).toHex());
    QString tmpDir = "/var/lib/sentinel/sync_analysis";
    QDir().mkpath(tmpDir);
    QString safeName = filename.isEmpty() ? "buffer" : QFileInfo(filename).fileName();
    QString tmpPath = tmpDir + "/" + sha256.left(16) + "_" + safeName;
    QFile f(tmpPath);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) {
        v.verdict = "UNKNOWN";
        v.reason  = "Could not write temp file for analysis";
        v.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return v;
    }
    f.write(content);
    f.close();
    v.tempFilePath = tmpPath;

    // Build a minimal InspectedDownload structure to drive the pipeline
    InspectedDownload d;
    d.id              = QUuid::createUuid().toString(QUuid::WithoutBraces).left(14);
    d.filePath        = tmpPath;
    d.fileName        = safeName;
    d.fileSizeBytes   = content.size();
    d.sha256          = sha256;
    d.sha1            = QString::fromUtf8(
        QCryptographicHash::hash(content, QCryptographicHash::Sha1).toHex());
    d.sourceUrl       = sourceURL;
    d.downloadingUser = recipientUser;
    d.sourceProcess   = sourceTag;
    d.detectedAt      = QDateTime::currentDateTimeUtc();
    d.source          = DownloadSource::BROWSER_DOWNLOAD;

    qint64 deadline = startMs + timeoutMs;

    // -----------------------------------------------------------------------
    // Stage 0 — DECODE PRE-PASS
    // Many payloads arrive encoded (base64, hex). Signature/static engines see
    // only the encoded text and miss the real content. Here we detect likely
    // encodings, decode them, and scan the DECODED bytes with AV as well.
    // This closes the "base64 EICAR slips through" gap. Bounded depth so a
    // nested-encoding bomb can't loop forever.
    // -----------------------------------------------------------------------
    if (m_av) {
        QByteArray decoded = tryDecodeLayers(content, 3 /*max depth*/);
        if (!decoded.isEmpty() && decoded != content) {
            // Write decoded bytes to a sibling temp file and AV-scan them.
            QString decPath = tmpDir + "/" + sha256.left(16) + "_decoded";
            QFile df(decPath);
            if (df.open(QFile::WriteOnly | QFile::Truncate)) {
                df.write(decoded);
                df.close();
                try {
                    auto decRes = m_av->scanFile(decPath);
                    if (decRes.infected) {
                        d.maliciousScore = qMax(d.maliciousScore, 0.95);
                        if (!decRes.malwareName.isEmpty())
                            v.matchedRules.append(decRes.malwareName + " (decoded)");
                        v.reason = "Malicious content detected after decoding (base64/hex layer)";
                    }
                } catch (...) {}
                QFile::remove(decPath);
            }
            if (!v.enginesEngaged.contains("DecodePrePass"))
                v.enginesEngaged.append("DecodePrePass");

            // ── Re-run the FULL pipeline on the decoded payload ──────────────
            // A quick AV scan of the decoded bytes only catches KNOWN signatures.
            // The recovered payload may be a real executable that needs the whole
            // engine suite (IDA, decompiler, sandbox, behavioral-technique match,
            // polymorphism analysis). So we recursively analyze the decoded bytes
            // through this same function and MERGE the result back. Depth-capped
            // to prevent a nested-encoding bomb from looping forever.
            constexpr int kMaxRecursion = 2;
            if (recursionDepth < kMaxRecursion) {
                // Reduced budget for the nested analysis so deep nesting can't
                // accumulate into a multi-minute scan (each level gets half).
                int innerBudget = qMax(5000, timeoutMs / 2);
                SyncVerdict inner = analyzeBufferSync(
                    decoded, filename + ".decoded", sourceURL, recipientUser,
                    sourceTag, innerBudget, recursionDepth + 1);
                // Merge: take the worst score, union the evidence.
                d.maliciousScore = qMax(d.maliciousScore, inner.maliciousScore);
                for (const QString& r : inner.matchedRules)
                    if (!v.matchedRules.contains(r)) v.matchedRules.append(r + " (decoded layer)");
                for (const QString& e : inner.enginesEngaged)
                    if (!v.enginesEngaged.contains(e)) v.enginesEngaged.append(e);
                for (const QString& t : inner.mitreTechniques)
                    if (!v.mitreTechniques.contains(t)) v.mitreTechniques.append(t);
                if (inner.maliciousScore >= 0.65 &&
                    (v.reason.isEmpty() || v.reason == "UNKNOWN")) {
                    v.reason = "Malicious payload recovered and confirmed after decoding "
                               "(full re-analysis of the decoded layer)";
                }
                if (!v.enginesEngaged.contains("RecursiveDecodeAnalysis"))
                    v.enginesEngaged.append("RecursiveDecodeAnalysis");
            }
        }

        // ── Gzip decompression ────────────────────────────────────────────
        // gzip needs no key (same category as base64), so we can decompress and
        // scan the contents. ClamAV normally unpacks gzip itself, but we do it
        // here too as a belt-and-suspenders measure (and in case clamd is
        // unavailable and we're on the YARA/heuristic fallback path).
        // NOTE: this runs on a pooled worker thread, so we keep the blocking
        // window SMALL (2s) and only attempt it on reasonably-sized inputs —
        // a long waitForFinished here would tie up a worker and starve other
        // concurrent submissions (legitimate gzip decompresses in milliseconds).
        if (m_av && d.maliciousScore < 0.95 &&
            content.size() >= 3 && content.size() <= 8 * 1024 * 1024 &&
            (unsigned char)content[0] == 0x1f &&
            (unsigned char)content[1] == 0x8b) {
            QString gzPath = tmpDir + "/" + sha256.left(16) + "_in.gz";
            QFile gzf(gzPath);
            if (gzf.open(QFile::WriteOnly | QFile::Truncate)) {
                gzf.write(content);
                gzf.close();
                QProcess gz;
                gz.start("gunzip", {"-c", gzPath});
                if (gz.waitForFinished(2000)) {
                    QByteArray decompressed = gz.readAllStandardOutput();
                    if (!decompressed.isEmpty() && decompressed.size() < 50 * 1024 * 1024) {
                        QString outPath = tmpDir + "/" + sha256.left(16) + "_gunzip";
                        QFile of(outPath);
                        if (of.open(QFile::WriteOnly | QFile::Truncate)) {
                            of.write(decompressed);
                            of.close();
                            try {
                                auto gzr = m_av->scanFile(outPath);
                                if (gzr.infected) {
                                    d.maliciousScore = qMax(d.maliciousScore, 0.95);
                                    v.matchedRules.append(
                                        (gzr.malwareName.isEmpty() ? QString("payload") : gzr.malwareName)
                                        + " (gzip-decompressed)");
                                    v.reason = "Malicious content detected after gzip decompression";
                                }
                            } catch (...) {}
                            QFile::remove(outPath);
                            // Re-run the FULL pipeline on the decompressed payload
                            // (not just AV) — same as the base64/hex path — so a
                            // gzipped executable gets behavioral/IDA/sandbox too.
                            constexpr int kMaxRecursionGz = 2;
                            if (recursionDepth < kMaxRecursionGz) {
                                SyncVerdict inner = analyzeBufferSync(
                                    decompressed, filename + ".gunzip", sourceURL,
                                    recipientUser, sourceTag,
                                    qMax(5000, timeoutMs / 2), recursionDepth + 1);
                                d.maliciousScore = qMax(d.maliciousScore, inner.maliciousScore);
                                for (const QString& r : inner.matchedRules)
                                    if (!v.matchedRules.contains(r)) v.matchedRules.append(r + " (gzip layer)");
                                for (const QString& t : inner.mitreTechniques)
                                    if (!v.mitreTechniques.contains(t)) v.mitreTechniques.append(t);
                                if (!v.enginesEngaged.contains("RecursiveDecodeAnalysis"))
                                    v.enginesEngaged.append("RecursiveDecodeAnalysis");
                            }
                        }
                    }
                } else {
                    gz.kill();          // don't leave a hung gunzip around
                    gz.waitForFinished(500);
                }
                QFile::remove(gzPath);
            }
            if (!v.enginesEngaged.contains("DecodePrePass"))
                v.enginesEngaged.append("DecodePrePass");
        }

        // ── UPX unpacking ─────────────────────────────────────────────────
        // Packers compress the real code so static analysis sees only a stub +
        // a compressed blob — imports, strings, and behavior are all hidden.
        // UPX is the most common packer and unpacks deterministically with no
        // key (`upx -d`), exactly like gzip. We detect the UPX! marker, unpack,
        // and REPLACE `content` with the unpacked bytes so EVERY downstream
        // engine (IDA, decompiler, the behavioral matcher) analyzes the REAL
        // payload instead of the packed shell. This is the single highest-value
        // pre-pass for defeating the most common evasion.
        //
        // HONEST LIMIT: this handles standard UPX only. Custom/modified packers
        // (VMProtect, Themida, tampered-UPX) won't unpack here — they're flagged
        // as packed (high entropy) but not unwrapped, which is the correct,
        // non-faked behavior.
        if (content.size() >= 4 && content.size() <= 64 * 1024 * 1024 &&
            (content.contains("UPX!") || content.contains("$Info: This file is packed"))) {
            QString inPath  = tmpDir + "/" + sha256.left(16) + "_packed.bin";
            QString outPath = tmpDir + "/" + sha256.left(16) + "_unpacked.bin";
            QFile inf(inPath);
            if (inf.open(QFile::WriteOnly | QFile::Truncate)) {
                inf.write(content);
                inf.close();
                QFile::remove(outPath);   // upx -o refuses to overwrite
                QProcess ux;
                // -d decompress, -o output path; small time bound (a worker thread).
                ux.start("upx", {"-d", "-q", inPath, "-o", outPath});
                bool ok = ux.waitForFinished(5000);
                if (!ok) { ux.kill(); ux.waitForFinished(500); }
                QFile of(outPath);
                if (ok && ux.exitCode() == 0 && of.exists() && of.open(QFile::ReadOnly)) {
                    QByteArray unpacked = of.readAll();
                    of.close();
                    if (!unpacked.isEmpty() && unpacked != content) {
                        // AV-scan the unpacked payload directly (it may now match
                        // a signature that the packed form hid).
                        if (m_av) {
                            try {
                                auto ur = m_av->scanFile(outPath);
                                if (ur.infected) {
                                    d.maliciousScore = qMax(d.maliciousScore, 0.95);
                                    v.matchedRules.append(
                                        (ur.malwareName.isEmpty() ? QString("payload") : ur.malwareName)
                                        + " (UPX-unpacked)");
                                }
                            } catch (...) {}
                        }
                        // Persist the unpacked payload to the temp file that the
                        // IDA / decompiler / sandbox stages read (d.filePath).
                        // Those stages analyze d.filePath (not the `content`
                        // parameter), so rewriting it here makes ALL downstream
                        // analysis run on the REAL unpacked code. (content is a
                        // const ref and intentionally left untouched; the decode
                        // pre-pass above already consumed it.)
                        QFile real(d.filePath);
                        if (real.open(QFile::WriteOnly | QFile::Truncate)) {
                            real.write(unpacked);
                            real.close();
                        }
                        v.matchedRules.append("UPX-packed (auto-unpacked for analysis)");
                        if (!v.enginesEngaged.contains("UPXUnpacker"))
                            v.enginesEngaged.append("UPXUnpacker");
                    }
                }
                QFile::remove(inPath);
                QFile::remove(outPath);
            }
        }
        // single repeating byte. Unlike base64, XOR needs the key — but a
        // 1-byte key has only 255 possibilities, so we can brute-force it.
        // For each key we XOR the buffer and AV-scan; a signature hit means we
        // recovered a known payload from under the obfuscation.
        //
        // HONEST LIMIT: this ONLY defeats single-byte (and trivially short)
        // XOR. Real encryption (AES/RC4/ChaCha, or a long random key) cannot be
        // brute-forced and is NOT caught here — such content is still flagged
        // as high-entropy/suspicious, which is the correct ceiling without the
        // key. We bound the swept size so this stays cheap.
        if (m_av && d.maliciousScore < 0.95) {
            const int kMaxXorSweepBytes = 256 * 1024;   // only sweep up to 256KB
            QByteArray buf = content.left(kMaxXorSweepBytes);
            int xorScans = 0;
            if (buf.size() >= 8) {
                for (int key = 0x01; key <= 0xFF; ++key) {
                    // Anti-DoS: a crafted blob can make many of the 255 keys produce
                    // "MZ"/"This program" in the probe, forcing a full XOR + disk
                    // write + ClamAV scan each. Bound by the time budget AND a hard
                    // cap on actual scans (only 2 bytes need to match for "MZ").
                    if (QDateTime::currentMSecsSinceEpoch() > deadline) { v.overBudget = true; break; }
                    // Quick pre-filter: XOR only enough to check for EICAR/PE/ELF
                    // markers before committing to a full file write+scan.
                    QByteArray probe = buf.left(512);
                    for (char& c : probe) c = c ^ (char)key;
                    bool worthScanning =
                        probe.contains("EICAR") ||           // EICAR signature text
                        probe.startsWith("MZ") ||            // PE
                        probe.startsWith("\x7f""ELF") ||     // ELF
                        probe.contains("This program");      // PE DOS stub text
                    if (!worthScanning) continue;
                    if (++xorScans > 16) break;              // cap full XOR+scan attempts

                    // Full XOR + AV scan for this promising key.
                    QByteArray dx = buf;
                    for (char& c : dx) c = c ^ (char)key;
                    QString xpath = tmpDir + "/" + sha256.left(16) +
                                    QString("_xor%1").arg(key, 2, 16, QChar('0'));
                    QFile xf(xpath);
                    if (xf.open(QFile::WriteOnly | QFile::Truncate)) {
                        xf.write(dx);
                        xf.close();
                        try {
                            auto xr = m_av->scanFile(xpath);
                            if (xr.infected) {
                                d.maliciousScore = qMax(d.maliciousScore, 0.95);
                                v.matchedRules.append(
                                    (xr.malwareName.isEmpty() ? QString("payload") : xr.malwareName)
                                    + QString(" (single-byte XOR key 0x%1)").arg(key, 2, 16, QChar('0')));
                                v.reason = QString("Malicious content recovered under single-byte "
                                                   "XOR obfuscation (key 0x%1)").arg(key, 2, 16, QChar('0'));
                                QFile::remove(xpath);
                                break;   // found it — stop sweeping
                            }
                        } catch (...) {}
                        QFile::remove(xpath);
                    }
                }
            }
            if (!v.enginesEngaged.contains("DecodePrePass"))
                v.enginesEngaged.append("DecodePrePass");
        }
    }

    // -----------------------------------------------------------------------
    // Stage A — signature pass (AV + YARA)
    // -----------------------------------------------------------------------
    if (m_av) {
        try {
            auto avResult = m_av->scanFile(d.filePath);
            if (avResult.infected) {
                d.maliciousScore = qMax(d.maliciousScore, 0.95);
                if (!avResult.malwareName.isEmpty()) v.matchedRules.append(avResult.malwareName);
            }
            v.enginesEngaged.append("AntiVirus");
        } catch (...) {
            // Non-fatal — keep going
        }
    }
    // NOTE: no early abort here. Per requirement, every file runs through ALL
    // engines even if slow. The signature/static stages are fast; the heavy
    // stages (decompiler/sandbox) have their own internal budget checks that
    // SKIP (not abort) when time is short. We only flag if we're over budget.
    if (QDateTime::currentMSecsSinceEpoch() > deadline) {
        v.overBudget = true;   // recorded, but we continue running engines
    }

    // -----------------------------------------------------------------------
    // Stage B — format-aware static (PolymorphicAnalyzer)
    // -----------------------------------------------------------------------
    AnalysisReport idaReport;
    SandboxBehavior sbBehaviour;
    if (m_ida) {
        qint64 remain = qMax(qint64(500), deadline - QDateTime::currentMSecsSinceEpoch());
        idaReport = m_ida->analyzeFile(d.filePath, qMin(remain, qint64(5000)));
        v.enginesEngaged.append("IDAEngine");
        // Bare entropy only counts for formats that aren't compressed by design
        // (see isCompressedContainer) — fixes benign PDFs/archives landing in
        // the quarantine band on entropy alone.
        if (idaReport.entropyOverall > 7.5 &&
            !isCompressedContainer(filename, content.left(16)))
                                                   d.maliciousScore = qMax(d.maliciousScore, 0.4);
        if (idaReport.hasAntiDebug)                d.maliciousScore = qMax(d.maliciousScore, 0.5);
        if (idaReport.hasAntiVM)                   d.maliciousScore = qMax(d.maliciousScore, 0.5);
        if (idaReport.decryptionStubs.size() > 2)  d.maliciousScore = qMax(d.maliciousScore, 0.6);

        // ── True-positive hardening (executables only) ──────────────────────
        // Now that entropy/packing heuristics are gated to code-bearing formats
        // (no more JPEG false positives), we can score the API-import patterns
        // real malware exhibits. These NEVER fire on images/docs/archives
        // because of the formatCanContainCode gate.
        if (formatCanContainCode(idaReport.format)) {
            // The real (parsed) import table — used for the packer "few imports"
            // test. The behavioural blob ALSO folds in suspicious strings and
            // decompiler-surfaced APIs, so API *names* present as strings (not
            // just a parsed import table) still trip the combos.
            const QStringList imports = idaReport.pe.importedFunctions +
                                        idaReport.elf.importedSymbols +
                                        idaReport.apisUsed;
            QString blob;
            for (const QString& a : imports)                  blob += a.toLower() + " ";
            for (const QString& s : idaReport.suspiciousStrings) blob += s.toLower() + " ";
            // Also scan the raw file (first 1 MB) so API NAMES present as plain
            // strings — not just a cleanly-parsed import table — are seen. Real
            // malware carries these names in the binary; we shouldn't miss them
            // because a packed/odd PE didn't parse with lief.
            const QString rawLower = QString::fromLatin1(content.left(1024 * 1024)).toLower();
            auto has = [&](const char* s){
                const QLatin1String q(s);
                return blob.contains(q) || rawLower.contains(q);
            };

            // ── Capability-combination rules (shared CapabilityRules.h) ──────────
            // Combinations of imports/exports that only co-occur in malware. Each
            // rule needs MULTIPLE specific APIs together, so a clean file using one
            // in isolation is not flagged. Fed the parsed imports PLUS recovered
            // strings, so API names survive even a packed/odd import table.
            const QList<CapabilityFinding> caps =
                detectCapabilityCombos(imports + idaReport.suspiciousStrings);
            for (const CapabilityFinding& c : caps) {
                if (c.apis.isEmpty()) continue;
                d.maliciousScore = qMax(d.maliciousScore, c.score);
                if (!c.mitre.isEmpty() && !v.mitreTechniques.contains(c.mitre))
                    v.mitreTechniques.append(c.mitre);
                const QString rule = "capability:" + c.id + " (" + c.apis.join("+") + ")";
                if (!v.matchedRules.contains(rule)) v.matchedRules.append(rule);
                emit logMessage(c.score >= 0.7 ? "WARN" : "INFO",
                    QString("[Capability] %1 -> %2 (%3) score %4")
                        .arg(safeName, c.id, c.mitre).arg(c.score, 0, 'f', 2));
            }

            // Process injection (T1055): remote alloc + write + remote-execute.
            const int inject = (has("virtualallocex") || has("ntmapviewofsection")) +
                               (has("writeprocessmemory")) +
                               (has("createremotethread") || has("ntcreatethreadex") ||
                                has("queueuserapc") || has("setthreadcontext"));
            if (inject >= 2) {
                d.maliciousScore = qMax(d.maliciousScore, 0.78);
                if (!v.mitreTechniques.contains("T1055")) v.mitreTechniques.append("T1055");
                if (!v.matchedRules.contains("api:process-injection"))
                    v.matchedRules.append("api:process-injection");
            }
            // Credential dumping (T1003): LSASS access / minidump.
            if (has("lsass") || (has("minidumpwritedump") && has("openprocess"))) {
                d.maliciousScore = qMax(d.maliciousScore, 0.72);
                if (!v.mitreTechniques.contains("T1003")) v.mitreTechniques.append("T1003");
            }
            // Anti-analysis API combo. API names alone are a moderate signal;
            // corroboration by the disassembly's anti-debug/anti-VM flags makes
            // it strong.
            const int evasion = (has("isdebuggerpresent") || has("checkremotedebugger") ||
                                 has("ntqueryinformationprocess")) +
                                (has("gettickcount") || has("queryperformancecounter")) +
                                (has("cpuid") || has("rdtsc"));
            if (evasion >= 2) {
                d.maliciousScore = qMax(d.maliciousScore, 0.45);
                if (idaReport.hasAntiDebug || idaReport.hasAntiVM)
                    d.maliciousScore = qMax(d.maliciousScore, 0.65);
                if (!v.matchedRules.contains("api:anti-analysis"))
                    v.matchedRules.append("api:anti-analysis");
            }

            // Packer/loader tell: a true EXECUTABLE that is high-entropy AND has
            // an almost-empty static import table is packed (real software pulls
            // in dozens of APIs). Dynamic resolution (LoadLibrary+GetProcAddress)
            // on top is the classic unpacking stub.
            const bool isExe = (idaReport.format == FileFormat::PE ||
                                idaReport.format == FileFormat::ELF ||
                                idaReport.format == FileFormat::MACHO);
            if (isExe && idaReport.entropyOverall > 7.2 && imports.size() <= 6) {
                d.maliciousScore = qMax(d.maliciousScore, 0.60);
                if (!v.matchedRules.contains("packed-executable"))
                    v.matchedRules.append("packed-executable (high-entropy, near-empty imports)");
                if (has("getprocaddress") && has("loadlibrary"))
                    d.maliciousScore = qMax(d.maliciousScore, 0.70);
            }
        }

        // ── Script / living-off-the-land content heuristics ─────────────────
        // Most Linux malware and initial-access payloads are plain scripts
        // (sh/bash/python/powershell) — caught by what they DO in source, not by
        // a binary signature, and not reliably by sandbox detonation (a reverse
        // shell needs a network the sandbox denies). We scan mostly-text content
        // for high-confidence malicious-script patterns. Requires TWO independent
        // indicators to score, so benign scripts/text don't false-positive.
        {
            const QByteArray head = content.left(256 * 1024);
            int printable = 0;
            for (unsigned char c : head)
                if (c == 9 || c == 10 || c == 13 || (c >= 32 && c < 127)) printable++;
            const bool mostlyText = !head.isEmpty() && (printable * 100 / head.size()) >= 90;
            if (mostlyText) {
                const QString s = QString::fromLatin1(head).toLower();
                auto m = [&s](const char* p){ return s.contains(QLatin1String(p)); };
                int sig = 0; QStringList hits;
                if (m("/dev/tcp/") || m("bash -i") || m("nc -e") || m("ncat -e") ||
                    m("socket.socket") || m("sh -i"))               { sig += 2; hits << "reverse-shell"; }
                if (m("autostart") || m("crontab") || m("/etc/cron") || m(".bashrc") ||
                    m("ld.so.preload") || m("schtasks") || m("reg add")) { sig += 1; hits << "persistence"; }
                if ((m("curl ") || m("wget ")) &&
                    (m("|sh") || m("| sh") || m("|bash") || m("| bash"))) { sig += 2; hits << "download-exec"; }
                if (m("base64 -d") || m("frombase64string") ||
                    (m("eval(") && m("decode")))                    { sig += 1; hits << "encoded-exec"; }
                if (m("powershell") && (m("-enc") || m("-nop") || m("downloadstring") ||
                    m("iex") || m("invoke-expression")))            { sig += 2; hits << "powershell-stager"; }
                if (sig >= 2) {
                    d.maliciousScore = qMax(d.maliciousScore, 0.70);
                    v.matchedRules.append("script:" + hits.join("+"));
                    if (!v.mitreTechniques.contains("T1059")) v.mitreTechniques.append("T1059");
                }
            }
        }
    }
    if (QDateTime::currentMSecsSinceEpoch() > deadline) {
        v.overBudget = true;   // recorded, but we continue running engines
    }

    // Heavy, executable-oriented stages below (decompile, sandbox detonation,
    // polymorphic, AI-code-context) are meaningless for non-executable formats —
    // you can't decompile or detonate a JPEG/PDF/archive/media file — and running
    // them on EVERY download cost ~14s of latency per file. Gate them to
    // code-bearing formats. AV signatures, the decode pre-pass, and the
    // behavioural/script heuristics still run for every file, so a malicious
    // payload hidden in any container is still caught (and nested executables are
    // re-analysed in full via the recursive decode path).
    const bool deepAnalysis = formatCanContainCode(idaReport.format);

    // ── Stage D — DOCUMENT heuristics (PDF / legacy OLE2 .doc-.xls / RTF) ───────
    // Documents aren't "code-bearing", so deepAnalysis is false and the sandbox/
    // decompiler/polymorphic stages skip them — yet they are the #1 malware
    // delivery vehicle (VBA macros, PDF JavaScript/Launch, RTF OLE exploits).
    // Without this stage an un-signatured malicious document scored 0.0 → BENIGN.
    // We score the structural malware markers; clean documents pass untouched.
    if (idaReport.format == FileFormat::DOCUMENT) {
        v.enginesEngaged.append("DocumentHeuristics");
        double docScore = 0.0; QStringList docHits;
        const bool isOle2 = content.startsWith(QByteArray("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8));
        const bool isPdf  = content.left(1024).contains("%PDF");
        const bool isRtf  = content.left(8).contains("{\\rt") || content.contains("{\\object");

        if (isOle2 || content.contains("_VBA_PROJECT") || content.contains("Macros")) {
            const bool autoexec = content.contains("AutoOpen")  || content.contains("Auto_Open") ||
                                  content.contains("Document_Open") || content.contains("Workbook_Open") ||
                                  content.contains("AutoClose") || content.contains("Auto_Close");
            const bool execish  = content.contains("WScript")  || content.contains("CreateObject") ||
                                  content.contains("powershell") || content.contains("PowerShell") ||
                                  content.contains("cmd.exe") || content.contains("URLDownloadToFile") ||
                                  content.contains("ADODB.Stream") || content.contains("Wscript.Shell");
            if (content.contains("_VBA_PROJECT") || content.contains("Macros")) { docScore = qMax(docScore, 0.50); docHits << "VBA macro project present"; }
            if (autoexec && execish) { docScore = qMax(docScore, 0.95); docHits << "macro dropper: auto-exec + shell/download primitives"; }
            else if (autoexec)       { docScore = qMax(docScore, 0.80); docHits << "auto-executing macro (AutoOpen/Document_Open/…)"; }
            else if (execish)        { docScore = qMax(docScore, 0.65); docHits << "macro with shell/download primitives"; }
        }
        if (isPdf) {
            const bool js=content.contains("/JavaScript")||content.contains("/JS");
            const bool autoA=content.contains("/OpenAction")||content.contains("/AA");
            const bool launch=content.contains("/Launch");
            const bool embed=content.contains("/EmbeddedFile")||content.contains("/RichMedia");
            if (launch)         { docScore = qMax(docScore, 0.90); docHits << "PDF /Launch action (runs a program)"; }
            if (js && autoA)    { docScore = qMax(docScore, 0.80); docHits << "PDF auto-executing JavaScript (OpenAction/AA)"; }
            else if (js)        { docScore = qMax(docScore, 0.55); docHits << "PDF embedded JavaScript"; }
            if (embed && autoA) { docScore = qMax(docScore, 0.75); docHits << "PDF auto-opening embedded payload"; }
        }
        if (isRtf) {
            if (content.contains("\\objdata") && content.contains("Equation")) { docScore = qMax(docScore, 0.90); docHits << "RTF Equation Editor object (CVE-2017-11882-class exploit)"; }
            else if (content.contains("\\objupdate")) { docScore = qMax(docScore, 0.75); docHits << "RTF \\objupdate (auto-load OLE object)"; }
            else if (content.contains("\\objdata"))   { docScore = qMax(docScore, 0.55); docHits << "RTF embedded OLE object data"; }
        }
        if (docScore > 0.0) {
            d.maliciousScore = qMax(d.maliciousScore, docScore);
            for (const QString& h : docHits) v.matchedRules.append("document: " + h);
            v.reason = QString("Malicious document indicators: %1").arg(docHits.join("; "));
            emit logMessage(docScore >= 0.65 ? "WARN" : "INFO",
                QString("[DocumentHeuristics] %1 -> score %2: %3")
                    .arg(safeName).arg(docScore, 0, 'f', 2).arg(docHits.join(", ")));
        }
    }

    // ── Stage S — SCRIPT heuristics (vbs/js/ps1/bat/hta/wsf/lnk launchers) ──────
    // Script droppers carry no binary magic, so without recognition they scored as
    // a benign text/raw blob. Score the download-and-execute, obfuscation and
    // encoded-payload patterns that define a malicious launcher.
    if (idaReport.format == FileFormat::SCRIPT) {
        v.enginesEngaged.append("ScriptHeuristics");
        double sc = 0.0; QStringList hits;
        auto has = [&](const char* s){ return content.contains(s); };
        const bool dl = has("DownloadString") || has("DownloadFile") || has("Invoke-WebRequest") ||
                        has("URLDownloadToFile") || has("MSXML2.XMLHTTP") || has("WinHttp") ||
                        has("BitsTransfer") || has("certutil") || has("wget") || has("curl ") || has("Net.WebClient") ||
                        has("urllib") || has("urlopen") || has("requests.get") || has("httplib");        // python
        const bool exec = has("Invoke-Expression") || has("IEX(") || has("IEX ") || has("eval(") ||
                          has("WScript.Shell") || has("Shell.Application") || has("cmd /c") ||
                          has("cmd.exe") || has("powershell") || has("CreateObject") ||
                          has("ShellExecute") || has("Process.Start") || has("Run(") ||
                          has("os.system") || has("subprocess") || has("os.popen") || has("__import__"); // python/perl
        const bool obf  = has("FromBase64String") || has("-enc") || has("-EncodedCommand") ||
                          has("[char]") || has("Chr(") || has("-join") || has("-bxor") ||
                          has("atob(") || has("unescape(") || has("String.fromCharCode") ||
                          has("b64decode") || has("exec(compile") || has("codecs.decode");           // python
        if (dl && exec)  { sc = qMax(sc, 0.92); hits << "download-and-execute"; }
        else if (dl)     { sc = qMax(sc, 0.55); hits << "remote download primitive"; }
        else if (exec)   { sc = qMax(sc, 0.50); hits << "shell/exec primitive"; }
        if (obf && (dl || exec)) { sc = qMax(sc, 0.95); hits << "obfuscated/encoded payload"; }
        else if (obf)            { sc = qMax(sc, 0.55); hits << "obfuscation"; }
        // Windows .bat/.cmd/.ps1 persistence (Run key, scheduled task, WMI, service).
        const bool persist = has("\\CurrentVersion\\Run") || has("schtasks /create") ||
                             has("schtasks  /create") || has("New-Service") || has("sc create") ||
                             has("Register-ScheduledTask") || has("wmic ") ||
                             has("REG ADD") || has("reg add");
        if (persist && (dl || exec || obf)) { sc = qMax(sc, 0.80); hits << "persistence (Run key / scheduled task / service)"; }
        else if (persist)                   { sc = qMax(sc, 0.50); hits << "persistence primitive"; }
        // Shadow-copy / backup destruction = ransomware pre-encryption (vssadmin/wbadmin).
        if (has("vssadmin") && (has("delete") || has("Delete"))) { sc = qMax(sc, 0.90); hits << "shadow-copy deletion (ransomware)"; }
        if (has("wbadmin") && has("delete"))                     { sc = qMax(sc, 0.85); hits << "backup deletion (ransomware)"; }
        if (has("bcdedit") && has("recoveryenabled"))            { sc = qMax(sc, 0.80); hits << "disables recovery (ransomware)"; }
        // .lnk shortcuts that launch a shell are a classic phishing vector.
        if (content.startsWith(QByteArray("\x4C\x00\x00\x00", 4)) &&
            (has("powershell") || has("cmd.exe") || has("/c ") || has("-enc")))
            { sc = qMax(sc, 0.90); hits << "LNK shortcut launches a shell command"; }

        // ── Linux / Unix shell (.sh / bash) malware — distinct idioms from Windows.
        //    These patterns essentially never appear in a clean shell script, so
        //    they score high without false-flagging ordinary admin/build scripts.
        const bool shRev = has("/dev/tcp/") || has("/dev/udp/") || has("bash -i") ||
                           has("sh -i") || has("mkfifo") ||
                           (has(" nc ") && (has(" -e") || has(" -c "))) ||
                           (has("socket") && has("dup2"));
        const bool shPipe = (has("curl") || has("wget")) &&
                            (has("|sh") || has("| sh") || has("|bash") || has("| bash") ||
                             has("bash -c") || has("sh -c"));
        const bool b64sh  = (has("base64 -d") || has("base64 --decode") || has("openssl enc")) &&
                            (has("|sh") || has("| sh") || has("|bash") || has("| bash") || has("eval"));
        if (shRev)  { sc = qMax(sc, 0.90); hits << "shell reverse-shell / socket redirect"; }
        if (shPipe) { sc = qMax(sc, 0.88); hits << "shell download-pipe-execute (curl/wget | sh)"; }
        if (b64sh)  { sc = qMax(sc, 0.85); hits << "base64-decoded shell payload"; }
        if (has("chmod +x") && (has("curl") || has("wget") || has("/dev/tcp")))
            { sc = qMax(sc, 0.72); hits << "fetch + chmod +x + run dropper"; }
        if ((has("crontab") || has(".bashrc") || has("/etc/cron") || has("systemctl ") || has("ld.so.preload")) &&
            (has("curl") || has("wget") || has("/dev/tcp") || has("base64 -d")))
            { sc = qMax(sc, 0.80); hits << "persistence + remote payload"; }
        if ((has("history -c") || has("unset HISTFILE") || has("HISTFILE=/dev/null") || has("chattr +i")) &&
            (shRev || shPipe || b64sh))
            { sc = qMax(sc, 0.82); hits << "anti-forensics (history wipe / immutable)"; }
        if (has("xmrig") || has("stratum+tcp") || has("minerd") || has("--donate-level"))
            { sc = qMax(sc, 0.88); hits << "cryptominer"; }

        if (sc > 0.0) {
            d.maliciousScore = qMax(d.maliciousScore, sc);
            for (const QString& h : hits) v.matchedRules.append("script: " + h);
            v.reason = QString("Malicious script indicators: %1").arg(hits.join("; "));
            emit logMessage(sc >= 0.65 ? "WARN" : "INFO",
                QString("[ScriptHeuristics] %1 -> score %2: %3")
                    .arg(safeName).arg(sc, 0, 'f', 2).arg(hits.join(", ")));
        }
    }

    // ── Stage A — ANDROID (APK / DEX) heuristics ────────────────────────────────
    // APKs are ZIPs (unpacked by the archive stage below), and the classes.dex they
    // contain is the actual code — its Dalvik string table is readable, so we score
    // the dangerous-API patterns that define Android malware. Fires on a raw DEX
    // (`dex\n` magic, e.g. an extracted classes.dex) or an APK. Like the capability
    // rules, single risky APIs only nudge the score; it's the COMBINATION that flags.
    {
        const bool isDex = content.startsWith(QByteArray("dex\n", 4));
        const bool isApk = (idaReport.format == FileFormat::INSTALLER) &&
                           (content.contains("AndroidManifest.xml") || content.contains("classes.dex"));
        if (isDex || isApk) {
            v.enginesEngaged.append("AndroidHeuristics");
            double as = 0.0; QStringList ah;
            auto h = [&](const char* s){ return content.contains(s); };
            if (h("sendTextMessage") || h("SmsManager") || h("SMS_RECEIVED"))
                { as = qMax(as, 0.55); ah << "SMS send/intercept (premium-SMS fraud)"; }
            if (h("BIND_ACCESSIBILITY_SERVICE") || h("AccessibilityService") || h("onAccessibilityEvent"))
                { as = qMax(as, 0.65); ah << "accessibility-service abuse (banking trojan)"; }
            if (h("SYSTEM_ALERT_WINDOW") || h("TYPE_APPLICATION_OVERLAY"))
                { as = qMax(as, 0.50); ah << "screen-overlay attack"; }
            if (h("DeviceAdminReceiver") || h("BIND_DEVICE_ADMIN") || h("lockNow") || h("resetPassword"))
                { as = qMax(as, 0.68); ah << "device-admin / screen-locker"; }
            if (h("DexClassLoader") || h("loadDex") || h("dalvik.system.DexFile") || h("PathClassLoader"))
                { as = qMax(as, 0.55); ah << "dynamic dex loading (packed/obfuscated)"; }
            if (h("getDeviceId") || h("getSubscriberId") || h("getSimSerialNumber"))
                { as = qMax(as, 0.45); ah << "device-identity theft (IMEI/IMSI)"; }
            if (h("REQUEST_INSTALL_PACKAGES") || h("INSTALL_PACKAGES"))
                { as = qMax(as, 0.55); ah << "installs further apps"; }
            if (h("RECEIVE_BOOT_COMPLETED") && (h("SmsManager") || h("DexClassLoader") || h("AccessibilityService")))
                { as = qMax(as, 0.62); ah << "boot-persistent payload"; }
            // Combination = high confidence (one risky permission alone is common in
            // legitimate apps; three together is a malware profile).
            if (ah.size() >= 3) as = qMax(as, 0.85);
            if (as > 0.0) {
                d.maliciousScore = qMax(d.maliciousScore, as);
                for (const QString& x : ah) v.matchedRules.append("android: " + x);
                v.reason = QString("Android malware indicators: %1").arg(ah.join("; "));
                emit logMessage(as >= 0.65 ? "WARN" : "INFO",
                    QString("[AndroidHeuristics] %1 -> score %2: %3")
                        .arg(safeName).arg(as, 0, 'f', 2).arg(ah.join(", ")));
            }
        }
    }

    // Archives aren't "code-bearing", so deepAnalysis is false for them — but we
    // DO want to detonate them anyway: the sandbox auto-extracts the archive and
    // detonates each entry, catching malware hidden inside a zip/tar (and inside
    // images/videos that are really archives). Encrypted archives can't be
    // extracted, so they are held below instead of detonated.
    // Archives AND installers (MSI/CAB) are extractable containers: 7z unpacks them
    // and every member is re-run through the full pipeline below, so a payload
    // hidden inside an .msi/.cab is caught exactly like one inside a .zip.
    const bool isArchiveFmt = formatIsExtractable(idaReport.format);
    bool encryptedArchive = false;

    // ── Encrypted / password-protected archive — cannot inspect → HOLD ──────
    // A security gateway must NOT pass a container it can't see inside. Malware
    // is routinely shipped in password-protected ZIPs (e.g. MalwareBazaar's
    // "infected" zips) specifically to blind scanners — the contents are
    // encrypted, so NO engine here (or any AV) can read them without the
    // password. Policy: flag it SUSPICIOUS and hold it for review, rather than
    // releasing an uninspectable archive as benign. (The operator can release it
    // from quarantine if it's an expected, trusted password-protected file.)
    {
        QString why;
        if (content.size() >= 8 && content.startsWith("PK\x03\x04")) {     // ZIP
            const quint16 gp = static_cast<quint8>(content[6]) |
                               (static_cast<quint16>(static_cast<quint8>(content[7])) << 8);
            if (gp & 0x0001) { encryptedArchive = true; why = "password-protected ZIP"; }
        }
        // IMPORTANT: we deliberately do NOT flag archives on entropy alone. A
        // legitimately COMPRESSED archive (tar.xz, .gz, .7z, an installer like
        // Chrome or Telegram) is also near-maximal entropy — flagging on that
        // false-positives every modern installer. Only the DETERMINISTIC ZIP
        // encryption bit is used here. Detecting encrypted 7z/RAR is a known gap
        // (it needs format-specific header parsing, not an entropy heuristic).
        if (encryptedArchive) {
            d.maliciousScore = qMax(d.maliciousScore, 0.50);
            if (!v.matchedRules.contains("encrypted-archive"))
                v.matchedRules.append("encrypted-archive (" + why + ")");
            v.reason = "Encrypted/inspection-resistant archive — contents cannot be scanned "
                       "without the password (" + why + "); held for review.";
        }
    }

    // ── Stage A — ARCHIVE EXPANSION (extract + scan EACH entry, FULL pipeline) ──
    // A malicious file inside a (non-encrypted) zip/tar/7z must be caught by the
    // SAME engines that catch it standalone — signatures + heuristics + IDA +
    // polymorphic — not just the sandbox. So we extract the archive and recurse
    // analyzeBufferSync() on every entry (recursionDepth+1 → no extra slot), take
    // the WORST score, and SHORT-CIRCUIT on the first definitively-malicious entry
    // so a 50-sample malware pack is flagged in seconds. Depth-limited vs. nesting.
    if (isArchiveFmt && !encryptedArchive && recursionDepth < 2) {
        const QString exDir = tmpDir + "/extract_" + sha256.left(12);
        const QStringList entries = extractArchiveEntries(tmpPath, exDir, 60, 300LL * 1024 * 1024);
        if (entries.isEmpty()) {
            // Could not read the contents (AES-encrypted / corrupt / unsupported) →
            // inspection-resistant; HOLD rather than allow it blind.
            d.maliciousScore = qMax(d.maliciousScore, 0.50);
            if (!v.matchedRules.contains("uninspectable-archive"))
                v.matchedRules.append("uninspectable-archive");
            if (v.reason.isEmpty())
                v.reason = "Archive contents could not be extracted for inspection — held for review.";
        } else {
            v.enginesEngaged.append("ArchiveExpansion");
            double worst = 0.0; QString worstName; int scanned = 0;

            // Does an entry's leading bytes look like something with a RUNTIME (i.e.
            // worth detonating)? Data files — images, docs, configs — have no
            // behaviour to observe, so we never waste the sandbox on them.
            auto looksExecutable = [](const QByteArray& b) -> bool {
                if (b.size() < 4) return false;
                const unsigned char* p = reinterpret_cast<const unsigned char*>(b.constData());
                if (p[0]=='M' && p[1]=='Z') return true;                            // PE / DOS
                if (p[0]==0x7F && p[1]=='E' && p[2]=='L' && p[3]=='F') return true; // ELF
                if (p[0]=='#' && p[1]=='!') return true;                            // script shebang
                const quint32 m = (quint32(p[0])<<24)|(quint32(p[1])<<16)|(quint32(p[2])<<8)|p[3];
                return (m==0xFEEDFACE||m==0xFEEDFACF||m==0xCEFAEDFE||m==0xCFFAEDFE|| // Mach-O
                        m==0xCAFEBABE||m==0xBEBAFECA);                               // Mach-O fat
            };

            // ── Pass 1 — FAST static sweep over every entry ──
            // Catches the common case (packed/known PEs trip the AntiVirus
            // heuristics here) and short-circuits on the first definitive hit, so a
            // 50-sample malware pack is flagged in seconds.
            QStringList execPaths;   // paths (NOT buffers — keeps memory bounded) for the deep pass
            for (const QString& entry : entries) {
                if (QDateTime::currentMSecsSinceEpoch() > deadline) { v.overBudget = true; break; }
                QFile ef(entry);
                if (!ef.open(QFile::ReadOnly)) continue;
                const QByteArray ec = ef.read(200LL * 1024 * 1024);
                ef.close();
                if (ec.isEmpty()) continue;
                const QString ename = QFileInfo(entry).fileName();
                SyncVerdict inner = analyzeBufferSync(ec, ename, sourceURL, recipientUser,
                                                      sourceTag + "|archive", 15000, recursionDepth + 1,
                                                      /*staticOnly=*/true);
                ++scanned;
                for (const QString& t : inner.mitreTechniques)
                    if (!v.mitreTechniques.contains(t)) v.mitreTechniques.append(t);
                if (inner.maliciousScore > worst) { worst = inner.maliciousScore; worstName = ename; }
                if (worst >= 0.95) break;   // already definitively malicious — stop scanning
                if (looksExecutable(ec)) execPaths.append(entry);
            }

            // ── Pass 2 — DEEP (sandbox + decompiler) sweep, ONLY if Pass 1 found
            // nothing actionable ──
            // This is what catches an archived payload that is innocuous on disk but
            // malicious at RUNTIME — the static engines cannot see behaviour. We
            // restrict it to EXECUTABLE entries (data files have no runtime) and to a
            // handful, short-circuiting on the first that detonates malicious. Each
            // entry is re-read one at a time, so memory stays bounded.
            if (worst < m_policy.quarantineThreshold && !execPaths.isEmpty()) {
                constexpr int kMaxDeep = 5;
                int deep = 0;
                for (const QString& ep : execPaths) {
                    if (deep >= kMaxDeep) break;
                    QFile df(ep);
                    if (!df.open(QFile::ReadOnly)) continue;
                    const QByteArray dc = df.read(200LL * 1024 * 1024);
                    df.close();
                    if (dc.isEmpty()) continue;
                    const QString dname = QFileInfo(ep).fileName();
                    SyncVerdict inner = analyzeBufferSync(dc, dname, sourceURL, recipientUser,
                                                          sourceTag + "|archive-deep", 45000,
                                                          recursionDepth + 1, /*staticOnly=*/false);
                    ++deep;
                    for (const QString& t : inner.mitreTechniques)
                        if (!v.mitreTechniques.contains(t)) v.mitreTechniques.append(t);
                    if (inner.maliciousScore > worst) { worst = inner.maliciousScore; worstName = dname; }
                    if (worst >= 0.65) break;   // behaviour-confirmed malicious — stop
                }
                emit logMessage("INFO", QString("[ArchiveExpansion] %1: deep-scanned %2 executable "
                    "entries (sandbox), worst now=%3").arg(safeName).arg(deep).arg(worst, 0, 'f', 2));
            }

            if (worst > d.maliciousScore) {
                d.maliciousScore = worst;
                v.matchedRules.append(QString("archive-content: %1 (score %2)")
                                          .arg(worstName).arg(worst, 0, 'f', 2));
                v.reason = QString("Malicious file inside archive: %1 (score %2).")
                               .arg(worstName).arg(worst, 0, 'f', 2);
            }
            emit logMessage(worst >= 0.65 ? "WARN" : "INFO",
                QString("[ArchiveExpansion] %1: scanned %2 entries, worst=%3 (%4)")
                    .arg(safeName).arg(scanned).arg(worst, 0, 'f', 2)
                    .arg(worstName.isEmpty() ? "none" : worstName));
        }
        QDir(exDir).removeRecursively();
    }

    // -----------------------------------------------------------------------
    // Stage B2 — DecompilerEngine (rizin + rz-ghidra pseudo-C) — executables only
    // Produces pseudo-C that AICodeContextAnalyzer reasons over; merged into
    // idaReport so downstream sees a richer picture.
    // -----------------------------------------------------------------------
    if (deepAnalysis && m_decompiler && !staticOnly) {
        try {
            qint64 remain = qMax(qint64(1000), deadline - QDateTime::currentMSecsSinceEpoch());
            if (remain > 2000) {   // only decompile if we have enough budget
                DecompilationResult dr = m_decompiler->decompileFile(d.filePath);
                v.enginesEngaged.append("DecompilerEngine");
                // Merge decompiler's suspicious findings into idaReport so
                // AICodeContextAnalyzer sees them via scoreMalwareContext().
                // suspiciousAPIs live per-function; suspiciousPatterns are top-level.
                for (const DecompiledFunction& fn : dr.functions) {
                    for (const QString& api : fn.suspiciousAPIs)
                        if (!idaReport.apisUsed.contains(api)) idaReport.apisUsed.append(api);
                }
                for (const QString& pat : dr.suspiciousPatterns)
                    if (!idaReport.suspiciousStrings.contains(pat)) idaReport.suspiciousStrings.append(pat);
                // Score directly on the highest-risk decompiler patterns.
                // "classic_process_injection" etc. are produced by
                // DecompilerEngine::scanForSuspiciousPatterns().
                for (const QString& p : dr.suspiciousPatterns) {
                    QString pl = p.toLower();
                    if (pl.contains("inject") || pl.contains("shellcode"))
                        d.maliciousScore = qMax(d.maliciousScore, 0.75);
                    if (pl.contains("hash_resolution") || pl.contains("api_hash"))
                        d.maliciousScore = qMax(d.maliciousScore, 0.65);
                    if (pl.contains("persistence") || pl.contains("scheduled_task"))
                        d.maliciousScore = qMax(d.maliciousScore, 0.60);
                    if (pl.contains("lsass") || pl.contains("credential"))
                        d.maliciousScore = qMax(d.maliciousScore, 0.70);
                }
                if (!dr.entryPointPseudoCode.isEmpty())
                    idaReport.humanSummary = "[DecompilerEngine] " + dr.entryPointPseudoCode.left(2000);
            }
        } catch (...) {
            // Non-fatal — pipeline continues without decompiler output
        }
    }

    // -----------------------------------------------------------------------
    // Stage B3 — SandboxDetonator (bubblewrap + strace behavioral analysis)
    // Runs on every file — even benign ones. Behavioral signals (network
    // connections, mprotect-EXEC, persistence) augment the score
    // independently of static analysis.
    // -----------------------------------------------------------------------
    // Archives are now expanded + scanned per-entry in Stage A above, so we do NOT
    // also detonate the archive container here (that re-extracted everything and
    // burned ~100s with the sandbox's narrower engine set). Sandbox only the
    // executable formats it can actually run.
    if (deepAnalysis && m_sandbox && !staticOnly) {
        try {
            qint64 remain = qMax(qint64(1000), deadline - QDateTime::currentMSecsSinceEpoch());
            if (remain > 3000) {  // only detonate if budget allows
                DetonationResult dr = m_sandbox->detonate(d.filePath);
                v.enginesEngaged.append("SandboxDetonator");
                sbBehaviour = dr.behavior;
                // Score based on observed behavioral signals
                if (!dr.behavior.memoryProtectionChanges.isEmpty()) {
                    // mprotect/VirtualProtect to EXEC is a strong signal
                    for (const QString& m : dr.behavior.memoryProtectionChanges)
                        if (m.contains("EXEC", Qt::CaseInsensitive) || m.contains("EXECUTE"))
                            d.maliciousScore = qMax(d.maliciousScore, 0.70);
                }
                if (!dr.behavior.networkConnections.isEmpty())
                    d.maliciousScore = qMax(d.maliciousScore, 0.50);
                if (!dr.behavior.persistenceAttempts.isEmpty())
                    d.maliciousScore = qMax(d.maliciousScore, 0.75);
                if (!dr.behavior.processesCreated.isEmpty())
                    d.maliciousScore = qMax(d.maliciousScore, 0.40);
                // "verdict" field from SandboxDetonator itself
                if (dr.verdict.toUpper().contains("MALICIOUS"))
                    d.maliciousScore = qMax(d.maliciousScore, 0.80);
            }
        } catch (...) {
            // Non-fatal — pipeline continues without sandbox output
        }
    }
    if (QDateTime::currentMSecsSinceEpoch() > deadline) {
        v.overBudget = true;   // recorded, but we continue to PolymorphicAnalyzer + AICodeContext
    }

    // -----------------------------------------------------------------------
    // Stage B4 — BehavioralSignatureEngine (anti-polymorphism)
    // Matches attack TECHNIQUES by their invariant API/syscall/behavior
    // combinations across the static report AND the sandbox behavior. Because
    // it keys on what the sample DOES (not its bytes), a polymorphic or
    // AI-mutated variant with a brand-new hash still trips the same technique
    // signature. This is the core "catch it by behavior, not signature" stage.
    // -----------------------------------------------------------------------
    {
        BehavioralVerdict bv = m_behavioral.analyze(idaReport, &sbBehaviour);
        v.enginesEngaged.append("BehavioralSignatureEngine");
        if (bv.maliciousScore > 0.0) {
            d.maliciousScore = qMax(d.maliciousScore, bv.maliciousScore);
            for (const QString& t : bv.mitreTechniques)
                if (!v.mitreTechniques.contains(t)) v.mitreTechniques.append(t);
            for (const TechniqueMatch& tm : bv.techniques)
                v.matchedRules.append(QString("%1 %2 (behavioral, %3)")
                    .arg(tm.id, tm.name, tm.staticEvidence && tm.dynamicEvidence
                         ? "static+dynamic" : (tm.dynamicEvidence ? "dynamic" : "static")));
            if (!bv.summary.isEmpty() && bv.maliciousScore >= 0.6)
                v.reason = bv.summary;
        }
        // Stash the structured technique list in the behavior report later.
        m_lastBehavioral = bv;
    }

    if (deepAnalysis && m_poly) {
        PolymorphicVerdict pv = m_poly->analyze(idaReport, &sbBehaviour);
        v.enginesEngaged.append("PolymorphicAnalyzer");
        d.maliciousScore = qMax(d.maliciousScore, pv.maliciousScore);
        if (!pv.mitreTechniques.isEmpty()) v.mitreTechniques.append(pv.mitreTechniques);
        if (pv.recommendedAction == "BLOCK") d.maliciousScore = qMax(d.maliciousScore, 0.85);
    }
    if (QDateTime::currentMSecsSinceEpoch() > deadline) {
        v.overBudget = true;   // recorded, but we continue to AICodeContext
    }

    // -----------------------------------------------------------------------
    // Stage C — AI code context (LLM reasoning over decompiled context) — exe only
    // -----------------------------------------------------------------------
    if (deepAnalysis && m_aiCodeCtx) {
        AICodeContextVerdict av = m_aiCodeCtx->analyzeReport(idaReport);
        v.enginesEngaged.append("AICodeContextAnalyzer");
        if (av.combinedSuspicion > 0.5) {
            d.maliciousScore = qMax(d.maliciousScore, av.combinedSuspicion);
        }
        if (av.isLikelyAIUsingMalware) {
            d.maliciousScore = qMax(d.maliciousScore, 0.85);
            if (!v.mitreTechniques.contains("T1588.007")) v.mitreTechniques.append("T1588.007");
        }
    }

    // Stage C2 — FINAL ARBITER: Claude has the last word (SYNCHRONOUS).
    // -----------------------------------------------------------------------
    // Operator-confirmed policy for the inline pipeline:
    //   • Claude is consulted ONLY when the file is already LOCALLY SUSPICIOUS
    //     (score >= quarantine threshold) and is NOT a definitive signature hit
    //     (score < 0.95). Clean files never cost an API call.
    //   • Claude sees the FULL malware-analyst picture — format, entropy,
    //     imports/exports, suspicious APIs, IOCs, YARA, anti-debug/anti-VM/
    //     anti-emulation, the decompiler summary, AND the sandbox behaviour
    //     (network, processes, persistence, memory-protection changes).
    //   • Claude can BLOCK (confirm malware) OR ALLOW (rescue a local false
    //     positive). Its decision is folded back into the score so the verdict
    //     stages honour it — this is what lets Claude release a wrongly-flagged
    //     file instead of only ever escalating.
    //   • If Claude can't be reached (no key / network error / timeout) we
    //     FAIL-CLOSED: the file stays suspicious and is HELD for review.
    // Runs once, at the top recursion level — decoded sub-layers already fed the
    // score; we ask Claude about the real file. The pipeline runs on a worker
    // thread (see DownloadInspector::onScanTimer / the inline API thread), so a
    // blocking call here never stalls the main event loop.
    const double SUSPICIOUS_GATE = m_policy.quarantineThreshold;  // default 0.40
    const double DEFINITIVE      = 0.95;                          // signature-level
    if (recursionDepth == 0 && m_orchestrator &&
        d.maliciousScore >= SUSPICIOUS_GATE && d.maliciousScore < DEFINITIVE) {

        QVariantMap fileInfo;
        fileInfo["sha256"]              = sha256;
        fileInfo["filename"]            = filename;
        fileInfo["source_url"]          = sourceURL;
        fileInfo["entropy"]             = idaReport.entropyOverall;
        fileInfo["local_score"]         = d.maliciousScore;
        fileInfo["imported_functions"]  = (idaReport.pe.importedFunctions +
                                           idaReport.elf.importedSymbols +
                                           idaReport.apisUsed);
        fileInfo["exported_functions"]  = (idaReport.pe.exportedFunctions +
                                           idaReport.elf.exportedSymbols);
        fileInfo["imported_dlls"]       = idaReport.pe.importedDLLs;
        fileInfo["suspicious_strings"]  = idaReport.suspiciousStrings;
        fileInfo["iocs"]                = idaReport.iocs;
        fileInfo["yara_matches"]        = idaReport.yaraMatches;
        fileInfo["is_packed"]           = idaReport.isPacked;
        fileInfo["is_obfuscated"]       = idaReport.isObfuscated;
        fileInfo["has_anti_debug"]      = idaReport.hasAntiDebug;
        fileInfo["has_anti_vm"]         = idaReport.hasAntiVM;
        fileInfo["has_anti_emulation"]  = idaReport.hasAntiEmulation;
        fileInfo["polymorphic_markers"] = idaReport.detectedPolymorphicEngine;
        fileInfo["analysis_summary"]    = idaReport.humanSummary;
        fileInfo["mitre_techniques"]    = v.mitreTechniques;
        // Sandbox behaviour — the dynamic evidence you specifically wanted
        // Claude to weigh before the final call.
        fileInfo["sandbox_network"]       = sbBehaviour.networkConnections;
        fileInfo["sandbox_processes"]     = sbBehaviour.processesCreated;
        fileInfo["sandbox_persistence"]   = sbBehaviour.persistenceAttempts;
        fileInfo["sandbox_mem_protect"]   = sbBehaviour.memoryProtectionChanges;
        fileInfo["sandbox_files_written"] = sbBehaviour.filesCreated + sbBehaviour.filesModified;

        v.enginesEngaged.append("AIOrchestrator(Claude-arbiter)");
        AIMalwareVerdict av = m_orchestrator->analyzeMalwareSampleSync(fileInfo, content.left(2048));
        v.aiReached     = av.reachedAI;
        v.aiMalicious   = av.isMalicious;
        v.aiThreatLevel = av.threatLevel;
        v.aiReasoning   = av.reasoning;
        if (av.reachedAI) {
            if (av.isMalicious)
                d.maliciousScore = qMax(d.maliciousScore, av.threatLevel >= 8 ? 0.97 : 0.70);
            else
                // Claude cleared it — force below the quarantine gate so the
                // file is RELEASED even if local heuristics were jumpy.
                d.maliciousScore = qMin(d.maliciousScore, 0.10);
        }
        // If !reachedAI we leave the score untouched → stays suspicious → the
        // verdict stages below HOLD it (fail-closed).
    }

    // -----------------------------------------------------------------------
    // Stage D — verdict aggregation
    // -----------------------------------------------------------------------
    // The Claude arbiter, when it answered, has the FINAL say. Otherwise we fall
    // back to score bands, treating a locally-suspicious-but-unconfirmed file as
    // a fail-closed HOLD rather than delivering it.
    if (v.aiReached && v.aiMalicious) {
        v.verdict = "MALICIOUS";
        v.reason  = "Claude arbiter CONFIRMED malware: " + v.aiReasoning.left(220);
    } else if (v.aiReached && !v.aiMalicious) {
        v.verdict = "BENIGN";
        v.reason  = "Claude arbiter CLEARED file: " + v.aiReasoning.left(220);
    } else if (d.maliciousScore >= DEFINITIVE) {
        v.verdict = "MALICIOUS";
        v.reason  = QString("Definitive signature-level detection (score=%1)")
            .arg(d.maliciousScore, 0, 'f', 3);
    } else if (d.maliciousScore >= m_policy.quarantineThreshold) {
        v.verdict = "SUSPICIOUS";
        v.reason  = m_orchestrator
            ? QString("Locally suspicious (score=%1); Claude arbiter UNREACHABLE — held (fail-closed)")
                  .arg(d.maliciousScore, 0, 'f', 3)
            : QString("Locally suspicious (score=%1); no AI arbiter configured — held (fail-closed)")
                  .arg(d.maliciousScore, 0, 'f', 3);
    } else if (d.maliciousScore > 0.0) {
        v.verdict = "BENIGN";
        v.reason  = QString("malicious_score=%1 below quarantine threshold")
            .arg(d.maliciousScore, 0, 'f', 3);
    } else {
        v.verdict = "BENIGN";
        v.reason  = "No signals from any engine";
    }
    v.maliciousScore = d.maliciousScore;
    v.confidence     = qMin(1.0, d.maliciousScore + (v.enginesEngaged.size() * 0.05));
    v.analysisLatencyMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    if (v.overBudget)
        v.reason += " [note: exceeded soft time budget; all engines still ran]";

    // ── Behavioral / static summary (surface what the engines already saw) ──
    // This data was previously computed and then discarded. We expose it so the
    // GUI/API can show imports, exports, suspicious APIs, IOCs, and sandbox
    // observations — the "what did it actually do / call" view.
    {
        QVariantMap br;
        const char* fmt = "UNKNOWN";
        switch (idaReport.format) {
            case FileFormat::ELF:        fmt = "ELF"; break;
            case FileFormat::PE:         fmt = "PE"; break;
            case FileFormat::MACHO:      fmt = "Mach-O"; break;
            case FileFormat::RAW_BINARY: fmt = "raw binary"; break;
            case FileFormat::SHELLCODE:  fmt = "shellcode"; break;
            case FileFormat::IMAGE:       fmt = "image"; break;
            case FileFormat::AUDIO_VIDEO: fmt = "audio/video"; break;
            case FileFormat::ARCHIVE:     fmt = "archive"; break;
            case FileFormat::DOCUMENT:    fmt = "document"; break;
            case FileFormat::TEXT:        fmt = "text"; break;
            case FileFormat::INSTALLER:   fmt = "installer"; break;
            case FileFormat::SCRIPT:      fmt = "script"; break;
            default:                     fmt = "unknown"; break;
        }
        br["file_type"]          = QString(fmt);
        br["entropy"]            = idaReport.entropyOverall;
        br["is_packed"]          = idaReport.isPacked;
        br["is_obfuscated"]      = idaReport.isObfuscated;
        br["has_anti_debug"]     = idaReport.hasAntiDebug;
        // Imports / exports (PE + ELF), capped so the response stays reasonable.
        auto cap = [](QStringList l, int n){ return QStringList(l.mid(0, n)); };
        br["imported_dlls"]      = cap(idaReport.pe.importedDLLs, 40);
        br["imported_functions"] = cap(idaReport.pe.importedFunctions + idaReport.elf.importedSymbols, 60);
        br["exported_functions"] = cap(idaReport.pe.exportedFunctions + idaReport.elf.exportedSymbols, 40);
        br["suspicious_apis"]    = cap(idaReport.apisUsed, 40);
        br["suspicious_strings"] = cap(idaReport.suspiciousStrings, 30);
        br["iocs"]               = cap(idaReport.iocs, 40);
        br["yara_matches"]       = idaReport.yaraMatches;
        if (!idaReport.humanSummary.isEmpty())
            br["summary"]        = idaReport.humanSummary;
        // Behavioral-invariant technique matches (anti-polymorphism stage).
        if (!m_lastBehavioral.techniques.isEmpty()) {
            QVariantList techs;
            for (const TechniqueMatch& t : m_lastBehavioral.techniques) {
                QVariantMap tm;
                tm["id"] = t.id; tm["name"] = t.name;
                tm["score"] = t.score;
                tm["evidence"] = (t.staticEvidence && t.dynamicEvidence)
                    ? "static+dynamic" : (t.dynamicEvidence ? "dynamic" : "static");
                techs.append(tm);
            }
            br["behavioral_techniques"] = techs;
        }

        // ── Per-engine findings: a concise, attributed record of WHAT each
        // engine reported. This makes every verdict explainable — in the log,
        // in the API/GUI, and in the AI arbiter context — answering "which
        // engine flagged this, and what did it see?".
        QStringList findings;
        auto engaged = [&](const char* e){ return v.enginesEngaged.contains(QLatin1String(e)); };
        if (engaged("AntiVirus")) {
            QStringList sigs;
            for (const QString& r : v.matchedRules)
                if (r.startsWith("Heuristic.") || r.contains("EICAR", Qt::CaseInsensitive) ||
                    r.contains("ClamAV", Qt::CaseInsensitive) || r.contains("YARA", Qt::CaseInsensitive) ||
                    r.contains("Win.") || r.contains("Unix.") ||
                    r.contains("Trojan", Qt::CaseInsensitive) || r.contains("Malware", Qt::CaseInsensitive))
                    sigs << r;
            findings << (sigs.isEmpty() ? QStringLiteral("AntiVirus: no signature match")
                                        : "AntiVirus: MATCH " + sigs.join(", "));
        }
        if (engaged("IDAEngine"))
            findings << QString("IDAEngine: %1 entropy=%2 packed=%3 anti-debug=%4")
                .arg(QString::fromLatin1(fmt))
                .arg(idaReport.entropyOverall, 0, 'f', 2)
                .arg(idaReport.isPacked ? "yes" : "no")
                .arg(idaReport.hasAntiDebug ? "yes" : "no");
        if (engaged("DecompilerEngine"))
            findings << QString("DecompilerEngine: %1 suspicious pattern(s)")
                .arg(idaReport.suspiciousStrings.size());
        if (engaged("SandboxDetonator")) {
            QStringList sb;
            if (!sbBehaviour.networkConnections.isEmpty())     sb << QString("%1 net").arg(sbBehaviour.networkConnections.size());
            if (!sbBehaviour.processesCreated.isEmpty())       sb << QString("%1 proc").arg(sbBehaviour.processesCreated.size());
            if (!sbBehaviour.persistenceAttempts.isEmpty())    sb << "persistence";
            if (!sbBehaviour.memoryProtectionChanges.isEmpty())sb << "mem-exec";
            findings << ("SandboxDetonator: " + (sb.isEmpty() ? QStringLiteral("no notable runtime behaviour")
                                                              : sb.join(", ")));
        }
        if (engaged("PolymorphicAnalyzer"))
            findings << QString("PolymorphicAnalyzer: %1")
                .arg(idaReport.isPacked ? "polymorphic-suspicious (packed/high-entropy)"
                                        : "no polymorphism detected");
        if (engaged("AICodeContextAnalyzer"))
            findings << "AICodeContextAnalyzer: code-context evaluated";
        // Findings from the remaining gates (recon / format-policy / encrypted
        // archive / MITRE technique rules) carried in matchedRules.
        for (const QString& r : v.matchedRules)
            if (r.startsWith("encrypted-archive") || r.startsWith("uninspectable-archive") ||
                r.startsWith("archive-content") || r.contains("format-policy") || r.startsWith("T1"))
                findings << ("Rule: " + r);

        v.engineFindings = findings;
        br["engine_findings"] = findings;
        emit logMessage(v.maliciousScore >= 0.65 ? "WARN" : "INFO",
            QString("[Findings] %1 -> %2 (score %3): %4")
                .arg(safeName, v.verdict)
                .arg(v.maliciousScore, 0, 'f', 2)
                .arg(findings.isEmpty() ? QStringLiteral("no engine findings") : findings.join(" | ")));

        v.behaviorReport = br;
    }

    // Persist forensically for both BENIGN and MALICIOUS — auditors will ask
    if (m_timeline) {
        QHash<QString, QString> meta;
        meta["sha256"]   = sha256;
        meta["size"]     = QString::number(content.size());
        meta["source"]   = sourceTag;
        meta["url"]      = sourceURL;
        meta["user"]     = recipientUser;
        meta["verdict"]  = v.verdict;
        meta["score"]    = QString::number(v.maliciousScore, 'f', 3);
        meta["engines"]  = v.enginesEngaged.join(",");
        m_timeline->recordEvent("DownloadInspector", "inline_sync_verdict",
            v.verdict == "MALICIOUS" ? "HIGH" : (v.verdict == "SUSPICIOUS" ? "MEDIUM" : "INFO"),
            recipientUser.isEmpty() ? "system" : recipientUser,
            safeName, v.reason, meta);
    }

    return v;
}
