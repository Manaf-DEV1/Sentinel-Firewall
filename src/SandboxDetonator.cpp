#include "SandboxDetonator.h"
#include "IDAEngine.h"
#include "PolymorphicAnalyzer.h"
#include "AICodeContextAnalyzer.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QDirIterator>
#include <QProcess>
#include <QCryptographicHash>
#include <QMutexLocker>
#include <QUuid>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QStandardPaths>
#include <QSet>
#include <QThread>
#include <cstring>
#include <unistd.h>

// Embedded sinkhole for the SIMULATED-INTERNET detonation. Runs (as root, inside
// the sample's private network namespace) a fake DNS that resolves EVERY name to
// 127.0.0.1 and catch-all TCP listeners that log the first bytes (HTTP request
// line / Host, protocol preview). The malware thus "reaches the internet", which
// is entirely the sinkhole — so it reveals its C2 domains/URLs, and nothing
// leaves the box. Findings are appended to the log path given as argv[1].
static const char* kSinkholeScript = R"PYEOF(
import sys, socket, struct, threading, time
LOG = open(sys.argv[1], "a", buffering=1) if len(sys.argv) > 1 else sys.stdout
def log(s):
    try: LOG.write(s + "\n")
    except Exception: pass
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.bind(("0.0.0.0", 53))
    except Exception as e: log("DNS bind failed: %s" % e); return
    while True:
        try:
            data, addr = s.recvfrom(2048)
            qn = []; i = 12
            while i < len(data):
                l = data[i]
                if l == 0: i += 1; break
                qn.append(data[i+1:i+1+l].decode("latin1","replace")); i += l + 1
            name = ".".join(qn)
            if name: log("DNS query: %s" % name)
            q = data[12:i+4]
            resp = data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q
            resp += struct.pack(">HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
            s.sendto(resp, addr)
        except Exception: pass
def tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(("0.0.0.0", port)); s.listen(16)
    except Exception: return
    while True:
        try:
            c, addr = s.accept(); c.settimeout(2.0)
            try: first = c.recv(512)
            except Exception: first = b""
            prev = first.decode("latin1","replace").split("\r\n")[0][:200]
            log("TCP :%d <- %s : %s" % (port, addr[0], prev))
            try:
                if port in (80, 8080, 8000):
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except Exception: pass
            c.close()
        except Exception: pass
threading.Thread(target=dns, daemon=True).start()
for p in (80, 443, 8080, 8443, 8000, 21, 25, 6667, 1337, 4444):
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
while True: time.sleep(3600)
)PYEOF";

SandboxDetonator::SandboxDetonator(QObject* parent) : QObject(parent) {}
SandboxDetonator::~SandboxDetonator() { stop(); }

void SandboxDetonator::setIDAEngine(IDAEngine* ida) { m_ida = ida; }
void SandboxDetonator::setPolymorphicAnalyzer(PolymorphicAnalyzer* pa) { m_poly = pa; }
void SandboxDetonator::setAICodeContextAnalyzer(AICodeContextAnalyzer* ac) { m_aiCodeCtx = ac; }
void SandboxDetonator::setSandboxRoot(const QString& path) { m_sandboxRoot = path; }
void SandboxDetonator::setRuntimeTimeoutSec(int sec) { m_timeoutSec = sec; }

bool SandboxDetonator::probeBubblewrap()
{
    QProcess p;
    p.start("bwrap", {"--version"});
    p.waitForFinished(2000);
    return p.exitCode() == 0;
}

bool SandboxDetonator::probeStrace()
{
    QProcess p;
    p.start("strace", {"-V"});
    p.waitForFinished(2000);
    return p.exitCode() == 0;
}

bool SandboxDetonator::probeWine()
{
    QProcess p;
    p.start("wine", {"--version"});
    p.waitForFinished(4000);
    return p.exitCode() == 0;
}

bool SandboxDetonator::probeSimNet()
{
    // Needs bubblewrap + `ip` (netns) + python3, and root (netns creation).
    if (!m_bwrapOk) return false;
    { QProcess ip; ip.start("ip", {"-V"}); ip.waitForFinished(2500);
      if (ip.error() == QProcess::FailedToStart) return false; }
    { QProcess py; py.start("python3", {"--version"}); py.waitForFinished(2500);
      if (py.error() == QProcess::FailedToStart) return false; }
    return geteuid() == 0;
}

bool SandboxDetonator::isWindowsPE(const QString& filePath)
{
    QFile f(filePath);
    if (!f.open(QFile::ReadOnly)) return false;
    const QByteArray head = f.read(2);
    f.close();
    return head == "MZ";   // DOS/PE stub magic
}

void SandboxDetonator::probeContainerRuntime()
{
    // Prefer podman (rootless, daemonless) then docker. We only use the
    // container tier if the dedicated analysis IMAGE also exists locally —
    // otherwise a `docker run` would try to pull from the internet (slow, and
    // a network call we don't want on the analysis host).
    m_containerRuntime.clear();
    m_containerImageOk = false;
    for (const QString& rt : {QStringLiteral("podman"), QStringLiteral("docker")}) {
        QProcess p; p.start(rt, {"--version"}); p.waitForFinished(2500);
        if (p.exitCode() == 0) { m_containerRuntime = rt; break; }
    }
    if (m_containerRuntime.isEmpty()) return;
    QProcess img;
    img.start(m_containerRuntime, {"image", "inspect", m_sandboxImage});
    img.waitForFinished(4000);
    m_containerImageOk = (img.exitCode() == 0);
}

void SandboxDetonator::start()
{
    if (m_running) return;
    m_running = true;
    m_bwrapOk = probeBubblewrap();
    m_straceOk = probeStrace();
    m_wineOk  = probeWine();
    m_simNetEnabled = (qEnvironmentVariableIntValue("SENTINEL_SIM_NET") == 1);
    m_simNetOk = m_simNetEnabled ? probeSimNet() : false;
    probeContainerRuntime();
    QDir().mkpath(m_sandboxRoot);

    // Report the strongest tier we can actually use (auto-detect strongest).
    QString tier =
        (!m_containerRuntime.isEmpty() && m_containerImageOk) ? (m_containerRuntime + "+strace (container)") :
        (m_bwrapOk && m_straceOk)                             ? "bubblewrap+strace" :
        (m_straceOk)                                          ? "firejail/strace" :
                                                                "NONE";
    emit logMessage("INFO",
        QString("[SandboxDetonator] Started — strongest isolation: %1 (bwrap=%2 strace=%3 container=%4 image=%5) root=%6 timeout=%7s")
            .arg(tier)
            .arg(m_bwrapOk ? "yes" : "no")
            .arg(m_straceOk ? "yes" : "no")
            .arg(m_containerRuntime.isEmpty() ? "no" : m_containerRuntime)
            .arg(m_containerImageOk ? m_sandboxImage : "absent")
            .arg(m_sandboxRoot).arg(m_timeoutSec));
    if (!m_containerRuntime.isEmpty() && !m_containerImageOk) {
        emit logMessage("INFO", QString("[SandboxDetonator] %1 present but image '%2' not built — "
            "build it for the strongest tier: see HARDENING.md (a minimal image with strace). "
            "Falling back to bubblewrap.").arg(m_containerRuntime, m_sandboxImage));
    }
    if (!m_bwrapOk) {
        emit logMessage("WARN", "[SandboxDetonator] bubblewrap missing - install with: apt-get install bubblewrap");
    }
    if (!m_straceOk) {
        emit logMessage("WARN", "[SandboxDetonator] strace missing - install with: apt-get install strace");
    }
    emit logMessage(m_wineOk ? "INFO" : "WARN",
        m_wineOk ? "[SandboxDetonator] Wine present — Windows PE samples WILL be detonated under Wine "
                   "(behavioural analysis of .exe on Linux; partial — some malware detects/avoids Wine)."
                 : "[SandboxDetonator] Wine NOT installed — Windows .exe samples can't be detonated "
                   "(detection falls back to signatures + static heuristics). Install: apt-get install wine");
    if (m_simNetEnabled) {
        emit logMessage(m_simNetOk ? "INFO" : "WARN", m_simNetOk
            ? "[SimNet] SIMULATED-INTERNET detonation ENABLED (experimental) — samples run in a private "
              "netns with a built-in DNS+TCP sinkhole; they reveal C2 domains/URLs while NOTHING reaches "
              "the real internet. Falls back to no-net on any failure."
            : "[SimNet] SENTINEL_SIM_NET=1 set but tooling missing (need bubblewrap + ip + python3 + root) — "
              "using no-net detonation (connect-intent capture only).");
    }
}

void SandboxDetonator::stop() { m_running = false; }
bool SandboxDetonator::isRunning() const { return m_running; }

QString SandboxDetonator::sha256OfFile(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return QString();
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&f)) return QString();
    return hash.result().toHex();
}

QStringList SandboxDetonator::extractStrings(const QString& filePath) const
{
    QStringList out;
    QFile f(filePath);
    if (!f.open(QFile::ReadOnly)) return out;
    QByteArray data = f.read(8 * 1024 * 1024);
    f.close();
    QByteArray cur;
    for (int i = 0; i < data.size(); ++i) {
        unsigned char c = data[i];
        if (c >= 0x20 && c < 0x7F) {
            cur.append(c);
        } else {
            if (cur.size() >= 8) out.append(QString::fromLatin1(cur));
            cur.clear();
        }
    }
    if (cur.size() >= 8) out.append(QString::fromLatin1(cur));
    return out;
}

void SandboxDetonator::parseStraceLine(const QString& line, SandboxBehavior& b)
{
    b.rawStraceEvents.append(line.left(400));
    static QRegularExpression callRe(R"(^([a-z_0-9]+)\s*\()");
    auto m = callRe.match(line);
    if (m.hasMatch()) {
        QString sc = m.captured(1);
        if (!b.syscalls.contains(sc)) b.syscalls.append(sc);
    }
    QString lower = line.toLower();
    static QRegularExpression openRe(R"(open(?:at)?\([^,]*,\s*\"([^\"]+)\")");
    auto om = openRe.match(line);
    if (om.hasMatch() && (lower.contains("o_creat") || lower.contains("o_wronly") || lower.contains("o_rdwr"))) {
        QString fpath = om.captured(1);
        if (!b.filesCreated.contains(fpath)) b.filesCreated.append(fpath);
    }
    static QRegularExpression unlinkRe(R"(unlink(?:at)?\([^,]*,?\s*\"([^\"]+)\")");
    auto um = unlinkRe.match(line);
    if (um.hasMatch()) {
        QString fpath = um.captured(1);
        if (!b.filesDeleted.contains(fpath)) b.filesDeleted.append(fpath);
    }
    if (line.contains("execve(") && !line.contains("= -1")) {
        static QRegularExpression execRe(R"(execve\(\"([^\"]+)\")");
        auto em = execRe.match(line);
        if (em.hasMatch()) {
            QString prog = em.captured(1);
            // Only CHILD processes are behavioural signal. The sample's own
            // exec (and the sandbox wrapper: sh/strace/bwrap) must NOT count —
            // otherwise EVERY detonation, even of a benign data file, reports
            // "1 process created" and gets scored as suspicious (false positive).
            // Failed execs (= -1, e.g. a non-executable JPEG) are skipped above.
            const QString pl = prog.toLower();
            // Wine spins up its own infrastructure (wineserver/services.exe/etc.)
            // on every run — that is NOT the sample spawning children, so it must
            // not count, or a benign .exe under Wine looks malicious.
            const bool wineInfra =
                pl.contains("wineserver") || pl.contains("winedevice") ||
                pl.contains("services.exe") || pl.contains("plugplay") ||
                pl.contains("explorer.exe") || pl.contains("rpcss") ||
                pl.contains("wineboot") || pl.contains("start.exe") ||
                pl.contains("conhost") || pl.contains("svchost") ||
                pl.endsWith("/wine") || pl == "wine" || pl.contains("/wine/") ||
                pl.contains("winemenubuilder");
            const bool isSelfOrWrapper =
                prog.contains("sample.bin") ||
                prog.endsWith("/strace") || prog == "strace" ||
                prog.endsWith("/sh")     || prog == "sh"     ||
                prog.endsWith("/bwrap")  || prog.endsWith("/firejail") || wineInfra;
            if (!isSelfOrWrapper && !b.processesCreated.contains(prog))
                b.processesCreated.append(prog);
        }
    }
    if (line.contains("connect(")) {
        static QRegularExpression sinRe(R"(sin_addr=inet_addr\(\"([^\"]+)\"\).*sin_port=htons\((\d+)\))");
        auto sm = sinRe.match(line);
        if (sm.hasMatch()) {
            QString conn = QString("%1:%2").arg(sm.captured(1), sm.captured(2));
            if (!b.networkConnections.contains(conn)) b.networkConnections.append(conn);
        } else {
            b.networkConnections.append(line.left(120));
        }
    }
    if (line.contains("mprotect(") && lower.contains("prot_exec") && lower.contains("prot_write")) {
        b.memoryProtectionChanges.append(line.left(180));
    }
    if (lower.contains("/etc/cron") || lower.contains("/etc/systemd") ||
        lower.contains("/.bashrc") || lower.contains("/.profile") ||
        lower.contains("autostart") || lower.contains(".config/systemd")) {
        b.persistenceAttempts.append(line.left(180));
    }
}

QHash<QString, QString> SandboxDetonator::snapshotDir(const QString& path) const
{
    QHash<QString, QString> snap;
    if (!QFile::exists(path)) return snap;
    QDirIterator it(path, QDir::Files | QDir::Hidden | QDir::NoSymLinks, QDirIterator::Subdirectories);
    int count = 0;
    while (it.hasNext() && count < 5000) {
        QString f = it.next();
        QFileInfo fi(f);
        snap[f] = QString("%1:%2").arg(fi.size()).arg(fi.lastModified().toSecsSinceEpoch());
        count++;
    }
    return snap;
}

void SandboxDetonator::diffSnapshots(const QHash<QString, QString>& before,
                                      const QHash<QString, QString>& after,
                                      SandboxBehavior& b) const
{
    for (auto it = after.constBegin(); it != after.constEnd(); ++it) {
        if (!before.contains(it.key())) {
            if (!b.filesCreated.contains(it.key())) b.filesCreated.append(it.key());
        } else if (before.value(it.key()) != it.value()) {
            if (!b.filesModified.contains(it.key())) b.filesModified.append(it.key());
        }
    }
    for (auto it = before.constBegin(); it != before.constEnd(); ++it) {
        if (!after.contains(it.key())) {
            if (!b.filesDeleted.contains(it.key())) b.filesDeleted.append(it.key());
        }
    }
}

SandboxBehavior SandboxDetonator::runWithBubblewrapStrace(const QString& filePath, int timeoutSec)
{
    SandboxBehavior b;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    QString workDir = m_sandboxRoot + "/run-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    QDir().mkpath(workDir);
    QString sampleInside = workDir + "/sample.bin";
    QFile::copy(filePath, sampleInside);

    auto before = snapshotDir(workDir);

    QString straceLogPath = workDir + "/strace.log";
    // ISOLATION HARDENING:
    //  • NO host network. --unshare-all already unshares the net namespace; we
    //    deliberately do NOT add --share-net, so the sample lands in a namespace
    //    with loopback only. connect() to a C2 still gets traced (we capture the
    //    INTENT) but can't actually reach the internet from the analysis host.
    //  • --cap-drop ALL — the firewall runs as root, so drop every capability
    //    inside the sandbox.
    //  • --new-session detaches the controlling terminal (blocks TIOCSTI tricks).
    //  • ulimits cap CPU time, virtual memory (1GB) and file size (128MB) so a
    //    fork/alloc/disk bomb can't take down the host.
    // Windows PE? Detonate it under Wine so a .exe produces real behavioural
    // signals on Linux. Wine needs a writable HOME/WINEPREFIX + /tmp and more
    // time (its first run initialises the prefix). Best-effort: some malware
    // detects Wine or needs Windows components we don't ship — when it won't run,
    // detection falls back to signatures + static heuristics.
    const bool pe  = (m_wineOk && isWindowsPE(filePath));
    const int  eff = pe ? qMax(timeoutSec, 45) : timeoutSec;
    const QString runCmd = pe
        ? QString("export HOME=/work WINEPREFIX=/work/.wine WINEDEBUG=-all "
                  "WINEDLLOVERRIDES='mscoree,mshtml=' DISPLAY= TMPDIR=/tmp; "
                  "ulimit -v 1572864 -t %1 -f 262144 2>/dev/null; "
                  "exec strace -f -e trace=file,process,network,memory "
                  "-o /work/strace.log wine /work/sample.bin").arg(eff)
        : QString("ulimit -v 1048576 -t %1 -f 262144 2>/dev/null; "
                  "exec strace -f -e trace=file,process,network,memory "
                  "-o /work/strace.log /work/sample.bin").arg(eff + 2);

    QStringList args = {
        "--die-with-parent",
        "--unshare-all",
        "--cap-drop", "ALL",
        "--new-session",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/etc", "/etc",       // wine reads config here; sample is offline
        "--bind", workDir, "/work",
        "--chdir", "/work",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--",
        "sh", "-c", runCmd
    };

    QProcess p;
    p.start("bwrap", args);
    if (!p.waitForStarted(2000)) {
        b.crashed = true;
        QDir(workDir).removeRecursively();
        b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return b;
    }
    if (!p.waitForFinished(eff * 1000 + 5000)) {   // grace over the in-sandbox budget (Wine is slow)
        p.kill();
        p.waitForFinished(2000);
        b.timedOut = true;
    }
    b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    auto after = snapshotDir(workDir);
    diffSnapshots(before, after, b);

    QFile straceFile(straceLogPath);
    if (straceFile.open(QFile::ReadOnly | QFile::Text)) {
        int lines = 0;
        while (!straceFile.atEnd() && lines < 5000) {
            QString line = QString::fromUtf8(straceFile.readLine()).trimmed();
            parseStraceLine(line, b);
            lines++;
        }
        straceFile.close();
    }
    QDir(workDir).removeRecursively();
    return b;
}

SandboxBehavior SandboxDetonator::runWithSimNet(const QString& filePath, int timeoutSec)
{
    // EXPERIMENTAL contained simulated-internet detonation. On ANY setup failure
    // we return a behaviour whose .crashed flag is set with no captured data, and
    // the caller (detonate) falls back to the proven no-net path — so this can
    // never regress a working detonation.
    SandboxBehavior b;
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(10);
    const QString ns = "sentinel_sim_" + id;
    const QString workDir = m_sandboxRoot + "/sim-" + id;
    QDir().mkpath(workDir);
    QFile::copy(filePath, workDir + "/sample.bin");

    // Write the sinkhole + a resolv.conf the sample will see (DNS → the in-ns sink).
    { QFile sf(workDir + "/sinkhole.py");
      if (sf.open(QFile::WriteOnly)) { sf.write(kSinkholeScript); sf.close(); } }
    { QFile rf(workDir + "/resolv.conf");
      if (rf.open(QFile::WriteOnly)) { rf.write("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n"); rf.close(); } }

    auto teardown = [&](){
        QProcess del; del.start("ip", {"netns","del",ns}); del.waitForFinished(2000);
        QDir(workDir).removeRecursively();
    };
    auto fail = [&](const QString& why) -> SandboxBehavior {
        emit logMessage("WARN", "[SimNet] " + why + " — falling back to no-net detonation");
        teardown();
        b.crashed = true;   // caller sees crashed + empty → falls back
        b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return b;
    };

    // 1. Private network namespace whose ONLY interface is loopback (no route out).
    { QProcess pre; pre.start("ip", {"netns","del",ns}); pre.waitForFinished(2000); }   // idempotent
    { QProcess add; add.start("ip", {"netns","add",ns}); add.waitForFinished(3000);
      if (add.exitCode() != 0) return fail("could not create network namespace"); }
    { QProcess up; up.start("ip", {"netns","exec",ns,"ip","link","set","lo","up"}); up.waitForFinished(2000); }

    // 2. Start the sinkhole INSIDE the namespace (root, full caps → binds 53/80/443).
    QProcess sink;
    sink.start("ip", {"netns","exec",ns,"python3", workDir + "/sinkhole.py", workDir + "/simnet.log"});
    if (!sink.waitForStarted(2500)) return fail("sinkhole failed to start");
    QThread::msleep(400);   // let it bind its sockets

    // 3. Run the SAMPLE in the SAME namespace via bubblewrap — unshare everything
    //    EXCEPT net (so it shares the sinkhole's loopback), drop all caps, rlimits.
    const bool pe  = (m_wineOk && isWindowsPE(filePath));
    const int  eff = pe ? qMax(timeoutSec, 45) : timeoutSec;
    const QString runCmd = pe
        ? QString("export HOME=/work WINEPREFIX=/work/.wine WINEDEBUG=-all "
                  "WINEDLLOVERRIDES='mscoree,mshtml=' DISPLAY= TMPDIR=/tmp; "
                  "ulimit -v 1572864 -t %1 -f 262144 2>/dev/null; "
                  "exec strace -f -e trace=file,process,network,memory -o /work/strace.log wine /work/sample.bin").arg(eff)
        : QString("ulimit -v 1048576 -t %1 -f 262144 2>/dev/null; "
                  "exec strace -f -e trace=file,process,network,memory -o /work/strace.log /work/sample.bin").arg(eff + 2);

    const QStringList args = {
        "netns","exec",ns,
        "bwrap",
        "--die-with-parent",
        "--unshare-user","--unshare-pid","--unshare-ipc","--unshare-uts","--unshare-cgroup",
        "--cap-drop","ALL",
        "--new-session",
        "--proc","/proc",
        "--dev","/dev",
        "--tmpfs","/tmp",
        "--ro-bind","/usr","/usr",
        "--ro-bind-try","/lib","/lib",
        "--ro-bind-try","/lib64","/lib64",
        "--ro-bind-try","/bin","/bin",
        "--ro-bind-try","/etc","/etc",
        "--ro-bind", workDir + "/resolv.conf", "/etc/resolv.conf",   // DNS → in-ns sinkhole
        "--bind", workDir, "/work",
        "--chdir","/work",
        "--setenv","PATH","/usr/bin:/bin",
        "--",
        "sh","-c",runCmd
    };

    QProcess p;
    p.start("ip", args);   // ip netns exec <ns> bwrap ...
    if (!p.waitForStarted(2500)) {
        sink.kill(); sink.waitForFinished(1000);
        return fail("bwrap failed to start in namespace");
    }
    if (!p.waitForFinished(eff * 1000 + 5000)) { p.kill(); p.waitForFinished(2000); b.timedOut = true; }
    b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;

    sink.terminate();
    if (!sink.waitForFinished(1500)) { sink.kill(); sink.waitForFinished(1000); }

    // 4. Parse strace (file/proc/net syscalls) + the sinkhole log (the L7 win:
    //    resolved C2 domains + HTTP hosts/URLs the malware actually tried to use).
    QFile straceFile(workDir + "/strace.log");
    if (straceFile.open(QFile::ReadOnly | QFile::Text)) {
        int lines = 0;
        while (!straceFile.atEnd() && lines < 5000) {
            parseStraceLine(QString::fromUtf8(straceFile.readLine()).trimmed(), b);
            lines++;
        }
        straceFile.close();
    }
    QFile simLog(workDir + "/simnet.log");
    if (simLog.open(QFile::ReadOnly | QFile::Text)) {
        int n = 0;
        while (!simLog.atEnd() && n < 500) {
            const QString line = QString::fromUtf8(simLog.readLine()).trimmed();
            if (!line.isEmpty()) {
                const QString tagged = "[sim] " + line;
                if (!b.networkConnections.contains(tagged)) b.networkConnections.append(tagged);
            }
            n++;
        }
        simLog.close();
    }

    teardown();
    return b;
}

SandboxBehavior SandboxDetonator::runWithFirejailStrace(const QString& filePath, int timeoutSec)
{
    SandboxBehavior b;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    QString workDir = m_sandboxRoot + "/run-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    QDir().mkpath(workDir);
    QString sampleInside = workDir + "/sample.bin";
    QFile::copy(filePath, sampleInside);
    QFile::setPermissions(sampleInside,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
        QFile::ReadGroup | QFile::ExeGroup |
        QFile::ReadOther | QFile::ExeOther);
    QString straceLogPath = workDir + "/strace.log";
    QStringList args = {
        "--quiet",
        "--noprofile",
        "--private=" + workDir,
        "--net=none",
        "--no-sound",
        "--shell=none",
        "--seccomp",
        "strace", "-f", "-e", "trace=file,process,network,memory",
        "-o", straceLogPath,
        "./sample.bin"
    };
    QProcess p;
    p.setWorkingDirectory(workDir);
    p.start("firejail", args);
    if (!p.waitForStarted(2000)) {
        b.crashed = true;
        QDir(workDir).removeRecursively();
        b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return b;
    }
    if (!p.waitForFinished(timeoutSec * 1000)) {
        p.kill();
        p.waitForFinished(2000);
        b.timedOut = true;
    }
    b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    QFile straceFile(straceLogPath);
    if (straceFile.open(QFile::ReadOnly | QFile::Text)) {
        int lines = 0;
        while (!straceFile.atEnd() && lines < 5000) {
            QString line = QString::fromUtf8(straceFile.readLine()).trimmed();
            parseStraceLine(line, b);
            lines++;
        }
        straceFile.close();
    }
    QDir(workDir).removeRecursively();
    return b;
}

SandboxBehavior SandboxDetonator::runStraceOnly(const QString& filePath, int timeoutSec)
{
    SandboxBehavior b;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    QString workDir = m_sandboxRoot + "/run-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    QDir().mkpath(workDir);
    QString sampleInside = workDir + "/sample.bin";
    QFile::copy(filePath, sampleInside);
    QFile::setPermissions(sampleInside,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    QString straceLogPath = workDir + "/strace.log";

    QProcess p;
    p.setWorkingDirectory(workDir);
    p.start("strace", {"-f", "-e", "trace=file,process,network,memory",
                       "-o", straceLogPath, sampleInside});
    if (!p.waitForFinished(timeoutSec * 1000)) {
        p.kill();
        p.waitForFinished(2000);
        b.timedOut = true;
    }
    b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    QFile straceFile(straceLogPath);
    if (straceFile.open(QFile::ReadOnly | QFile::Text)) {
        int lines = 0;
        while (!straceFile.atEnd() && lines < 5000) {
            QString line = QString::fromUtf8(straceFile.readLine()).trimmed();
            parseStraceLine(line, b);
            lines++;
        }
        straceFile.close();
    }
    QDir(workDir).removeRecursively();
    return b;
}

SandboxBehavior SandboxDetonator::runWithContainer(const QString& filePath, int timeoutSec)
{
    // Strongest tier: a throwaway container with NO network, all caps dropped
    // except SYS_PTRACE (strace needs it), an immutable rootfs, memory/PID caps,
    // and a CPU-time bound via `timeout`. Requires m_sandboxImage (which must
    // contain strace) — guarded by probeContainerRuntime().
    SandboxBehavior b;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    QString workDir = m_sandboxRoot + "/run-" + QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    QDir().mkpath(workDir);
    QFile::copy(filePath, workDir + "/sample.bin");
    QFile::setPermissions(workDir + "/sample.bin",
        QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
        QFile::ReadGroup | QFile::ExeGroup | QFile::ReadOther | QFile::ExeOther);

    auto before = snapshotDir(workDir);
    const int hard = timeoutSec + 4;
    QStringList args = {
        "run", "--rm",
        "--network", "none",
        "--cap-drop", "ALL",
        "--cap-add", "SYS_PTRACE",
        "--security-opt", "no-new-privileges",
        "--memory", "1g",
        "--pids-limit", "256",
        "--read-only",
        "--tmpfs", "/tmp:exec,size=256m",
        "-v", workDir + ":/work:rw",
        m_sandboxImage,
        "sh", "-c",
        QString("chmod +x /work/sample.bin 2>/dev/null; "
                "timeout %1 strace -f -e trace=file,process,network,memory "
                "-o /work/strace.log /work/sample.bin; true").arg(timeoutSec)
    };

    QProcess p;
    p.start(m_containerRuntime, args);
    if (!p.waitForStarted(5000)) {
        b.crashed = true;
        QDir(workDir).removeRecursively();
        b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return b;
    }
    if (!p.waitForFinished(hard * 1000)) {
        p.kill(); p.waitForFinished(3000);
        b.timedOut = true;   // --rm + the in-container `timeout` reap the container
    }
    b.runtimeMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    auto after = snapshotDir(workDir);
    diffSnapshots(before, after, b);
    QFile straceFile(workDir + "/strace.log");
    if (straceFile.open(QFile::ReadOnly | QFile::Text)) {
        int lines = 0;
        while (!straceFile.atEnd() && lines < 5000) {
            parseStraceLine(QString::fromUtf8(straceFile.readLine()).trimmed(), b);
            lines++;
        }
        straceFile.close();
    }
    QDir(workDir).removeRecursively();
    return b;
}

DetonationResult SandboxDetonator::detonate(const QString& filePath)
{
    return detonateInternal(filePath, 0);
}

DetonationResult SandboxDetonator::detonateInternal(const QString& filePath, int depth)
{
    DetonationResult r;
    r.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    r.filePath = filePath;
    r.detonatedAt = QDateTime::currentDateTimeUtc();
    r.bubblewrapAvailable = m_bwrapOk;
    r.straceAvailable = m_straceOk;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    if (!QFile::exists(filePath)) {
        r.verdict = "ERROR_FILE_NOT_FOUND";
        return r;
    }
    r.sha256 = sha256OfFile(filePath);
    r.stringsExtracted = extractStrings(filePath);

    // Archive? Auto-extract and detonate EACH entry under its own per-format
    // policy. This catches malware hidden in a zip/tar (and "photos/videos" that
    // are actually archives). Depth-limited so a zip-in-zip bomb can't recurse
    // forever.
    if (depth < 3 && isArchive(filePath)) {
        return detonateArchive(filePath, depth);
    }

    // EXPERIMENTAL: contained simulated-internet path (opt-in, SENTINEL_SIM_NET=1).
    // Tried first when enabled; on any setup failure it returns crashed+empty and
    // we fall through to the proven no-net bubblewrap path, so it can't regress.
    bool simHandled = false;
    if (m_simNetEnabled && m_simNetOk && m_bwrapOk && m_straceOk) {
        SandboxBehavior sb = runWithSimNet(filePath, m_timeoutSec);
        const bool ran = !sb.syscalls.isEmpty() || !sb.networkConnections.isEmpty() ||
                         !sb.filesCreated.isEmpty() || !sb.processesCreated.isEmpty();
        if (ran) {
            r.behavior = sb;
            r.ranInsideSandbox = true;
            r.isolationTier = "bubblewrap+simnet (contained fake internet)";
            simHandled = true;
        }
        // else: sim-net produced nothing usable (or setup failed) → fall through.
    }

    // Auto-detect strongest isolation: container → bubblewrap → firejail →
    // strace-only → none. Each tier (except the last) runs WITHOUT host network.
    if (simHandled) {
        // already detonated under sim-net above
    } else if (!m_containerRuntime.isEmpty() && m_containerImageOk) {
        r.behavior = runWithContainer(filePath, m_timeoutSec);
        r.ranInsideSandbox = true;
        r.isolationTier = m_containerRuntime + " (container, no-net)";
    } else if (m_bwrapOk && m_straceOk) {
        r.behavior = runWithBubblewrapStrace(filePath, m_timeoutSec);
        r.ranInsideSandbox = true;
        r.isolationTier = "bubblewrap (no-net)";
    } else {
        QProcess fj;
        fj.start("firejail", {"--version"});
        fj.waitForFinished(2000);
        if (fj.exitCode() == 0 && m_straceOk) {
            r.behavior = runWithFirejailStrace(filePath, m_timeoutSec);
            r.ranInsideSandbox = true;
            r.isolationTier = "firejail (no-net)";
        } else if (m_straceOk) {
            r.behavior = runStraceOnly(filePath, m_timeoutSec);
            r.ranInsideSandbox = false;
            r.isolationTier = "strace-only (UNSANDBOXED host — install bubblewrap)";
        } else {
            r.verdict = "NO_SANDBOX_AVAILABLE";
            r.behavior.crashed = true;
            r.isolationTier = "none";
        }
    }

    int suspicionScore = 0;
    if (!r.behavior.persistenceAttempts.isEmpty()) suspicionScore += 30;
    if (!r.behavior.memoryProtectionChanges.isEmpty()) suspicionScore += 20;
    if (r.behavior.processesCreated.size() > 3) suspicionScore += 20;
    if (r.behavior.networkConnections.size() > 1) suspicionScore += 15;
    if (r.behavior.filesDeleted.size() > 5) suspicionScore += 15;

    // Per-file-type behaviour policy (the false-positive guard). Judges the
    // observed behaviour against what THIS file class is allowed to do — a photo
    // opening a socket is malicious; an installer .exe doing the same is normal.
    // Appends r.policyViolations, may bump the score, and can set a MALICIOUS
    // verdict on a clear violation.
    evaluateFormatPolicy(r, suspicionScore);

    if (r.verdict.isEmpty()) {
        if (suspicionScore >= 50) r.verdict = "SUSPICIOUS";
        else if (suspicionScore >= 25) r.verdict = "MONITOR";
        else r.verdict = "BENIGN";
    }

    // FAIL-CLOSED: a detonation that timed out or crashed produced an INCOMPLETE
    // trace. Evasive malware commonly stalls (sleep / busy-loop / anti-analysis)
    // or detects the sandbox and refuses to run — an empty behaviour set must NOT
    // resolve to BENIGN. Floor such samples at SUSPICIOUS (unproven).
    if ((r.behavior.timedOut || r.behavior.crashed) && r.verdict != "MALICIOUS") {
        if (r.verdict == "BENIGN" || r.verdict == "MONITOR") r.verdict = "SUSPICIOUS";
        r.policyViolations.append(r.behavior.timedOut
            ? "detonation timed out — behaviour unproven (possible sandbox evasion)"
            : "detonation crashed — behaviour unproven");
    }

    if (m_ida) {
        AnalysisReport ar = m_ida->analyzeFile(filePath, 5000);
        if (m_aiCodeCtx) {
            AICodeContextVerdict ctx = m_aiCodeCtx->analyzeReport(ar);
            if (ctx.isLikelyAIUsingMalware) {
                r.verdict = "AI-USING-MALWARE";
            } else if (ctx.isLikelyLegitimateAI && !r.verdict.startsWith("MALICIOUS")) {
                r.verdict = "LEGITIMATE-AI";
            }
        }
        if (m_poly) {
            PolymorphicVerdict v = m_poly->analyze(ar, &r.behavior);
            if (v.isMalicious) r.verdict = "MALICIOUS:" + v.family;
        }
    }
    r.elapsedMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    {
        QMutexLocker lk(&m_mutex);
        m_results.append(r);
        while (m_results.size() > 200) m_results.removeFirst();
        m_total++;
        if (r.verdict.startsWith("MALICIOUS") || r.verdict == "SUSPICIOUS") m_malicious++;
    }
    emit detonationComplete(r);
    emit logMessage(r.verdict.startsWith("MALICIOUS") || r.verdict == "SUSPICIOUS" ? "CRIT" : "INFO",
        QString("[Sandbox] sha256=%1 verdict=%2 tier=%3 syscalls=%4 procs=%5 net=%6 elapsed=%7ms")
            .arg(r.sha256.left(16), r.verdict, r.isolationTier)
            .arg(r.behavior.syscalls.size())
            .arg(r.behavior.processesCreated.size())
            .arg(r.behavior.networkConnections.size())
            .arg(r.elapsedMs));
    return r;
}

// ── Phase 2: per-format behaviour policy + archive recursion ─────────────────

SandboxDetonator::SampleClass SandboxDetonator::classifySample(const QString& path) const
{
    const QString ext = QFileInfo(path).suffix().toLower();
    // Office docs are ZIP-based; classify by extension before magic so they are
    // judged as documents (they're still extracted for embedded-macro analysis).
    static const QSet<QString> docExt = {"pdf","doc","docx","xls","xlsx","ppt","pptx","rtf","odt","ods","odp"};
    if (docExt.contains(ext)) return SampleClass::Document;
    static const QSet<QString> imgExt = {"jpg","jpeg","png","gif","bmp","webp","tiff","tif","heic","ico","svg"};
    if (imgExt.contains(ext)) return SampleClass::Image;
    static const QSet<QString> avExt = {"mp4","mkv","webm","mov","avi","mp3","wav","flac","ogg","m4a","m4v","wmv","flv"};
    if (avExt.contains(ext)) return SampleClass::AudioVideo;
    static const QSet<QString> scrExt = {"sh","bash","py","pl","rb","js","ps1","psm1","vbs","bat","cmd","php","lua"};
    if (scrExt.contains(ext)) return SampleClass::Script;

    QFile f(path);
    if (f.open(QFile::ReadOnly)) {
        const QByteArray h = f.read(16);
        f.close();
        auto starts = [&](const char* m, int n){ return h.size() >= n && memcmp(h.constData(), m, n) == 0; };
        if (starts("MZ",2) || starts("\x7f""ELF",4) ||
            starts("\xCF\xFA\xED\xFE",4) || starts("\xFE\xED\xFA\xCE",4)) return SampleClass::Executable;
        if (starts("#!",2)) return SampleClass::Script;
        if (starts("\xFF\xD8\xFF",3) || starts("\x89PNG",4) || starts("GIF8",4) ||
            starts("BM",2) || starts("II*\x00",4) || starts("MM\x00*",4)) return SampleClass::Image;
        if (starts("RIFF",4)) return SampleClass::AudioVideo;               // wav/avi/webp
        if (h.size() >= 12 && memcmp(h.constData()+4, "ftyp", 4) == 0) return SampleClass::AudioVideo; // mp4/mov
        if (starts("\x1A\x45\xDF\xA3",4)) return SampleClass::AudioVideo;   // matroska/webm
        if (starts("OggS",4) || starts("fLaC",4) || starts("ID3",3)) return SampleClass::AudioVideo;
        if (starts("%PDF",4) || starts("\xD0\xCF\x11\xE0",4)) return SampleClass::Document;
    }
    if (isArchive(path)) return SampleClass::Archive;
    return SampleClass::Other;
}

QString SandboxDetonator::sampleClassName(SampleClass c)
{
    switch (c) {
        case SampleClass::Executable: return "executable";
        case SampleClass::Image:      return "image";
        case SampleClass::AudioVideo: return "audio-video";
        case SampleClass::Document:   return "document";
        case SampleClass::Archive:    return "archive";
        case SampleClass::Script:     return "script";
        default:                      return "other";
    }
}

bool SandboxDetonator::isArchive(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return false;
    const QByteArray h = f.read(264);   // enough for tar's ustar magic at offset 257
    f.close();
    auto starts = [&](const char* m, int n){ return h.size() >= n && memcmp(h.constData(), m, n) == 0; };
    if (starts("PK\x03\x04",4) || starts("PK\x05\x06",4)) return true;   // zip (+ empty)
    if (starts("Rar!",4)) return true;                                   // rar
    if (starts("7z\xBC\xAF\x27\x1C",6)) return true;                     // 7z
    if (starts("\x1F\x8B",2)) return true;                               // gzip
    if (starts("BZh",3)) return true;                                    // bzip2
    if (starts("\xFD""7zXZ\x00",6)) return true;                         // xz
    if (starts("\x28\xB5\x2F\xFD",4)) return true;                       // zstd
    if (starts("!<arch>\n",8)) return true;                             // ar / .deb
    if (starts("MSCF",4)) return true;                                   // Windows Cabinet (.cab installer)
    if (h.size() >= 262 && memcmp(h.constData()+257, "ustar", 5) == 0) return true; // tar
    return false;
}

QStringList SandboxDetonator::extractArchive(const QString& path, const QString& destDir,
                                             int maxEntries, qint64 maxBytes) const
{
    QDir().mkpath(destDir);
    const QString ext = QFileInfo(path).suffix().toLower();

    // 7z handles zip/7z/rar/gz/xz/bz2/tar/deb; fall back to format-specific tools.
    // NOTE: extraction runs on the host (extraction ≠ execution). Modern 7z/unzip/
    // tar reject absolute and ../ paths (zip-slip); we additionally confine the
    // RETURNED set to destDir below, and cap entry count + total size (zip-bomb).
    bool have7z = false;
    { QProcess t; t.start("7z", {"i"}); t.waitForFinished(1500);
      have7z = (t.error() != QProcess::FailedToStart); }

    // ZIP-BOMB GUARD (pre-flight): the post-extraction maxBytes check below runs
    // only AFTER the bytes already hit the host disk — a 1KB nested-deflate bomb
    // fills the filesystem first. Refuse here if the DECLARED uncompressed size
    // exceeds the cap. 7z -slt lists per-entry sizes for ~every supported format.
    if (have7z) {
        QProcess lp; lp.start("7z", {"l", "-slt", path});
        if (lp.waitForFinished(15000)) {
            const QString listing = QString::fromUtf8(lp.readAllStandardOutput());
            qint64 declared = 0;
            static const QRegularExpression reSz("^Size = (\\d+)",
                                                 QRegularExpression::MultilineOption);
            auto mit = reSz.globalMatch(listing);
            while (mit.hasNext()) declared += mit.next().captured(1).toLongLong();
            if (declared > maxBytes) return {};   // declared zip-bomb — refuse to extract
        }
    }

    QProcess p;
    if (have7z) {
        p.start("7z", {"x", "-y", "-bd", "-o" + destDir, path});
    } else if (ext == "zip" || ext == "jar" || ext == "apk") {
        p.start("unzip", {"-o", "-qq", path, "-d", destDir});
    } else {
        p.start("tar", {"xf", path, "-C", destDir});   // tar auto-detects gz/xz/bz2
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
        if (canonRoot.isEmpty() || !canon.startsWith(canonRoot)) continue;  // traversal guard
        total += QFileInfo(entry).size();
        if (total > maxBytes) break;                                        // zip-bomb guard
        out << entry;
        if (out.size() >= maxEntries) break;
    }
    return out;
}

int SandboxDetonator::severityRank(const QString& verdict)
{
    if (verdict.startsWith("MALICIOUS") || verdict == "AI-USING-MALWARE") return 4;
    if (verdict == "SUSPICIOUS") return 3;
    if (verdict == "MONITOR")    return 2;
    if (verdict == "BENIGN" || verdict == "LEGITIMATE-AI") return 1;
    return 0;
}

void SandboxDetonator::evaluateFormatPolicy(DetonationResult& r, int& suspicionScore) const
{
    const SampleClass c = classifySample(r.filePath);
    r.sampleClass = sampleClassName(c);
    const SandboxBehavior& b = r.behavior;

    const bool didNetwork = !b.networkConnections.isEmpty();
    const bool didSpawn   = !b.processesCreated.isEmpty();   // already filtered of self/wrapper/wine infra
    const bool didPersist = !b.persistenceAttempts.isEmpty();

    auto flag = [&](const QString& why, int weight){ r.policyViolations << why; suspicionScore += weight; };

    switch (c) {
        case SampleClass::Image:
        case SampleClass::AudioVideo:
            // Media has NO legitimate reason to talk to the network or run code.
            if (didNetwork) flag(r.sampleClass + " attempted a network connection — no benign reason", 60);
            if (didSpawn)   flag(r.sampleClass + " spawned a process", 60);
            if (didPersist) flag(r.sampleClass + " attempted persistence", 40);
            break;
        case SampleClass::Document:
            // A document opening a shell or the network = macro/exploit payload.
            if (didSpawn)   flag("document spawned a process/shell (macro/exploit behaviour)", 55);
            if (didNetwork) flag("document attempted a network connection", 45);
            if (didPersist) flag("document attempted persistence", 40);
            break;
        case SampleClass::Script:
            if (didPersist) flag("script attempted persistence", 20);
            break;
        default:
            // Executables/installers/updaters legitimately use the network and
            // write files, so network/spawn alone is NOT a violation — genuine
            // malice (injection/hollowing/persistence) is scored elsewhere.
            break;
    }

    if (!r.policyViolations.isEmpty() && !r.verdict.startsWith("MALICIOUS"))
        r.verdict = "MALICIOUS:format-policy-violation";
}

DetonationResult SandboxDetonator::detonateArchive(const QString& filePath, int depth)
{
    DetonationResult agg;
    agg.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    agg.filePath = filePath;
    agg.detonatedAt = QDateTime::currentDateTimeUtc();
    agg.sha256 = sha256OfFile(filePath);
    agg.sampleClass = "archive";
    agg.isolationTier = "archive";
    agg.verdict = "BENIGN";
    const qint64 startMs = QDateTime::currentMSecsSinceEpoch();

    const QString workDir = m_sandboxRoot + "/arc-" +
        QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    const QStringList entries = extractArchive(filePath, workDir, 50, 200LL * 1024 * 1024);

    if (entries.isEmpty()) {
        // Encrypted / corrupt / unsupported — can't inspect contents. The caller's
        // policy (e.g. DownloadInspector's encrypted-archive hold) decides.
        agg.verdict = "ARCHIVE_UNREADABLE";
        emit logMessage("WARN", QString("[Sandbox] archive could not be extracted: %1")
            .arg(QFileInfo(filePath).fileName()));
        QDir(workDir).removeRecursively();
        agg.elapsedMs = QDateTime::currentMSecsSinceEpoch() - startMs;
        return agg;
    }

    int worst = 1;
    QString worstChild;
    for (const QString& entry : entries) {
        DetonationResult er = detonateInternal(entry, depth + 1);   // recurse per entry
        const int rank = severityRank(er.verdict);
        agg.behavior.processesCreated  += er.behavior.processesCreated;
        agg.behavior.networkConnections += er.behavior.networkConnections;
        for (const QString& v : er.policyViolations)
            agg.policyViolations << (QFileInfo(entry).fileName() + ": " + v);
        if (rank > worst) { worst = rank; worstChild = QFileInfo(entry).fileName() + " → " + er.verdict; }
    }
    if      (worst >= 3) agg.verdict = QString("MALICIOUS:archive-content (%1)").arg(worstChild);
    else if (worst == 2) agg.verdict = "MONITOR";
    else                 agg.verdict = "BENIGN";

    QDir(workDir).removeRecursively();
    agg.ranInsideSandbox = true;
    agg.elapsedMs = QDateTime::currentMSecsSinceEpoch() - startMs;
    {
        QMutexLocker lk(&m_mutex);
        m_results.append(agg);
        while (m_results.size() > 200) m_results.removeFirst();
        m_total++;
        if (agg.verdict.startsWith("MALICIOUS")) m_malicious++;
    }
    emit detonationComplete(agg);
    emit logMessage(agg.verdict.startsWith("MALICIOUS") ? "CRIT" : "INFO",
        QString("[Sandbox] archive=%1 entries=%2 verdict=%3 elapsed=%4ms")
            .arg(QFileInfo(filePath).fileName())
            .arg(entries.size()).arg(agg.verdict).arg(agg.elapsedMs));
    return agg;
}

QList<DetonationResult> SandboxDetonator::recentResults(int limit) const
{
    QMutexLocker lk(&m_mutex);
    if (m_results.size() <= limit) return m_results;
    return m_results.mid(m_results.size() - limit);
}

QVariantMap SandboxDetonator::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["total_detonations"] = (qulonglong)m_total;
    m["malicious_found"]   = (qulonglong)m_malicious;
    m["bubblewrap_ok"]     = m_bwrapOk;
    m["strace_ok"]         = m_straceOk;
    m["wine_ok"]           = m_wineOk;   // can detonate Windows PEs
    m["sandbox_root"]      = m_sandboxRoot;
    m["timeout_sec"]       = m_timeoutSec;
    m["net_mode"]          = (m_netMode == SandboxNetMode::None ? "none"
                            : m_netMode == SandboxNetMode::Simulated ? "simulated"
                            : "real-gated");
    m["sim_net_enabled"]   = m_simNetEnabled;   // SENTINEL_SIM_NET=1
    m["sim_net_ok"]        = m_simNetOk;         // tooling present for the sinkhole sim-net
    return m;
}
