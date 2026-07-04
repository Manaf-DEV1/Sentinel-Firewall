#include "IDAEngine.h"
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QProcess>
#include <QCryptographicHash>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QUuid>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QtMath>
#include <QtEndian>
#include <cstdint>
#include <cstring>

#ifdef HAS_CAPSTONE
#include <capstone/capstone.h>
#endif

#ifdef HAS_UNICORN
#include <unicorn/unicorn.h>
#endif

IDAEngine::IDAEngine(QObject* parent) : QObject(parent)
{
    m_capstoneOk = loadCapstone();
    m_unicornOk = loadUnicorn();
    QProcess p;
    p.start("python3", {"-c", "import lief"});
    p.waitForFinished(2000);
    m_liefOk = (p.exitCode() == 0);
    emit logMessage("INFO", QString("[IDAEngine] capstone=%1 unicorn=%2 lief=%3")
        .arg(m_capstoneOk ? "yes" : "no")
        .arg(m_unicornOk  ? "yes" : "no")
        .arg(m_liefOk     ? "yes" : "no"));
}

IDAEngine::~IDAEngine() {}

bool IDAEngine::loadCapstone()
{
#ifdef HAS_CAPSTONE
    csh h;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_close(&h);
    return true;
#else
    return false;
#endif
}

bool IDAEngine::loadUnicorn()
{
#ifdef HAS_UNICORN
    uc_engine* uc = nullptr;
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
    if (err != UC_ERR_OK) return false;
    uc_close(uc);
    return true;
#else
    return false;
#endif
}

bool IDAEngine::isCapstoneAvailable() const { return m_capstoneOk; }
bool IDAEngine::isUnicornAvailable() const { return m_unicornOk; }
bool IDAEngine::isLIEFAvailable() const { return m_liefOk; }

QString IDAEngine::sha256Of(const QByteArray& data) const
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
}

QString IDAEngine::md5Of(const QByteArray& data) const
{
    return QCryptographicHash::hash(data, QCryptographicHash::Md5).toHex();
}

double IDAEngine::entropyOf(const QByteArray& data) const
{
    if (data.isEmpty()) return 0.0;
    quint64 freq[256] = {0};
    for (unsigned char c : data) freq[c]++;
    double ent = 0.0;
    double n = data.size();
    for (int i = 0; i < 256; ++i) {
        if (freq[i] == 0) continue;
        double p = freq[i] / n;
        ent -= p * std::log2(p);
    }
    return ent;
}

FileFormat IDAEngine::detectFormat(const QByteArray& head) const
{
    if (head.size() < 4) return FileFormat::UNKNOWN;

    // ── Executable formats (code-bearing; entropy/packing heuristics apply) ──
    if (head.startsWith("MZ")) return FileFormat::PE;
    if (head.startsWith("\x7f""ELF")) return FileFormat::ELF;
    {
        unsigned char b0 = head[0], b1 = head[1], b2 = head[2], b3 = head[3];
        if (b0 == 0xCF && b1 == 0xFA && b2 == 0xED && b3 == 0xFE) return FileFormat::MACHO;
        if (b0 == 0xCE && b1 == 0xFA && b2 == 0xED && b3 == 0xFE) return FileFormat::MACHO;
        if (b0 == 0xFE && b1 == 0xED && b2 == 0xFA && b3 == 0xCF) return FileFormat::MACHO;
        if (b0 == 0xFE && b1 == 0xED && b2 == 0xFA && b3 == 0xCE) return FileFormat::MACHO;
    }

    // ── Non-executable container/data formats (high entropy is EXPECTED; these
    //    must NOT be scored as packed malware). Identified by magic bytes so a
    //    renamed extension can't fool us. ──
    if (head.startsWith("%PDF"))                        return FileFormat::DOCUMENT;
    if (head.startsWith("{\\rtf"))                      return FileFormat::DOCUMENT;
    if (head.startsWith("\xD0\xCF\x11\xE0"))            return FileFormat::DOCUMENT; // legacy OLE doc/xls/ppt
    if (head.startsWith("!<arch>\n"))                   return FileFormat::ARCHIVE;  // ar / Debian .deb installer
    if (head.startsWith("PK\x03\x04"))                  return FileFormat::ARCHIVE;  // zip/ooxml/jar/apk/odf
    if (head.startsWith("\x1F\x8B"))                    return FileFormat::ARCHIVE;  // gzip
    if (head.startsWith("7z\xBC\xAF\x27\x1C"))          return FileFormat::ARCHIVE;  // 7z
    if (head.startsWith("Rar!"))                        return FileFormat::ARCHIVE;  // rar
    if (head.startsWith("\xFD""7zXZ"))                  return FileFormat::ARCHIVE;  // xz
    if (head.startsWith("BZh"))                         return FileFormat::ARCHIVE;  // bzip2
    if (head.startsWith("\x28\xB5\x2F\xFD"))            return FileFormat::ARCHIVE;  // zstd
    if (head.startsWith("\xFF\xD8\xFF"))                return FileFormat::IMAGE;    // jpeg
    if (head.startsWith("\x89PNG"))                     return FileFormat::IMAGE;    // png
    if (head.startsWith("GIF8"))                        return FileFormat::IMAGE;    // gif
    if (head.startsWith("BM"))                          return FileFormat::IMAGE;    // bmp
    if (head.startsWith("II*\x00") || head.startsWith("MM\x00*")) return FileFormat::IMAGE; // tiff
    if (head.startsWith("OggS"))                        return FileFormat::AUDIO_VIDEO; // ogg
    if (head.startsWith("fLaC"))                        return FileFormat::AUDIO_VIDEO; // flac
    if (head.startsWith("ID3"))                         return FileFormat::AUDIO_VIDEO; // mp3
    if (head.startsWith("\x1A\x45\xDF\xA3"))            return FileFormat::AUDIO_VIDEO; // matroska/webm
    if (head.startsWith("RIFF"))                        return FileFormat::AUDIO_VIDEO; // wav/avi/webp container
    if (head.size() >= 12 && head.mid(4, 4) == "ftyp")  return FileFormat::AUDIO_VIDEO; // mp4/mov/heic/m4a

    // ── Executable containers + launchers (the "strange files") ──
    if (head.startsWith("MSCF"))                        return FileFormat::INSTALLER; // Windows Cabinet (.cab)
    if (head.size() >= 8 &&
        head.startsWith(QByteArray("\x4C\x00\x00\x00\x01\x14\x02\x00", 8)))
        return FileFormat::SCRIPT;                                                    // Windows shortcut (.lnk)

    return FileFormat::RAW_BINARY;
}

FileFormat IDAEngine::refineFormat(FileFormat base, const QByteArray& data, const QString& filename) const
{
    const QString ext = QFileInfo(filename).suffix().toLower();

    // 1) OLE2 compound file: MSI/MSP/MSM installers share the legacy-Office magic
    //    (D0CF11E0), so the magic peek mislabels them DOCUMENT. Distinguish them by
    //    the MSI root-storage CLSID {000C1084-…} (little-endian bytes) or extension,
    //    and route to INSTALLER so the embedded CABs/executables get unpacked+scanned
    //    instead of being run through the macro scanner.
    if (base == FileFormat::DOCUMENT && data.startsWith("\xD0\xCF\x11\xE0")) {
        static const QByteArray kMsiClsid(
            "\x84\x10\x0C\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46", 16);
        if (ext == "msi" || ext == "msp" || ext == "msm" || data.contains(kMsiClsid))
            return FileFormat::INSTALLER;
    }

    // 1b) APK / JAR — a ZIP (so `base` is ARCHIVE) but it's really an EXECUTABLE
    //     app, not an inert archive. Identify it by its hallmark members and route
    //     to INSTALLER so it's flagged as an app + unpacked (the classes.dex inside
    //     is then scanned by AV/YARA and the Android heuristics).
    if (base == FileFormat::ARCHIVE &&
        (ext == "apk" || ext == "jar" || data.contains("AndroidManifest.xml") ||
         data.contains("classes.dex") || data.contains("META-INF/MANIFEST.MF")))
        return FileFormat::INSTALLER;

    // 2) ISO 9660 / UDF optical images — pure containers (often hide a payload). The
    //    "CD001" magic lives at offset 0x8001, past the 64-byte peek, so it must be
    //    checked here with the full buffer. 7z unpacks these.
    if (data.size() > 0x8006 && data.mid(0x8001, 5) == "CD001")
        return FileFormat::ARCHIVE;

    // 3) Text-based launchers/droppers. detectFormat sees these as RAW_BINARY/UNKNOWN
    //    (no binary magic), so use the extension plus a cheap content sniff. We do
    //    NOT reclassify DOCUMENT here — a PDF that mentions "powershell" must stay a
    //    DOCUMENT so the PDF heuristics still run.
    if (base == FileFormat::RAW_BINARY || base == FileFormat::UNKNOWN ||
        base == FileFormat::TEXT) {
        static const QStringList kScriptExt = {
            "vbs","vbe","js","jse","ps1","psm1","bat","cmd","hta","wsf","wsh","sh","py","pl"
        };
        if (kScriptExt.contains(ext)) return FileFormat::SCRIPT;
        const QByteArray h = data.left(4096);
        if (h.startsWith("#!") ||                                       // shebang
            h.contains("<job>") || h.contains("<script") ||            // wsf/hta
            h.contains("@echo off") ||                                  // bat
            h.contains("powershell") || h.contains("WScript") ||
            h.contains("CreateObject") || h.contains("Invoke-Expression"))
            return FileFormat::SCRIPT;
    }
    return base;
}

ArchHint IDAEngine::detectArchFromHeader(const QByteArray& head, FileFormat fmt) const
{
    if (fmt == FileFormat::PE && head.size() >= 0x40) {
        const uchar* p = reinterpret_cast<const uchar*>(head.constData());
        const quint32 peOffset = qFromLittleEndian<quint32>(p + 0x3C);
        // CRASH FIX: bound the offset WITHOUT integer overflow. e_lfanew is read
        // straight from the file, so on a crafted/random PE it can be huge; the
        // old `head.size() >= int(peOffset + 6)` overflowed to a negative int,
        // passed the check, and read gigabytes out of bounds → segfault (a
        // trivial DoS: any "MZ"+junk file took the analyzer down). Compare in a
        // way that can never wrap: confirm peOffset is in-range first.
        const quint32 sz = quint32(head.size());
        if (peOffset <= sz && sz - peOffset >= 6) {
            const quint16 machine = qFromLittleEndian<quint16>(p + peOffset + 4);
            if (machine == 0x8664) return ArchHint::X86_64;
            if (machine == 0x014C) return ArchHint::X86_32;
            if (machine == 0xAA64) return ArchHint::ARM64;
        }
    }
    if (fmt == FileFormat::ELF && head.size() >= 20) {
        const uchar* p = reinterpret_cast<const uchar*>(head.constData());
        quint8 elfClass = head[4];
        quint16 machine = qFromLittleEndian<quint16>(p + 18);
        if (machine == 62 && elfClass == 2) return ArchHint::X86_64;
        if (machine == 3) return ArchHint::X86_32;
        if (machine == 183) return ArchHint::ARM64;
        if (machine == 40) return ArchHint::ARMV7;
        if (machine == 8) return ArchHint::MIPS;
    }
    return ArchHint::X86_64;
}

PEHeader IDAEngine::parsePE(const QString& path) const
{
    PEHeader pe;
    if (!m_liefOk) return pe;
    QProcess p;
    p.start("python3", {"-c",
        "import sys, json, lief\n"
        "try:\n"
        "  b = lief.parse(sys.argv[1])\n"
        "  if not b or not isinstance(b, lief.PE.Binary): sys.exit(0)\n"
        "  d = {\n"
        "    'machine': str(b.header.machine),\n"
        "    'sections': b.header.numberof_sections,\n"
        "    'imagebase': b.optional_header.imagebase,\n"
        "    'entry': b.optional_header.addressof_entrypoint + b.optional_header.imagebase,\n"
        "    'sectionNames': [s.name for s in b.sections],\n"
        "    'sectionEntropies': {s.name: s.entropy for s in b.sections},\n"
        "    'sectionVAs': {s.name: s.virtual_address for s in b.sections},\n"
        "    'sectionSizes': {s.name: s.virtual_size for s in b.sections},\n"
        "    'imports': [i.name for i in b.imports] if b.has_imports else [],\n"
        "    'importedFunctions': [e.name for i in b.imports for e in i.entries if e.name][:200] if b.has_imports else [],\n"
        "    'exports': [e.name for e in b.get_export().entries][:50] if b.has_exports else [],\n"
        "    'tls': bool(b.has_tls),\n"
        "    'resources': bool(b.has_resources),\n"
        "  }\n"
        "  print(json.dumps(d))\n"
        "except Exception as e: print(json.dumps({'error': str(e)}))",
        path});
    // FAIL-CLOSED: if the LIEF parse hangs/OOMs/exceeds the budget (crafted PEs
    // routinely DoS parsers), DON'T return a default empty header that looks
    // benign — kill it and flag the evasion so the caller scores it as suspicious.
    if (!p.waitForFinished(5000)) {
        p.kill(); p.waitForFinished(1000);
        pe.machineType = "PARSE_TIMEOUT";
        return pe;
    }
    QByteArray out = p.readAllStandardOutput();
    QJsonDocument doc = QJsonDocument::fromJson(out);
    QJsonObject o = doc.object();
    if (o.contains("error")) return pe;
    pe.machineType        = o.value("machine").toString();
    pe.numberOfSections   = o.value("sections").toInt();
    pe.imageBase          = (quint64)o.value("imagebase").toDouble();
    pe.entryPoint         = (quint64)o.value("entry").toDouble();
    pe.hasTLSCallback     = o.value("tls").toBool();
    pe.hasResourceSection = o.value("resources").toBool();
    for (const QJsonValue& v : o.value("sectionNames").toArray()) pe.sectionNames.append(v.toString());
    for (const QJsonValue& v : o.value("imports").toArray()) pe.importedDLLs.append(v.toString());
    for (const QJsonValue& v : o.value("importedFunctions").toArray()) pe.importedFunctions.append(v.toString());
    for (const QJsonValue& v : o.value("exports").toArray()) pe.exportedFunctions.append(v.toString());
    QJsonObject ents = o.value("sectionEntropies").toObject();
    for (auto it = ents.begin(); it != ents.end(); ++it) pe.sectionEntropies[it.key()] = it.value().toDouble();
    QJsonObject vas = o.value("sectionVAs").toObject();
    for (auto it = vas.begin(); it != vas.end(); ++it) pe.sectionVAs[it.key()] = (quint64)it.value().toDouble();
    QJsonObject sizes = o.value("sectionSizes").toObject();
    for (auto it = sizes.begin(); it != sizes.end(); ++it) pe.sectionSizes[it.key()] = (quint64)it.value().toDouble();
    return pe;
}

ELFHeader IDAEngine::parseELF(const QString& path) const
{
    ELFHeader e;
    if (!m_liefOk) return e;
    QProcess p;
    p.start("python3", {"-c",
        "import sys, json, lief\n"
        "try:\n"
        "  b = lief.parse(sys.argv[1])\n"
        "  if not b or not isinstance(b, lief.ELF.Binary): sys.exit(0)\n"
        "  d = {\n"
        "    'machine': str(b.header.machine_type),\n"
        "    'entry': b.entrypoint,\n"
        "    'sectionNames': [s.name for s in b.sections],\n"
        "    'sectionEntropies': {s.name: s.entropy for s in b.sections},\n"
        "    'imports': [s.name for s in b.imported_symbols][:200],\n"
        "    'exports': [s.name for s in b.exported_symbols][:200],\n"
        "    'interp': b.interpreter if b.has_interpreter else '',\n"
        "    'has_interp': bool(b.has_interpreter),\n"
        "    'static': not bool(b.has_interpreter) and len(b.libraries) == 0,\n"
        "    'stripped': not any(s.name == '.symtab' for s in b.sections),\n"
        "  }\n"
        "  print(json.dumps(d))\n"
        "except Exception as e: print(json.dumps({'error': str(e)}))",
        path});
    if (!p.waitForFinished(5000)) {            // fail-closed on parser hang (see parsePE)
        p.kill(); p.waitForFinished(1000);
        e.machineType = "PARSE_TIMEOUT";
        return e;
    }
    QByteArray out = p.readAllStandardOutput();
    QJsonDocument doc = QJsonDocument::fromJson(out);
    QJsonObject o = doc.object();
    if (o.contains("error")) return e;
    e.machineType = o.value("machine").toString();
    e.entryPoint  = (quint64)o.value("entry").toDouble();
    for (const QJsonValue& v : o.value("sectionNames").toArray()) e.sectionNames.append(v.toString());
    for (const QJsonValue& v : o.value("imports").toArray()) e.importedSymbols.append(v.toString());
    for (const QJsonValue& v : o.value("exports").toArray()) e.exportedSymbols.append(v.toString());
    QJsonObject ents = o.value("sectionEntropies").toObject();
    for (auto it = ents.begin(); it != ents.end(); ++it) e.sectionEntropies[it.key()] = it.value().toDouble();
    e.interp             = o.value("interp").toString();
    e.hasInterp          = o.value("has_interp").toBool();
    e.isStaticallyLinked = o.value("static").toBool();
    e.isStripped         = o.value("stripped").toBool();
    return e;
}

QStringList IDAEngine::extractStrings(const QByteArray& data, int minLen) const
{
    QStringList out;
    QByteArray cur;
    for (int i = 0; i < data.size(); ++i) {
        unsigned char c = data[i];
        if (c >= 0x20 && c < 0x7F) {
            cur.append(c);
        } else {
            if (cur.size() >= minLen) out.append(QString::fromLatin1(cur));
            cur.clear();
        }
    }
    if (cur.size() >= minLen) out.append(QString::fromLatin1(cur));
    QStringList wide;
    for (int i = 0; i + 1 < data.size(); i += 2) {
        unsigned char c = data[i];
        unsigned char hi = data[i+1];
        if (hi == 0 && c >= 0x20 && c < 0x7F) {
            cur.append(c);
        } else {
            if (cur.size() >= minLen) wide.append("[w]" + QString::fromLatin1(cur));
            cur.clear();
        }
    }
    out += wide;
    return out;
}

QStringList IDAEngine::extractIOCs(const QStringList& strings) const
{
    QStringList ioc;
    QRegularExpression urlRe(R"((https?:\/\/[\w\-\.]+(?::\d+)?(?:\/[\w\-\.\/\?\&\=\%\+]*)?))");
    QRegularExpression ipRe(R"(\b(?:\d{1,3}\.){3}\d{1,3}\b)");
    QRegularExpression dnsRe(R"(\b[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9\-]+)+\.(?:com|net|org|ru|cn|tk|onion|xyz|top|info|biz)\b)");
    QRegularExpression regKeyRe(R"((HKLM|HKCU|HKEY_)[\\/A-Za-z0-9_\\\-]+)");
    QRegularExpression filePathRe(R"((C:\\\\|\/etc\/|\/var\/|\/tmp\/|\/usr\/)[A-Za-z0-9_\\\\/\.\-]+)");
    for (const QString& s : strings) {
        QString ls = s.toLower();
        auto match = [&](const QRegularExpression& re, const QString& tag){
            auto it = re.globalMatch(s);
            while (it.hasNext()) {
                auto m = it.next();
                ioc.append(tag + ": " + m.captured(0));
            }
        };
        match(urlRe, "url");
        match(ipRe, "ip");
        if (dnsRe.match(ls).hasMatch()) {
            auto m = dnsRe.match(ls);
            ioc.append("domain: " + m.captured(0));
        }
        match(regKeyRe, "regkey");
        match(filePathRe, "path");
    }
    return ioc;
}

QList<DisasmInsn> IDAEngine::disassemble(const QByteArray& code, quint64 base, ArchHint arch, int maxInsns)
{
    QList<DisasmInsn> result;
#ifdef HAS_CAPSTONE
    if (!m_capstoneOk) return result;
    csh handle;
    cs_arch a = CS_ARCH_X86;
    cs_mode m = CS_MODE_64;
    switch (arch) {
        case ArchHint::X86_32: a = CS_ARCH_X86; m = CS_MODE_32; break;
        case ArchHint::X86_64: a = CS_ARCH_X86; m = CS_MODE_64; break;
        case ArchHint::ARM64:  a = CS_ARCH_ARM64; m = CS_MODE_LITTLE_ENDIAN; break;
        case ArchHint::ARMV7:  a = CS_ARCH_ARM; m = CS_MODE_ARM; break;
        case ArchHint::MIPS:   a = CS_ARCH_MIPS; m = CS_MODE_MIPS32; break;
        default: a = CS_ARCH_X86; m = CS_MODE_64;
    }
    if (cs_open(a, m, &handle) != CS_ERR_OK) return result;
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    // Walk through the buffer, restarting the disassembler past invalid bytes.
    // cs_disasm stops at the first byte it can't decode; we skip one byte and
    // try again. This lets us disassemble entire ELF/PE files where code is
    // interleaved with headers, padding, and data sections.
    const uint8_t* buf = reinterpret_cast<const uint8_t*>(code.constData());
    const size_t total = code.size();
    size_t offset = 0;
    // Cap total instructions to prevent runaway (5M is plenty for 5MB binaries).
    const int hardCap = 5'000'000;

    while (offset < total) {
        cs_insn* insn = nullptr;
        size_t count = cs_disasm(handle, buf + offset, total - offset, base + offset, 0, &insn);
        if (count == 0) {
            // Invalid byte at this position. Skip 1 byte and try again.
            if (insn) cs_free(insn, 0);
            offset += 1;
            continue;
        }
        // Append all successfully-decoded instructions
        for (size_t i = 0; i < count; ++i) {
            DisasmInsn d;
            d.address  = insn[i].address;
            d.mnemonic = QString::fromLatin1(insn[i].mnemonic);
            d.op_str   = QString::fromLatin1(insn[i].op_str);
            d.size     = insn[i].size;
            d.bytes    = QByteArray(reinterpret_cast<const char*>(insn[i].bytes), insn[i].size);
            result.append(d);
            if (maxInsns > 0 && result.size() >= maxInsns) {
                cs_free(insn, count);
                cs_close(&handle);
                return result;
            }
            if (result.size() >= hardCap) {
                cs_free(insn, count);
                cs_close(&handle);
                return result;
            }
        }
        // Advance past the bytes we successfully decoded
        size_t lastEnd = (insn[count-1].address - base) + insn[count-1].size;
        cs_free(insn, count);
        if (lastEnd <= offset) {
            // Safety: avoid infinite loops if address math goes wrong
            offset += 1;
        } else {
            offset = lastEnd;
        }
    }
    cs_close(&handle);
#else
    Q_UNUSED(code); Q_UNUSED(base); Q_UNUSED(arch); Q_UNUSED(maxInsns);
#endif
    return result;
}

// Hard cap on instructions disassembled per file for the CFG. Without it, a
// huge packed PE (seen in the wild at 3.3M instructions → 400k+ basic blocks)
// holds millions of DisasmInsn/BasicBlock structs in RAM at once — multiple of
// those analysed concurrently was the OOM trigger. By the cap, the file's
// packing/entropy/anti-analysis/decryption-stub markers are already evident, so
// detection is unaffected; we just stop hoarding the tail. Tunable via env.
static const int kMaxCfgInsns = []{
    const int v = qEnvironmentVariableIntValue("SENTINEL_MAX_CFG_INSNS");
    return v > 0 ? v : 250000;
}();

ControlFlowGraph IDAEngine::buildCFG(const QByteArray& code, quint64 base, ArchHint arch)
{
    ControlFlowGraph cfg;
    cfg.entryPoint = base;
    QList<DisasmInsn> insns = disassemble(code, base, arch, kMaxCfgInsns);
    cfg.totalInsns = insns.size();
    cfg.insnsTruncated = (insns.size() >= kMaxCfgInsns);   // flag that we capped
    if (insns.isEmpty()) return cfg;

    // Build set of valid instruction-start addresses. Only THESE can be leaders.
    // Without this, branch targets that fall mid-instruction (because skip-bad-byte
    // disassembly took a different decoding path) would silently break the block
    // splitter (BUG #19 — cfg_blocks stalls at 1-5 on real binaries).
    QSet<quint64> validAddrs;
    validAddrs.reserve(insns.size());
    for (const DisasmInsn& d : insns) validAddrs.insert(d.address);

    QSet<quint64> leaders;
    leaders.insert(insns.first().address);
    for (int i = 0; i < insns.size(); ++i) {
        const DisasmInsn& d = insns[i];
        QString mn = d.mnemonic;
        if (mn.startsWith("j") || mn == "call" || mn == "ret" ||
            mn.startsWith("b") || mn == "br" || mn == "blr") {
            // Operand-based leaders: only accept addresses that are start-of-instruction
            QStringList ops = d.op_str.split(QRegularExpression("[,\\s]"), Qt::SkipEmptyParts);
            for (const QString& op : ops) {
                bool ok = false;
                quint64 target = op.startsWith("0x") ? op.mid(2).toULongLong(&ok, 16) : op.toULongLong(&ok, 16);
                if (ok && validAddrs.contains(target)) {
                    leaders.insert(target);
                }
            }
            // Fall-through is the immediate next instruction (always valid by construction)
            if (i + 1 < insns.size()) leaders.insert(insns[i+1].address);
        }
    }

    QList<quint64> sortedLeaders(leaders.begin(), leaders.end());
    std::sort(sortedLeaders.begin(), sortedLeaders.end());

    int leaderIdx = 0;
    BasicBlock cur;
    cur.start = sortedLeaders.first();
    cur.isEntry = (cur.start == base);

    for (int i = 0; i < insns.size(); ++i) {
        const DisasmInsn& d = insns[i];
        if (leaderIdx + 1 < sortedLeaders.size() && d.address == sortedLeaders[leaderIdx + 1]) {
            cur.end = (cur.insns.isEmpty() ? cur.start : cur.insns.last().address);
            cfg.blocks[cur.start] = cur;
            leaderIdx++;
            cur = BasicBlock();
            cur.start = sortedLeaders[leaderIdx];
        }
        cur.insns.append(d);
        QString mn = d.mnemonic;
        if (mn.startsWith("j") || mn.startsWith("b") || mn == "call" || mn == "ret") {
            QStringList ops = d.op_str.split(QRegularExpression("[,\\s]"), Qt::SkipEmptyParts);
            for (const QString& op : ops) {
                bool ok = false;
                quint64 target = op.startsWith("0x") ? op.mid(2).toULongLong(&ok, 16) : op.toULongLong(&ok, 16);
                if (ok) cur.successors.append(target);
                else cur.reachesIndirect = true;
            }
            if (cur.reachesIndirect) cfg.indirectJumps++;
            if (mn == "ret") cur.isExit = true;
        }
    }
    if (!cur.insns.isEmpty()) {
        cur.end = cur.insns.last().address;
        cfg.blocks[cur.start] = cur;
    }

    int edges = 0;
    for (const BasicBlock& b : cfg.blocks) edges += b.successors.size();
    cfg.cyclomaticComplexity = edges - cfg.blocks.size() + 2;
    for (auto it = cfg.blocks.begin(); it != cfg.blocks.end(); ++it) {
        for (quint64 succ : it.value().successors) {
            if (succ <= it.key()) cfg.loops++;
        }
    }
    return cfg;
}

EmulationTrace IDAEngine::emulate(const QByteArray& code, quint64 base, ArchHint arch, int maxInsns, int timeoutMs)
{
    EmulationTrace t;
    t.elapsedMs = 0;
#ifdef HAS_UNICORN
    if (!m_unicornOk) return t;
    qint64 startMs = QDateTime::currentMSecsSinceEpoch();
    uc_engine* uc = nullptr;
    uc_arch a = UC_ARCH_X86;
    uc_mode m = UC_MODE_64;
    switch (arch) {
        case ArchHint::X86_32: a = UC_ARCH_X86; m = UC_MODE_32; break;
        case ArchHint::X86_64: a = UC_ARCH_X86; m = UC_MODE_64; break;
        case ArchHint::ARM64:  a = UC_ARCH_ARM64; m = UC_MODE_ARM; break;
        case ArchHint::ARMV7:  a = UC_ARCH_ARM; m = UC_MODE_ARM; break;
        default: a = UC_ARCH_X86; m = UC_MODE_64;
    }
    if (uc_open(a, m, &uc) != UC_ERR_OK) return t;

    // Anti-DoS: `base` derives from the file's CLAIMED imagebase/entrypoint
    // (attacker-controlled). If base + code.size() overflows, the unsigned
    // arithmetic below produces a multi-gigabyte mapSize handed straight to
    // uc_mem_map → memory-exhaustion. Reject the overflow and hard-cap the region
    // (legit emulated code is tiny; only a hostile header inflates this).
    if (base > (UINT64_MAX - (quint64)code.size())) { uc_close(uc); return t; }
    quint64 mapBase  = base & ~0xFFFULL;
    quint64 mapSize  = (((base + code.size()) - mapBase + 0xFFF) & ~0xFFFULL);
    if (mapSize < 0x10000) mapSize = 0x10000;
    if (mapSize > 0x4000000ULL) { uc_close(uc); return t; }   // > 64MB ⇒ hostile, refuse
    if (uc_mem_map(uc, mapBase, mapSize, UC_PROT_ALL) != UC_ERR_OK) {
        uc_close(uc);
        return t;
    }
    if (uc_mem_write(uc, base, code.constData(), code.size()) != UC_ERR_OK) {
        uc_close(uc);
        return t;
    }
    quint64 stackBase = 0x7fff00000000ULL;
    quint64 stackSize = 0x100000;
    uc_mem_map(uc, stackBase, stackSize, UC_PROT_READ | UC_PROT_WRITE);
    if (a == UC_ARCH_X86 && m == UC_MODE_64) {
        quint64 rsp = stackBase + stackSize - 0x1000;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    } else if (a == UC_ARCH_X86 && m == UC_MODE_32) {
        quint32 esp = quint32(stackBase + stackSize - 0x1000);
        uc_reg_write(uc, UC_X86_REG_ESP, &esp);
    }
    uc_err err = uc_emu_start(uc, base, base + code.size(), timeoutMs * 1000ULL, maxInsns);
    if (err == UC_ERR_OK) t.completed = true;
    else t.haltReason = QString::fromLatin1(uc_strerror(err));
    if (a == UC_ARCH_X86 && m == UC_MODE_64) {
        quint64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        t.finalRIP = rip;
    }
    QByteArray dumpAfter(code.size(), 0);
    if (uc_mem_read(uc, base, dumpAfter.data(), code.size()) == UC_ERR_OK) {
        if (dumpAfter != code) {
            t.decryptedRegion = dumpAfter;
            t.decryptedAt     = base;
            t.decryptedSize   = dumpAfter.size();
        }
    }
    uc_close(uc);
    t.elapsedMs = QDateTime::currentMSecsSinceEpoch() - startMs;
#else
    Q_UNUSED(code); Q_UNUSED(base); Q_UNUSED(arch); Q_UNUSED(maxInsns); Q_UNUSED(timeoutMs);
#endif
    return t;
}

QList<DecryptionStub> IDAEngine::findDecryptionStubs(const ControlFlowGraph& cfg)
{
    QList<DecryptionStub> stubs;
    for (auto it = cfg.blocks.constBegin(); it != cfg.blocks.constEnd(); ++it) {
        const BasicBlock& b = it.value();
        // Require a back-edge (loop body)
        bool hasLoop = false;
        for (quint64 s : b.successors) if (s <= b.start) hasLoop = true;
        if (!hasLoop) continue;

        // Sanity-bound the block. Real decryption stubs are short (5-50 insns).
        // Filtering longer blocks rejects libc routines like strcmp/memset/format
        // parsing that have loops but aren't decrypt loops.
        if (b.insns.size() < 5 || b.insns.size() > 50) continue;

        int xorCount = 0, addCount = 0, rolCount = 0, subCount = 0, shiftCount = 0;
        int memLoadCount = 0, memStoreCount = 0;
        for (const DisasmInsn& d : b.insns) {
            QString mn = d.mnemonic;
            QString op = d.op_str;
            if (mn == "xor") xorCount++;
            else if (mn == "add") addCount++;
            else if (mn == "sub") subCount++;
            else if (mn == "rol" || mn == "ror") rolCount++;
            else if (mn == "shl" || mn == "shr") shiftCount++;
            // Memory operations: mov with [...] operand, or lods/stos/movs
            if (mn.startsWith("mov") && op.contains('[')) {
                // If [...] appears on the left side it's a store, right side load.
                // Rough heuristic: count both, will distinguish below.
                int br = op.indexOf('[');
                int comma = op.indexOf(',');
                if (comma > 0 && br < comma) memStoreCount++;
                else memLoadCount++;
            } else if (mn.startsWith("lods") || mn.startsWith("stos") || mn.startsWith("movs")) {
                memLoadCount++; memStoreCount++;
            }
        }

        // A real decryption stub needs:
        //   - the actual decrypt op: XOR or ROL/ROR (NOT just plain add/sub,
        //     which characterizes counters, length checks, and pointer arithmetic
        //     that exist in benign loops like strcmp/memset)
        //   - both a memory load AND a memory store (it's reading ciphertext
        //     and writing plaintext, not just doing arithmetic on registers)
        bool hasDecryptOp = (xorCount >= 1) || (rolCount >= 1);
        bool hasMemIO    = (memLoadCount >= 1) && (memStoreCount >= 1);
        if (!hasDecryptOp || !hasMemIO) continue;

        DecryptionStub s;
        s.startAddress = b.start;
        s.endAddress   = b.end;
        s.loopCount    = 1;
        if (xorCount >= 2) {
            s.isXorBased = true;
            s.algorithm = "XOR-loop";
            s.confidence = 0.75 + qMin(0.2, xorCount * 0.04);
        } else if (rolCount >= 2 && xorCount >= 1) {
            s.isChaChaLike = true;
            s.algorithm = "ChaCha-style ARX";
            s.confidence = 0.75;
        } else if (rolCount + shiftCount >= 3 && xorCount >= 1) {
            s.isAESLike = true;
            s.algorithm = "AES-like (S-box probable)";
            s.confidence = 0.65;
        } else if ((addCount + subCount >= 2) && xorCount >= 1) {
            s.isCustom = true;
            s.algorithm = "Custom additive-XOR";
            s.confidence = 0.65;
        } else if (xorCount >= 1) {
            s.isXorBased = true;
            s.algorithm = "Single-XOR loop";
            s.confidence = 0.55;
        } else {
            s.isCustom = true;
            s.algorithm = "Rotate-based loop";
            s.confidence = 0.55;
        }
        stubs.append(s);
    }
    return stubs;
}

bool IDAEngine::detectAntiDebug(const QList<DisasmInsn>& insns) const
{
    // Tightened to avoid false positives on stock binaries (BUG #20):
    //   - rdtsc alone: too common (glibc, openssl use it for timing)
    //   - int 3 alone: too common (0xCC = standard .text padding byte)
    //   - cpuid alone: every modern binary uses it for feature detection
    // We require either a Windows-specific API name OR a tight rdtsc loop
    // (2+ rdtsc with subtraction = actual debugger-timing check).
    int rdtscCount = 0;
    bool hasTimingCompare = false;
    quint64 lastRdtscAddr = 0;

    for (const DisasmInsn& d : insns) {
        QString op = d.op_str.toLower();
        // Highly specific Windows API references (rare in benign Linux binaries)
        if (op.contains("isdebuggerpresent") || op.contains("checkremotedebugger")) return true;
        if (op.contains("ntqueryinformationprocess")) return true;
        if (op.contains("ntsetinformationthread")) return true;
        // Windows PEB-based debug check (fs:[0x60] reads PEB on x86)
        if (op.contains("fs:[0x60]") || op.contains("fs:[60]")) return true;
        if (op.contains("gs:[0x60]") || op.contains("gs:[60]")) return true;
        // int 0x2d is Windows-specific debug syscall (specific enough)
        if (d.mnemonic == "int" && op.contains("0x2d")) return true;

        // Timing-based anti-debug: require 2 rdtsc within a small window
        // plus a sub/cmp between them (the actual check).
        if (d.mnemonic == "rdtsc") {
            rdtscCount++;
            if (rdtscCount >= 2 && hasTimingCompare) return true;
            lastRdtscAddr = d.address;
        }
        if ((d.mnemonic == "sub" || d.mnemonic == "cmp") && rdtscCount >= 1 &&
            d.address > lastRdtscAddr && d.address - lastRdtscAddr < 200) {
            hasTimingCompare = true;
        }
    }
    return false;
}

bool IDAEngine::detectAntiVM(const QList<DisasmInsn>& insns) const
{
    // Tightened (BUG #20): bare cpuid is benign — every modern binary uses
    // it for CPU feature detection. Real anti-VM requires looking up
    // VM-specific signatures or vendor strings.
    for (const DisasmInsn& d : insns) {
        QString op = d.op_str.toLower();
        // Specific VM vendor strings or signatures
        if (op.contains("vmware") || op.contains("vmxh") || op.contains("0x564d5868")) return true;
        if (op.contains("virtualbox") || op.contains("vboxguest")) return true;
        // VMware backdoor port read
        if (d.mnemonic == "in" && op.contains("dx") && op.contains("0x5658")) return true;
        if (op.contains("hgfs") || op.contains("vmtools")) return true;
    }
    return false;
}

bool IDAEngine::detectAntiEmulation(const QList<DisasmInsn>& insns) const
{
    int rdtscCount = 0;
    int cpuidCount = 0;
    int sysenter = 0;
    for (const DisasmInsn& d : insns) {
        if (d.mnemonic == "rdtsc") rdtscCount++;
        if (d.mnemonic == "cpuid") cpuidCount++;
        if (d.mnemonic == "sysenter" || d.mnemonic == "syscall") sysenter++;
    }
    return rdtscCount >= 2 || cpuidCount >= 3 || (rdtscCount >= 1 && cpuidCount >= 1);
}

QString IDAEngine::detectPolymorphicMarkers(const AnalysisReport& r) const
{
    QStringList markers;
    // High entropy only signals packing/encryption for CODE-bearing formats.
    // A JPEG/PNG/MP4/ZIP/PDF is compressed by design (entropy ~8) and must not
    // be tagged polymorphic on that basis — this was the root cause of benign
    // downloads being quarantined.
    if (formatCanContainCode(r.format) && r.entropyOverall > 7.5)
        markers.append("high-entropy(packed/encrypted)");
    // Heavy indirect control flow: real obfuscators use jump tables for
    // EVERY branch (high ratio). Modern C++ binaries have many vtable
    // calls (50-500 indirect jumps is normal). Require BOTH a high
    // absolute count AND > 30% of blocks contain indirect transitions.
    if (r.cfg.blocks.size() > 0 &&
        r.cfg.indirectJumps > 300 &&
        r.cfg.indirectJumps * 10 > r.cfg.blocks.size() * 3) {
        markers.append("heavy-indirect-control-flow");
    }
    // Require 3+ stubs — single-stub findings are commonly false positives
    // (matching XOR loops in legitimate code like crypto libs, CRC tables, etc).
    if (r.decryptionStubs.size() >= 3) markers.append(QString("%1-decryption-stubs").arg(r.decryptionStubs.size()));
    int garbageInsns = 0;
    for (const auto& bb : r.cfg.blocks) {
        for (const DisasmInsn& d : bb.insns) {
            if (d.mnemonic == "nop") garbageInsns++;
            if (d.mnemonic == "xchg" && d.op_str.contains("eax,") && d.op_str.contains(",eax")) garbageInsns++;
            if (d.mnemonic == "lea" && d.op_str.contains("[eax+0]")) garbageInsns++;
        }
    }
    if (garbageInsns > r.cfg.totalInsns / 20 && r.cfg.totalInsns > 100)
        markers.append(QString("garbage-insn-density-%1%").arg(garbageInsns * 100 / qMax(1, r.cfg.totalInsns)));
    if (r.hasAntiDebug && r.hasAntiVM && r.hasAntiEmulation) markers.append("triple-anti-analysis");
    bool hasHighEntSection = false;
    for (auto it = r.pe.sectionEntropies.constBegin(); it != r.pe.sectionEntropies.constEnd(); ++it) {
        if (it.value() > 7.7) hasHighEntSection = true;
    }
    if (hasHighEntSection) markers.append("high-entropy-section");

    if (markers.isEmpty()) return QString();
    QString summary = markers.join(", ");
    if (markers.size() >= 4) summary = "polymorphic-very-likely: " + summary;
    else if (markers.size() >= 2) summary = "polymorphic-likely: " + summary;
    else summary = "polymorphic-suspicious: " + summary;
    return summary;
}

void IDAEngine::augmentReport(AnalysisReport& r, const QByteArray& data)
{
    r.entropyOverall = entropyOf(data);
    QStringList strings = extractStrings(data);
    r.iocs = extractIOCs(strings);
    QSet<QString> susp;
    for (const QString& s : strings) {
        QString ls = s.toLower();
        if (ls.contains("powershell") || ls.contains("cmd.exe") || ls.contains("wscript")) susp.insert(s);
        if (ls.contains("createremotethread") || ls.contains("writeprocessmemory")) susp.insert(s);
        if (ls.contains("virtualallocex") || ls.contains("ntmapviewofsection")) susp.insert(s);
        if (ls.contains("regsvr32") || ls.contains("rundll32") || ls.contains("mshta")) susp.insert(s);
        if (ls.contains("/c2/") || ls.contains("beacon") || ls.contains("cobaltstrike")) susp.insert(s);
        if (ls.contains("encrypt") || ls.contains("ransom") || ls.contains("bitcoin")) susp.insert(s);
        if (ls.contains("mimikatz") || ls.contains("sekurlsa")) susp.insert(s);
    }
    r.suspiciousStrings = susp.values();
    QStringList uniqueAPIs;
    if (!r.pe.importedFunctions.isEmpty()) uniqueAPIs += r.pe.importedFunctions;
    if (!r.elf.importedSymbols.isEmpty()) uniqueAPIs += r.elf.importedSymbols;
    r.apisUsed = uniqueAPIs;
}

AnalysisReport IDAEngine::analyzeBuffer(const QByteArray& data, ArchHint hint, quint64 baseAddr)
{
    AnalysisReport r;
    r.reportId = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
    r.analyzedAt = QDateTime::currentDateTimeUtc();
    qint64 start = QDateTime::currentMSecsSinceEpoch();
    r.fileSize = data.size();
    r.sha256 = sha256Of(data);
    r.md5    = md5Of(data);
    r.format = detectFormat(data.left(64));
    r.arch   = (hint == ArchHint::AUTO) ? detectArchFromHeader(data.left(0x100), r.format) : hint;
    r.entropyOverall = entropyOf(data);
    augmentReport(r, data);
    QByteArray code;
    bool runDisasm = true;
    if (r.format == FileFormat::UNKNOWN || r.format == FileFormat::RAW_BINARY ||
        r.format == FileFormat::IMAGE   || r.format == FileFormat::AUDIO_VIDEO ||
        r.format == FileFormat::ARCHIVE || r.format == FileFormat::DOCUMENT ||
        r.format == FileFormat::TEXT) {
        // BUG #11 fix (extended): skip disassembly for non-executable formats.
        // ASCII text, media, archives, documents and unknown blobs would
        // otherwise be walked as if they were shellcode, producing garbage CFG
        // and false "polymorphic" findings. Container formats (PDF/ZIP/OOXML)
        // are unpacked by the decode pre-pass + DecompilerEngine instead.
        runDisasm = false;
    } else if (r.format == FileFormat::PE && data.size() > 0x400) {
        // For PE: use the full file from the typical .text start (post-headers).
        // The wider window (was 0x10000, now full remaining) plus disassemble()'s
        // skip-bad-byte walker handles intermixed code and data sections.
        code = data.mid(0x400);
    } else if (r.format == FileFormat::ELF && data.size() > 0x80) {
        // For ELF: same approach — start past the basic header, walk full file.
        code = data.mid(0x80);
    } else {
        // SHELLCODE or other: treat entire buffer as code
        code = data;
    }

    if (runDisasm) {
        r.cfg = buildCFG(code, baseAddr, r.arch);
        r.decryptionStubs = findDecryptionStubs(r.cfg);
    }
    r.hasAntiDebug      = false;
    r.hasAntiVM         = false;
    r.hasAntiEmulation  = false;
    QList<DisasmInsn> all;
    for (const auto& bb : r.cfg.blocks) all.append(bb.insns);
    r.hasAntiDebug     = detectAntiDebug(all);
    r.hasAntiVM        = detectAntiVM(all);
    r.hasAntiEmulation = detectAntiEmulation(all);
    if (r.hasAntiDebug)     r.antiAnalysisIndicators.append("anti-debug");
    if (r.hasAntiVM)        r.antiAnalysisIndicators.append("anti-VM");
    if (r.hasAntiEmulation) r.antiAnalysisIndicators.append("anti-emulation");
    if (!r.decryptionStubs.isEmpty()) {
        DecryptionStub s = r.decryptionStubs.first();
        QByteArray stubCode = code.mid(s.startAddress - baseAddr, qMin(0x1000, int(s.endAddress - s.startAddress + 0x100)));
        r.emulation = emulate(stubCode, s.startAddress, r.arch, 50000, 3000);
    }
    r.detectedPolymorphicEngine = detectPolymorphicMarkers(r);
    // "Packed" only applies to code-bearing formats — a compressed image/archive
    // is not a packed executable.
    r.isPacked = formatCanContainCode(r.format) && (r.entropyOverall > 7.0);
    // is_obfuscated now requires the "polymorphic-likely" tier (≥2 markers)
    // or higher. A single marker ("polymorphic-suspicious") is informational
    // but not enough to flag obfuscation — too many false positives on stock
    // binaries with vtables or crypto code.
    r.isObfuscated = (r.detectedPolymorphicEngine.contains("polymorphic-likely") ||
                       r.detectedPolymorphicEngine.contains("polymorphic-very-likely"));
    r.analysisTimeMs = QDateTime::currentMSecsSinceEpoch() - start;
    // Convert enum values to readable names for human_summary (BUG #13)
    auto fmtName = [](FileFormat f) -> QString {
        switch (f) {
            case FileFormat::ELF:        return "ELF";
            case FileFormat::PE:         return "PE";
            case FileFormat::MACHO:      return "MACHO";
            case FileFormat::SHELLCODE:  return "SHELLCODE";
            case FileFormat::RAW_BINARY: return "RAW_BINARY";
            case FileFormat::IMAGE:       return "IMAGE";
            case FileFormat::AUDIO_VIDEO: return "AUDIO_VIDEO";
            case FileFormat::ARCHIVE:     return "ARCHIVE";
            case FileFormat::DOCUMENT:    return "DOCUMENT";
            case FileFormat::TEXT:        return "TEXT";
            case FileFormat::INSTALLER:   return "INSTALLER";
            case FileFormat::SCRIPT:      return "SCRIPT";
            default:                      return "UNKNOWN";
        }
    };
    auto archName = [](ArchHint a) -> QString {
        switch (a) {
            case ArchHint::X86_32: return "X86_32";
            case ArchHint::X86_64: return "X86_64";
            case ArchHint::ARM64:  return "ARM64";
            case ArchHint::ARMV7:  return "ARMV7";
            case ArchHint::MIPS:   return "MIPS";
            default:                return "AUTO";
        }
    };
    QString summary = QString("Format=%1 Arch=%2 Entropy=%3 Insns=%4 Blocks=%5 Stubs=%6 Anti=%7 Poly=%8")
        .arg(fmtName(r.format)).arg(archName(r.arch))
        .arg(QString::number(r.entropyOverall, 'f', 2))
        .arg(r.cfg.totalInsns).arg(r.cfg.blocks.size())
        .arg(r.decryptionStubs.size())
        .arg(r.antiAnalysisIndicators.join("+"))
        .arg(r.detectedPolymorphicEngine);
    r.humanSummary = summary;
    {
        QMutexLocker lk(&m_mutex);
        m_filesAnalyzed++;
        m_decryptionStubsFound += r.decryptionStubs.size();
        if (!r.detectedPolymorphicEngine.isEmpty()) m_polymorphicDetected++;
    }
    emit logMessage("INFO", QString("[IDAEngine] analyzed sha256=%1 in %2ms - %3")
        .arg(r.sha256.left(16)).arg(r.analysisTimeMs).arg(r.humanSummary));
    emit analysisComplete(r);
    return r;
}

AnalysisReport IDAEngine::analyzeFile(const QString& filePath, int timeoutMs)
{
    AnalysisReport r;
    r.filePath = filePath;
    QFile f(filePath);
    if (!f.open(QFile::ReadOnly)) {
        r.humanSummary = "Cannot open file";
        return r;
    }
    // Anti-DoS: never slurp an unbounded file into RAM (a decompression-bomb
    // output or a multi-GB sample exhausts memory; QByteArray also caps ~2GB).
    // Analyse a bounded prefix — that covers headers/code; the rest can't change
    // a static-analysis verdict enough to justify the memory risk.
    static const qint64 kMaxRead = qMax<qint64>(
        16LL * 1024 * 1024, qEnvironmentVariableIntValue("SENTINEL_MAX_IDA_BYTES"));
    if (f.size() > kMaxRead)
        r.humanSummary = "(truncated for analysis — file exceeds size cap)";
    QByteArray data = f.read(kMaxRead);
    f.close();

    // Detect format from magic bytes first (cheap), then refine with the full
    // content + filename so MSI installers, ISO images, and scripts/LNK launchers
    // are recognised for what they are rather than mislabelled (MSI as a document,
    // a dropper script as a raw blob).
    FileFormat fmt = refineFormat(detectFormat(data.left(64)), data, filePath);

    // For ELF/PE, parse the real header BEFORE buffer analysis so we can
    // pass the actual entry point as base address. This fixes BUG #10
    // (hardcoded 0x400000) and gives correct addresses for forensics.
    quint64 realEntryPoint = 0x400000;  // safe fallback
    if (m_liefOk) {
        if (fmt == FileFormat::PE) {
            r.pe = parsePE(filePath);
            if (r.pe.entryPoint != 0) realEntryPoint = r.pe.entryPoint;
        } else if (fmt == FileFormat::ELF) {
            r.elf = parseELF(filePath);
            if (r.elf.entryPoint != 0) realEntryPoint = r.elf.entryPoint;
        }
    }

    r = analyzeBuffer(data, ArchHint::AUTO, realEntryPoint);
    r.filePath = filePath;
    // analyzeBuffer re-derives r.format from a 64-byte magic peek only — re-apply
    // the full-content+filename refinement (MSI installer vs OLE2 doc, ISO, script/
    // LNK) so the verdict the engines see matches what this file actually is.
    r.format = fmt;
    // Re-attach the header info we parsed (analyzeBuffer rebuilds r from scratch)
    if (m_liefOk) {
        if (r.format == FileFormat::PE)  r.pe  = parsePE(filePath);
        if (r.format == FileFormat::ELF) r.elf = parseELF(filePath);
    }
    augmentReport(r, data);
    Q_UNUSED(timeoutMs);
    return r;
}

QVariantMap IDAEngine::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    m["files_analyzed"]        = (qulonglong)m_filesAnalyzed;
    m["decryption_stubs_found"]= (qulonglong)m_decryptionStubsFound;
    m["polymorphic_detected"]  = (qulonglong)m_polymorphicDetected;
    m["capstone_available"]    = m_capstoneOk;
    m["unicorn_available"]     = m_unicornOk;
    m["lief_available"]        = m_liefOk;
    return m;
}
