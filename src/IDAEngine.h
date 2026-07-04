#pragma once
#include <QObject>
#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QHash>
#include <QList>
#include <QSet>
#include <QMutex>
#include <QDateTime>
#include <QVariantMap>
#include <functional>

enum class ArchHint { AUTO, X86_32, X86_64, ARM64, ARMV7, MIPS };
// Executable formats carry code (entropy/packing heuristics apply to them).
// The non-executable container/data formats below are compressed BY DESIGN —
// a JPEG/PNG/MP4/ZIP/PDF legitimately has entropy ~8, so "high entropy =
// packed malware" is meaningless for them and must NOT raise a malware score.
// Recognising them is what stops benign downloads (e.g. a Firefox JPEG) from
// being mislabelled RAW_BINARY → polymorphic-suspicious → quarantined.
enum class FileFormat {
    UNKNOWN, ELF, PE, MACHO, RAW_BINARY, SHELLCODE,
    IMAGE, AUDIO_VIDEO, ARCHIVE, DOCUMENT, TEXT,
    INSTALLER,   // MSI / CAB / installer container — UNPACK and scan the members
    SCRIPT       // vbs/js/ps1/bat/hta/wsf/lnk — interpreted launcher / dropper
};

// True only for formats that are SUPPOSED to contain executable code. Entropy,
// packing and polymorphism heuristics are only meaningful for these. RAW_BINARY
// and UNKNOWN stay in the "could be shellcode" set so genuinely unidentified
// blobs are still scrutinised; recognised media/archive/doc formats are not.
inline bool formatCanContainCode(FileFormat f) {
    return f == FileFormat::PE || f == FileFormat::ELF ||
           f == FileFormat::MACHO || f == FileFormat::SHELLCODE ||
           f == FileFormat::RAW_BINARY || f == FileFormat::UNKNOWN;
}

// Extractable container formats: archives AND installers (MSI/CAB), which 7z can
// unpack into member files so each embedded payload gets scanned/detonated. This
// is what makes the engines "recognise" an installer instead of treating it as an
// opaque blob (MSI) or, worse, as a benign Office document (it shares OLE2 magic).
inline bool formatIsExtractable(FileFormat f) {
    return f == FileFormat::ARCHIVE || f == FileFormat::INSTALLER;
}

struct DisasmInsn {
    quint64  address;
    QString  mnemonic;
    QString  op_str;
    QByteArray bytes;
    int      size;
};

struct BasicBlock {
    quint64 start;
    quint64 end;
    QList<DisasmInsn> insns;
    QList<quint64> successors;
    QList<quint64> predecessors;
    bool isEntry = false;
    bool isExit = false;
    bool reachesIndirect = false;
};

struct ControlFlowGraph {
    quint64 entryPoint = 0;
    QHash<quint64, BasicBlock> blocks;
    int     totalInsns = 0;
    bool    insnsTruncated = false;   // hit the per-file disassembly cap (huge packed PE)
    int     indirectJumps = 0;
    int     loops = 0;
    double  cyclomaticComplexity = 0.0;
};

struct EmulationTrace {
    bool     completed = false;
    int      executedInsns = 0;
    int      memoryReads = 0;
    int      memoryWrites = 0;
    quint64  finalRIP = 0;
    QStringList apiCalls;
    QStringList syscalls;
    QList<DisasmInsn> trace;
    QHash<QString, quint64> registerFinal;
    QByteArray decryptedRegion;
    quint64    decryptedAt = 0;
    int        decryptedSize = 0;
    QString    haltReason;
    qint64     elapsedMs = 0;
};

struct DecryptionStub {
    quint64 startAddress;
    quint64 endAddress;
    QString algorithm;
    QString keyHint;
    int     loopCount = 0;
    bool    isXorBased = false;
    bool    isRC4Like = false;
    bool    isAESLike = false;
    bool    isChaChaLike = false;
    bool    isCustom = false;
    double  confidence = 0.0;
};

struct PEHeader {
    QString  machineType;
    quint16  numberOfSections = 0;
    quint64  imageBase = 0;
    quint64  entryPoint = 0;
    QStringList importedDLLs;
    QStringList importedFunctions;
    QStringList exportedFunctions;
    QStringList sectionNames;
    QHash<QString, quint64> sectionVAs;
    QHash<QString, quint64> sectionSizes;
    QHash<QString, double>  sectionEntropies;
    bool     hasOverlay = false;
    bool     hasResourceSection = false;
    bool     hasTLSCallback = false;
};

struct ELFHeader {
    QString  machineType;
    quint64  entryPoint = 0;
    QStringList sectionNames;
    QStringList importedSymbols;
    QStringList exportedSymbols;
    QHash<QString, double> sectionEntropies;
    bool     hasInterp = false;
    QString  interp;
    bool     isStaticallyLinked = false;
    bool     isStripped = true;
};

struct AnalysisReport {
    QString      reportId;
    QString      filePath;
    QString      sha256;
    QString      md5;
    qint64       fileSize = 0;
    FileFormat   format = FileFormat::UNKNOWN;
    ArchHint     arch = ArchHint::AUTO;
    PEHeader     pe;
    ELFHeader    elf;
    double       entropyOverall = 0.0;
    QStringList  yaraMatches;
    QStringList  suspiciousStrings;
    QStringList  apisUsed;
    QStringList  iocs;
    ControlFlowGraph cfg;
    EmulationTrace   emulation;
    QList<DecryptionStub> decryptionStubs;
    bool         isPacked = false;
    bool         isObfuscated = false;
    bool         hasAntiDebug = false;
    bool         hasAntiVM = false;
    bool         hasAntiEmulation = false;
    QStringList  antiAnalysisIndicators;
    QString      detectedPolymorphicEngine;
    QString      similarityHash;
    QString      humanSummary;
    qint64       analysisTimeMs = 0;
    QDateTime    analyzedAt;
};

class IDAEngine : public QObject {
    Q_OBJECT
public:
    explicit IDAEngine(QObject* parent = nullptr);
    ~IDAEngine();

    bool isCapstoneAvailable() const;
    bool isUnicornAvailable() const;
    bool isLIEFAvailable() const;

    AnalysisReport analyzeFile(const QString& filePath, int timeoutMs = 10000);
    AnalysisReport analyzeBuffer(const QByteArray& data, ArchHint hint = ArchHint::AUTO,
                                  quint64 baseAddr = 0x400000);

    QList<DisasmInsn> disassemble(const QByteArray& code, quint64 base, ArchHint arch, int maxInsns = 0);
    ControlFlowGraph  buildCFG(const QByteArray& code, quint64 base, ArchHint arch);
    EmulationTrace    emulate(const QByteArray& code, quint64 base, ArchHint arch,
                              int maxInsns = 100000, int timeoutMs = 5000);
    QList<DecryptionStub> findDecryptionStubs(const ControlFlowGraph& cfg);

    FileFormat detectFormat(const QByteArray& head) const;
    // Second-pass classifier with the FULL content + filename: distinguishes MSI
    // installers from OLE2 documents, recognises ISO/scripts/LNK, etc. — things a
    // 64-byte magic peek alone cannot tell apart.
    FileFormat refineFormat(FileFormat base, const QByteArray& data, const QString& filename) const;
    PEHeader   parsePE(const QString& path) const;
    ELFHeader  parseELF(const QString& path) const;

    double     entropyOf(const QByteArray& data) const;
    QStringList extractStrings(const QByteArray& data, int minLen = 6) const;
    QStringList extractIOCs(const QStringList& strings) const;

    bool       detectAntiDebug(const QList<DisasmInsn>& insns) const;
    bool       detectAntiVM(const QList<DisasmInsn>& insns) const;
    bool       detectAntiEmulation(const QList<DisasmInsn>& insns) const;
    QString    detectPolymorphicMarkers(const AnalysisReport& r) const;

    QVariantMap stats() const;

signals:
    void logMessage(const QString& level, const QString& msg);
    void analysisComplete(const AnalysisReport& report);

private:
    bool          loadCapstone();
    bool          loadUnicorn();
    QString       sha256Of(const QByteArray& data) const;
    QString       md5Of(const QByteArray& data) const;
    ArchHint      detectArchFromHeader(const QByteArray& head, FileFormat fmt) const;
    void          augmentReport(AnalysisReport& r, const QByteArray& data);

    mutable QMutex m_mutex;
    bool   m_capstoneOk = false;
    bool   m_unicornOk = false;
    bool   m_liefOk = false;
    qint64 m_filesAnalyzed = 0;
    qint64 m_decryptionStubsFound = 0;
    qint64 m_polymorphicDetected = 0;
};
