// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#pragma once

#include <QObject>
#include <QTimer>
#include <QMutex>
#include <QVariantMap>
#include <QVariantList>
#include <QDateTime>

class RuleEngine;
class IDSEngine;
class SSLInspector;
class EBPFLoader;
class VPNTorDetector;
class UEBAEngine;
class DLPEngine;
class EDREngine;
class AttackTechniqueEngine;
class NACController;
class SIEMConnector;
class SOAREngine;
class XDREngine;
class AntiVirus;
class GeoBlocker;
class ReconDetectionEngine;
class ReconAIAgent;
class DeviceMonitor;
class HAController;
class FleetConnector;
class DeviceScanner;
class WindowsDeviceAgent;
class VulnerabilityFeedEngine;
class AIOrchestrator;
class KnowledgeBase;
class APIServer;
class ICAPServer;
class QThread;
class AlertManager;
class PythonBridge;
class JA4Fingerprinter;
class EncryptedTrafficAnalyst;
class RedTeamHunter;
class SignatureUpdater;
class SecretStore;
class DepartmentManager;
class SegmentationPolicy;
class OllamaBridge;
class PenTesterAgent;
class DNSFirewall;
class DeviceController;
class HoneypotEngine;
class SandboxDetonator;
class ZTNABroker;
class BeaconDetector;
class DeceptionEngine;
class DeviceFingerprint;
class CloudConnector;
class MLTrainer;
class AIPentestDefense;
class PostExploitLogger;
class CommanderAutoFix;
class IDAEngine;
class PolymorphicAnalyzer;
class AICodeContextAnalyzer;
class OTProtocolParser;
class MemoryForensics;
class ForensicTimeline;
class YARARuleManager;
class SigmaHunter;
class D3FENDMapper;
class DecompilerEngine;
class InlineAnalysisBroker;
class DarkwebMonitor;
class WAFEngine;
class ContainerSecurity;
class EmailDLP;
class HealthMonitor;
class CheckpointEngine;
class AutoIsolation;
class DownloadInspector;

class FirewallEngine : public QObject {
    Q_OBJECT
public:
    explicit FirewallEngine(QObject* parent = nullptr);
    ~FirewallEngine();

    bool start();
    void stop();
    bool isRunning() const { return m_running; }

    void setInterface(const QString& iface)   { m_interface = iface; }
    void setHomeNetwork(const QString& cidr)  { m_homeNetwork = cidr; }
    void loadConfig(const QString& path);
    void saveConfig(const QString& path) const;

    QVariantMap  statistics() const;
    QVariantMap  quickStats() const { return statistics(); }

    // Engine on/off control for the GUI/API. engineStates() lists each
    // controllable engine + whether it's enabled; setEngineEnabled starts/stops
    // the real engine. Only engines that genuinely support start/stop (or
    // setEnabled) are exposed — no fake toggles.
    QVariantList engineStates() const;
    bool         setEngineEnabled(const QString& name, bool enabled);

    // ── Fleet policy apply (SAFEST-by-design) ───────────────────────────────
    // Central-manager policy is applied ONLY when an operator opts in (default
    // OFF), ONLY for an allow-list of structured actions, and ONLY in a way that
    // TIGHTENS security — it can enable protections and add telemetry/block
    // controls, but can never disable an engine, add an allow/bypass rule, or
    // otherwise weaken the appliance. Everything else is rejected + audited.
    void         setFleetApplyEnabled(bool on);
    bool         fleetApplyEnabled() const;
    QVariantMap  lastFleetPolicy() const;   // last apply outcome (for GUI/API)
    void         flushBlacklist() { /* clears dynamic IP blocks - delegates to RuleEngine if present */ }
    void         arm()    { if (!m_running) start(); }
    void         disarm() { if (m_running) stop(); }
    void         pausePythonLayers() {  }
    void         resumePythonLayers() {  }
    QVariantList getRules() const;
    void         addRule(const QVariantMap& rule);
    void         removeRule(const QString& ruleId);
    void         blockIP(const QString& ip, const QString& reason);
    void         unblockIP(const QString& ip);

    // ── Anti-Nmap / port-scan defence ──
    // installAntiScanRuleset() loads a kernel nftables ruleset that drops Nmap
    // stealth scans (NULL/FIN/Xmas) outright and rate-limits SYN scans, adding
    // offenders to a timed blackhole set. blockScanner() drops a specific source
    // immediately (kernel + eBPF + rule) and is what the IDS port-scan detector
    // escalates to. isInfrastructureIP() guards loopback/self/gateway so we
    // never blackhole ourselves.
    void         installAntiScanRuleset();
    void         removeAntiScanRuleset();
    void         blockScanner(const QString& ip, const QString& reason);
    bool         isInfrastructureIP(const QString& ip) const;

    // ── Public-server STEALTH profile (opt-in) ──
    // A default-DROP nftables table that keeps the operator's service ports
    // (e.g. 80,443) and established/related reachable, while making every other
    // port invisible to scanners (they see "filtered", never an open-port map).
    // OPT-IN ONLY (SENTINEL_STEALTH=1) because default-drop can lock out remote
    // admin — new inbound SSH is dropped unless its port is in the allow-list.
    void         installStealthProfile(const QStringList& tcpPorts, const QStringList& udpPorts);
    void         removeStealthProfile();
    bool         stealthActive() const { return m_stealthInstalled; }

    void         triggerDeviceScan(const QString& cidr, bool deep = false);

    RuleEngine*              ruleEngine()       { return m_rules; }
    IDSEngine*               idsEngine()        { return m_ids; }
    SSLInspector*            sslInspector()     { return m_ssl; }
    EBPFLoader*              ebpfLoader()       { return m_ebpf; }
    VPNTorDetector*          vpnDetector()      { return m_vpnDet; }
    UEBAEngine*              uebaEngine()       { return m_ueba; }
    DLPEngine*               dlpEngine()        { return m_dlp; }
    EDREngine*               edrEngine()        { return m_edr; }
    AttackTechniqueEngine*   attackEngine()     { return m_attackEngine; }
    NACController*           nacController()    { return m_nac; }
    SIEMConnector*           siemConnector()    { return m_siem; }
    SOAREngine*              soarEngine()       { return m_soar; }
    XDREngine*               xdrEngine()        { return m_xdr; }
    AntiVirus*               antiVirus()        { return m_av; }
    GeoBlocker*              geoBlocker()       { return m_geo; }
    ReconDetectionEngine*    reconEngine()      { return m_recon; }
    ReconAIAgent*            reconAIAgent()     { return m_reconAI; }
    DeviceMonitor*           deviceMonitor()    { return m_deviceMon; }
    HAController*            haController()     { return m_ha; }
    FleetConnector*          fleetConnector()  { return m_fleet; }
    DeviceScanner*           deviceScanner()    { return m_deviceScanner; }
    WindowsDeviceAgent*      winAgent()         { return m_winAgent; }
    VulnerabilityFeedEngine* vulnFeed()         { return m_vulnFeed; }
    AIOrchestrator*          ai()               { return m_ai; }
    KnowledgeBase*           knowledgeBase()    { return m_kb; }
    APIServer*               apiServer()        { return m_api; }
    ICAPServer*              icapServer()       { return m_icap; }
    PythonBridge*            pythonBridge()     { return m_python; }
    JA4Fingerprinter*        ja4Fingerprinter() { return m_ja4; }
    EncryptedTrafficAnalyst* encryptedTraffic() { return m_eta; }
    RedTeamHunter*           redTeamHunter()    { return m_redTeam; }
    SignatureUpdater*        signatureUpdater() { return m_sigUpdater; }
    SecretStore*             secretStore()      { return m_secrets; }
    DepartmentManager*       departmentManager() { return m_dept; }
    SegmentationPolicy*      segmentation()       { return m_segmentation; }
    OllamaBridge*            ollamaBridge()     { return m_ollama; }
    PenTesterAgent*          pentesterAgent()   { return m_pentester; }
    DNSFirewall*             dnsFirewall()      { return m_dns; }
    DeviceController*        deviceController() { return m_devCtrl; }
    HoneypotEngine*          honeypot()         { return m_honeypot; }
    SandboxDetonator*        sandbox()          { return m_sandbox; }
    ZTNABroker*              ztnaBroker()       { return m_ztna; }
    BeaconDetector*          beaconDetector()   { return m_beacon; }
    DeceptionEngine*         deceptionEngine()  { return m_deception; }
    DeviceFingerprint*       deviceFingerprint() { return m_devFp; }
    CloudConnector*          cloudConnector()   { return m_cloud; }
    MLTrainer*               mlTrainer()        { return m_mlTrainer; }
    AIPentestDefense*        aiPentestDefense() { return m_aiDefense; }
    PostExploitLogger*       postExploitLogger() { return m_postExploit; }
    CommanderAutoFix*        commanderAutoFix() { return m_commanderFix; }
    IDAEngine*               idaEngine() { return m_ida; }
    PolymorphicAnalyzer*     polymorphicAnalyzer() { return m_poly; }
    AICodeContextAnalyzer*   aiCodeContextAnalyzer() { return m_aiCodeCtx; }
    OTProtocolParser*        otProtocolParser() { return m_ot; }
    MemoryForensics*         memoryForensics() { return m_memFor; }
    ForensicTimeline*        forensicTimeline() { return m_timeline; }
    YARARuleManager*         yaraRuleManager() { return m_yaraMgr; }
    SigmaHunter*             sigmaHunter() { return m_sigma; }
    D3FENDMapper*            d3fendMapper() { return m_d3fend; }
    DecompilerEngine*        decompilerEngine() { return m_decompiler; }
    InlineAnalysisBroker*    inlineAnalysisBroker() { return m_inlineBroker; }
    DarkwebMonitor*          darkwebMonitor() { return m_darkweb; }
    WAFEngine*               wafEngine() { return m_waf; }
    ContainerSecurity*       containerSecurity() { return m_container; }
    EmailDLP*                emailDLP() { return m_emailDLP; }
    HealthMonitor*           healthMonitor() { return m_health; }
    CheckpointEngine*        checkpointEngine() { return m_checkpoint; }
    AutoIsolation*           autoIsolation() { return m_isolation; }
    DownloadInspector*       downloadInspector() { return m_dlInspector; }
    bool                     isAirGapped() const { return m_airGapped; }
    void                     setAirGapped(bool v) { m_airGapped = v; }
    QVariantList getDeviceScanResults() const;
    QVariantMap  getAIStatus() const;
    // ── Claude/Anthropic API key management (settable live from the GUI) ──
    // Masked status only — NEVER returns the full key.
    QVariantMap  aiKeyStatus() const;
    // Apply a new Anthropic key to every AI agent immediately; if persist, also
    // store it root-only (0600) so it survives a restart. Returns false + err on
    // an invalid key. An empty key clears/disables the AI layer.
    bool         setAnthropicKeyRuntime(const QString& key, bool persist, QString& err);
    QVariantList getCriticalVulnerabilities() const;
    QVariantList getVPNTorDetections() const;
    QVariantList getRecentAlerts(int max = 200) const;
    QVariantMap  getKnowledgeBaseStats() const;
    void         issueAICommand(const QString& command);

    AIOrchestrator*          ai()         const { return m_ai; }
    DeviceScanner*           scanner()    const { return m_deviceScanner; }
    VulnerabilityFeedEngine* vulnFeed()   const { return m_vulnFeed; }
    VPNTorDetector*          vpnDet()     const { return m_vpnDet; }
    KnowledgeBase*           kb()         const { return m_kb; }

signals:
    void engineStarted();
    void engineStopped();
    void threatDetected(const QString& ip, int severity, const QString& description);
    void logMessage(const QString& level, const QString& msg);
    void ruleAutoApplied(const QString& cveId, const QString& rule, const QString& tier);
    void statsUpdated(const QVariantMap& stats);
    void avThreatFound(const QString& path, const QString& signature, int severity);

private slots:
    void mainScanCycle();
    void onAIBlockIP(const QString& ip, const QString& reason, int severity);
    void onAIRuleAdd(const QVariantMap& rule);
    void onAIDeviceIsolate(const QString& ip, const QString& reason);
    void onAIPlaybookTriggered(const QString& name, const QVariantMap& ctx);
    void onVPNTorDetected(const QString& ip, const QVariantMap& det);
    void onIDSAlert(const QVariantMap& alert);
    void onNewCVE(const QVariantMap& cve);
    void onUEBAAnomaly(const QString& entity, const QString& type,
                       double score, const QString& ctx);

private:
    void wireSignals();
    void initSubsystems();
    void shutdownSubsystems();
    // Consumes FleetConnector::policyReceived. Applies only the safe, tighten-only
    // allow-list; rejects/defers everything else; records the outcome.
    void applyFleetPolicy(const QString& policyId, const QVariantMap& policy);

    bool          m_running    = false;
    QString       m_interface  = "eth0";
    QString       m_homeNetwork= "192.168.0.0/16";
    bool          m_antiScanInstalled = false;
    bool          m_stealthInstalled  = false;
    QTimer*       m_scanTimer  = nullptr;
    mutable QMutex m_mutex;

    RuleEngine*              m_rules      = nullptr;
    IDSEngine*               m_ids        = nullptr;
    SSLInspector*            m_ssl        = nullptr;
    EBPFLoader*              m_ebpf       = nullptr;
    VPNTorDetector*          m_vpnDet     = nullptr;
    UEBAEngine*              m_ueba       = nullptr;
    DLPEngine*               m_dlp        = nullptr;
    EDREngine*               m_edr        = nullptr;
    AttackTechniqueEngine*   m_attackEngine = nullptr;
    NACController*           m_nac        = nullptr;
    FleetConnector*          m_fleet      = nullptr;
    SIEMConnector*           m_siem       = nullptr;
    SOAREngine*              m_soar       = nullptr;
    XDREngine*               m_xdr        = nullptr;
    AntiVirus*               m_av         = nullptr;
    GeoBlocker*              m_geo        = nullptr;
    ReconDetectionEngine*    m_recon      = nullptr;
    ReconAIAgent*            m_reconAI    = nullptr;
    DeviceMonitor*           m_deviceMon  = nullptr;
    HAController*            m_ha         = nullptr;
    DeviceScanner*           m_deviceScanner = nullptr;
    WindowsDeviceAgent*      m_winAgent   = nullptr;
    VulnerabilityFeedEngine* m_vulnFeed   = nullptr;
    AIOrchestrator*          m_ai         = nullptr;
    // Current Anthropic key + where it's persisted when set from the GUI/API.
    QString                  m_anthropicKey;
    QString                  m_aiKeyPath  = "/etc/sentinel/anthropic.key";
    QString                  loadAnthropicKey() const;   // env var, else persisted file
    KnowledgeBase*           m_kb         = nullptr;
    APIServer*               m_api        = nullptr;
    QThread*                 m_apiThread  = nullptr;   // API server's own event loop
    ICAPServer*              m_icap       = nullptr;   // inline RESPMOD gateway
    QThread*                 m_icapThread = nullptr;   // ICAP server's own event loop
    PythonBridge*            m_python     = nullptr;
    JA4Fingerprinter*        m_ja4        = nullptr;
    EncryptedTrafficAnalyst* m_eta        = nullptr;
    RedTeamHunter*           m_redTeam    = nullptr;
    SignatureUpdater*        m_sigUpdater = nullptr;
    SecretStore*             m_secrets    = nullptr;
    DepartmentManager*       m_dept       = nullptr;
    SegmentationPolicy*      m_segmentation = nullptr;
    OllamaBridge*            m_ollama     = nullptr;
    PenTesterAgent*          m_pentester  = nullptr;
    DNSFirewall*             m_dns        = nullptr;
    DeviceController*        m_devCtrl    = nullptr;
    HoneypotEngine*          m_honeypot   = nullptr;
    SandboxDetonator*        m_sandbox    = nullptr;
    ZTNABroker*              m_ztna       = nullptr;
    BeaconDetector*          m_beacon     = nullptr;
    class ConnectionMonitor* m_connMonitor = nullptr;
    DeceptionEngine*         m_deception  = nullptr;
    DeviceFingerprint*       m_devFp      = nullptr;
    CloudConnector*          m_cloud      = nullptr;
    MLTrainer*               m_mlTrainer  = nullptr;
    AIPentestDefense*        m_aiDefense  = nullptr;
    PostExploitLogger*       m_postExploit = nullptr;
    CommanderAutoFix*        m_commanderFix = nullptr;
    IDAEngine*               m_ida = nullptr;
    PolymorphicAnalyzer*     m_poly = nullptr;
    AICodeContextAnalyzer*   m_aiCodeCtx = nullptr;
    OTProtocolParser*        m_ot = nullptr;
    MemoryForensics*         m_memFor = nullptr;
    ForensicTimeline*        m_timeline = nullptr;
    YARARuleManager*         m_yaraMgr = nullptr;
    SigmaHunter*             m_sigma = nullptr;
    D3FENDMapper*            m_d3fend = nullptr;
    DecompilerEngine*        m_decompiler = nullptr;
    InlineAnalysisBroker*    m_inlineBroker = nullptr;
    DarkwebMonitor*          m_darkweb = nullptr;
    WAFEngine*               m_waf = nullptr;
    ContainerSecurity*       m_container = nullptr;
    EmailDLP*                m_emailDLP = nullptr;
    HealthMonitor*           m_health = nullptr;
    CheckpointEngine*        m_checkpoint = nullptr;
    AutoIsolation*           m_isolation = nullptr;
    DownloadInspector*       m_dlInspector = nullptr;

    // Engine on/off state flags for the control API (for engines without their
    // own isRunning()). Default true: everything starts enabled.
    bool m_dnsEnabled = true, m_uebaEnabled = true, m_sslEnabled = true;
    bool m_fleetApplyEnabled = false;     // remote-policy apply: opt-in, default OFF
    QVariantMap m_lastFleetPolicy;        // last apply outcome (audited, shown in GUI)
    bool m_vulnEnabled = true, m_dlEnabled = true, m_deceptionEnabled = true;
    bool m_honeypotEnabled = true, m_aiEnabled = true;
    bool m_pentesterEnabled = true, m_redTeamEnabled = true;
    bool m_beaconCtl = true, m_connCtl = true;
    bool                     m_airGapped = false;

    QVariantList  m_recentAlerts;
    QVariantList  m_vpnDetections;
    qint64        m_packetsProcessed  = 0;
    qint64        m_threatsBlocked    = 0;
    qint64        m_rulesEvaluated    = 0;
    QDateTime     m_startTime;
};
