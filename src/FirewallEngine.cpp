// ============================================================================
//  SentinelFirewall v4
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================

#include "FirewallEngine.h"
#include "RuleEngine.h"
#include "IDSEngine.h"
#include "SSLInspector.h"
#include "EBPFLoader.h"
#include "VPNTorDetector.h"
#include "UEBAEngine.h"
#include "DLPEngine.h"
#include "EDREngine.h"
#include "AttackTechniqueEngine.h"
#include "NACController.h"
#include "SIEMConnector.h"
#include "SOAREngine.h"
#include "XDREngine.h"
#include "AntiVirus.h"
#include "GeoBlocker.h"
#include "ReconDetectionEngine.h"
#include "ReconAIAgent.h"
#include "DeviceMonitor.h"
#include "HAController.h"
#include "FleetConnector.h"
#include "DeviceScanner.h"
#include "WindowsDeviceAgent.h"
#include "VulnerabilityFeedEngine.h"
#include "AIOrchestrator.h"
#include "KnowledgeBase.h"
#include "APIServer.h"
#include "ICAPServer.h"
#include "PythonBridge.h"
#include "AlertManager.h"
#include "JA4Fingerprinter.h"
#include "EncryptedTrafficAnalyst.h"
#include "RedTeamHunter.h"
#include "SignatureUpdater.h"
#include "SecretStore.h"
#include "DepartmentManager.h"
#include "SegmentationPolicy.h"
#include "OllamaBridge.h"
#include "PenTesterAgent.h"
#include "DNSFirewall.h"
#include "DeviceController.h"
#include "HoneypotEngine.h"
#include "SandboxDetonator.h"
#include "ZTNABroker.h"
#include "BeaconDetector.h"
#include "ConnectionMonitor.h"
#include "DeceptionEngine.h"
#include "DeviceFingerprint.h"
#include "CloudConnector.h"
#include "MLTrainer.h"
#include "AIPentestDefense.h"
#include "PostExploitLogger.h"
#include "CommanderAutoFix.h"
#include "IDAEngine.h"
#include "PolymorphicAnalyzer.h"
#include "AICodeContextAnalyzer.h"
#include "OTProtocolParser.h"
#include "MemoryForensics.h"
#include "ForensicTimeline.h"
#include "YARARuleManager.h"
#include "SigmaHunter.h"
#include "D3FENDMapper.h"
#include "DecompilerEngine.h"
#include "InlineAnalysisBroker.h"
#include "DarkwebMonitor.h"
#include "WAFEngine.h"
#include "ContainerSecurity.h"
#include "EmailDLP.h"
#include "HealthMonitor.h"
#include "CheckpointEngine.h"
#include "AutoIsolation.h"
#include "DownloadInspector.h"
#include <QThreadPool>
#include <QThread>
#include <QProcess>
#include <functional>
#include <QDir>
#include <QMutexLocker>
#include <QJsonDocument>
#include <QJsonObject>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QRegularExpression>
#include <QElapsedTimer>
#include <QUuid>

FirewallEngine::FirewallEngine(QObject* parent) : QObject(parent)
{
    m_scanTimer = new QTimer(this);
    m_scanTimer->setInterval(4000);
    connect(m_scanTimer, &QTimer::timeout, this, &FirewallEngine::mainScanCycle);
}

FirewallEngine::~FirewallEngine() { stop(); }

bool FirewallEngine::start()
{
    if (m_running) return true;

    // Ensure enough worker threads for concurrent file analysis. Analysis runs
    // on the global QThreadPool (via QtConcurrent); its default size is the CPU
    // core count, which on a 2-core VM is only 2 workers — a couple of slow
    // files (sandbox detonation, archive unpack) can then starve later
    // submissions until they time out. Raise the floor to a sane minimum so
    // concurrent submits still get a thread. (Threads are cheap when idle.)
    {
        QThreadPool* pool = QThreadPool::globalInstance();
        const int desired = qMax(pool->maxThreadCount(), 8);
        pool->setMaxThreadCount(desired);
        emit logMessage("INFO", QString("[Engine] analysis thread pool size = %1").arg(desired));
    }

    emit logMessage("INFO", "╔══════════════════════════════════════════════╗");
    emit logMessage("INFO", "║     SentinelFirewall v4  —  Starting up      ║");
    emit logMessage("INFO", "║     Commander: Claude Opus (Anthropic)        ║");
    emit logMessage("INFO", "╚══════════════════════════════════════════════╝");

    initSubsystems();
    wireSignals();

    if (m_ebpf)    m_ebpf->load(m_interface);
    if (m_ids)     m_ids->start(m_interface);
    if (m_recon)   m_recon->start();
    if (m_reconAI) m_reconAI->start();
    if (m_deviceMon) m_deviceMon->start();
    if (m_ueba)    m_ueba->start();
    if (m_edr)     m_edr->start();
    if (m_attackEngine) m_attackEngine->start();
    if (m_vpnDet)  m_vpnDet->updateTorExitList();
    if (m_vulnFeed)m_vulnFeed->start();
    if (m_python)  m_python->start();
    if (m_api && m_apiThread) {
        // start() must execute ON the API thread so QTcpServer/QTimer get the
        // right thread affinity (a QObject created here would belong to the
        // main thread and its events would never reach the API thread's loop).
        // Blocking call: we want the bind result before continuing, and the
        // API thread is idle at this point so it cannot deadlock.
        bool apiOk = false;
        QMetaObject::invokeMethod(m_api,
                                  [api = m_api]{ return api->start(8443); },
                                  Qt::BlockingQueuedConnection, &apiOk);
        if (!apiOk)
            emit logMessage("ERROR", "[Engine] API server failed to start — see [API] log lines above");
    }
    if (m_icap && m_icapThread) {
        bool icapOk = false;
        QMetaObject::invokeMethod(m_icap,
                                  [icap = m_icap]{ return icap->start(1344); },
                                  Qt::BlockingQueuedConnection, &icapOk);
        if (!icapOk)
            emit logMessage("WARN", "[Engine] ICAP gateway not listening (port 1344 busy?) — "
                                    "inline proxy interception unavailable, endpoint watch still active");
    }
    if (m_ai)      m_ai->start();

    if (m_ollama)    m_ollama->start();
    if (m_pentester) m_pentester->start();
    if (m_dns)       m_dns->start();
    if (m_devCtrl) {
        m_devCtrl->setFirewallEngine(this);
        m_devCtrl->setForensicTimeline(m_timeline);
        m_devCtrl->setPostExploitLogger(m_postExploit);
        m_devCtrl->setXDREngine(m_xdr);
        m_devCtrl->start();
    }
    if (m_honeypot)  {
        m_honeypot->setFirewallEngine(this);
        m_honeypot->setAutoIsolation(m_isolation);
        m_honeypot->setForensicTimeline(m_timeline);
        m_honeypot->setRuleEngine(m_rules);
        m_honeypot->setPostExploitLogger(m_postExploit);
        m_honeypot->enableSSHHoneypot(2222);
        m_honeypot->enableHTTPHoneypot(8080);
        m_honeypot->enableTelnetHoneypot(2323);
        m_honeypot->enableFTPHoneypot(2121);
        m_honeypot->enableMySQLHoneypot(33060);
        m_honeypot->enableSMBHoneypot(4445);
        m_honeypot->enableRDPHoneypot(13389);
        m_honeypot->enableRedisHoneypot(6380);
        m_honeypot->enableElasticHoneypot(9201);
        m_honeypot->enablePostgresHoneypot(54320);
        m_honeypot->start();
    }
    if (m_sandbox)    m_sandbox->start();
    if (m_ztna) {
        m_ztna->setFirewallEngine(this);
        m_ztna->setUEBAEngine(m_ueba);
        m_ztna->setGeoBlocker(m_geo);
        m_ztna->setForensicTimeline(m_timeline);
        m_ztna->setSecretStore(m_secrets);
        m_ztna->setPostExploitLogger(m_postExploit);
        m_ztna->setDeviceFingerprint(m_devFp);
        m_ztna->start();
    }
    if (m_beacon) {
        m_beacon->setFirewallEngine(this);
        m_beacon->setAutoIsolation(m_isolation);
        m_beacon->setForensicTimeline(m_timeline);
        m_beacon->setRuleEngine(m_rules);
        m_beacon->setDNSFirewall(m_dns);
        m_beacon->setJA4Fingerprinter(m_ja4);
        m_beacon->setPostExploitLogger(m_postExploit);
        // Surface beacon detections in the main log (was previously unwired,
        // so [Beacon]/[DNS-Beacon] detection lines never reached the log).
        connect(m_beacon, &BeaconDetector::logMessage, this, &FirewallEngine::logMessage);
        m_beacon->start();
    }
    // Start the live connection feed AFTER the engines it feeds are up.
    if (m_connMonitor) m_connMonitor->start();
    if (m_xdr) {
        m_xdr->setFirewallEngine(this);
        m_xdr->setAutoIsolation(m_isolation);
        m_xdr->setForensicTimeline(m_timeline);
        m_xdr->setPostExploitLogger(m_postExploit);
        m_xdr->setCheckpointEngine(m_checkpoint);
        m_xdr->setSOAREngine(m_soar);
        m_xdr->start();
    }
    if (m_cloud) {
        m_cloud->setFirewallEngine(this);
        m_cloud->setXDREngine(m_xdr);
        m_cloud->setForensicTimeline(m_timeline);
        m_cloud->setPostExploitLogger(m_postExploit);
        m_cloud->setSecretStore(m_secrets);
        m_cloud->start();
    }
    if (m_mlTrainer) {
        m_mlTrainer->setFirewallEngine(this);
        m_mlTrainer->setForensicTimeline(m_timeline);
        m_mlTrainer->setUEBAEngine(m_ueba);
        m_mlTrainer->setPolymorphicAnalyzer(m_poly);
        m_mlTrainer->setBeaconDetector(m_beacon);
        m_mlTrainer->setPythonBridge(m_python);
        m_mlTrainer->start();
    }
    if (m_devFp) {
        m_devFp->setFirewallEngine(this);
        m_devFp->setDeviceScanner(m_deviceScanner);
        m_devFp->setForensicTimeline(m_timeline);
        m_devFp->setXDREngine(m_xdr);
        m_devFp->setJA4Fingerprinter(m_ja4);
        m_devFp->setPostExploitLogger(m_postExploit);
        m_devFp->start();
    }
    if (m_deception) {
        m_deception->setFirewallEngine(this);
        m_deception->setXDREngine(m_xdr);
        m_deception->setForensicTimeline(m_timeline);
        m_deception->setPostExploitLogger(m_postExploit);
        m_deception->setDNSFirewall(m_dns);
        m_deception->start();
    }
    if (m_redTeam)    m_redTeam->start();
    if (m_sigUpdater) m_sigUpdater->start();
    if (m_aiDefense)  m_aiDefense->start();
    if (m_aiCodeCtx)  m_aiCodeCtx->start();
    if (m_poly)       m_poly->start();
    if (m_timeline) {
        m_timeline->setFirewallEngine(this);
        m_timeline->setXDREngine(m_xdr);
        m_timeline->setPostExploitLogger(m_postExploit);
        m_timeline->start();
    }
    if (m_d3fend) {
        m_d3fend->setFirewallEngine(this);
        m_d3fend->setForensicTimeline(m_timeline);
        m_d3fend->setPostExploitLogger(m_postExploit);
        m_d3fend->start();
    }

    if (m_decompiler) {
        m_decompiler->setFirewallEngine(this);
        m_decompiler->setForensicTimeline(m_timeline);
        m_decompiler->setIDAEngine(m_ida);
        m_decompiler->start();
        if (m_aiCodeCtx) m_aiCodeCtx->setDecompilerEngine(m_decompiler);
    }

    if (m_inlineBroker) {
        m_inlineBroker->setFirewallEngine(this);
        m_inlineBroker->setDownloadInspector(m_dlInspector);
        m_inlineBroker->setForensicTimeline(m_timeline);
        m_inlineBroker->setXDREngine(m_xdr);
        m_inlineBroker->setPostExploitLogger(m_postExploit);
        m_inlineBroker->setDepartmentManager(m_dept);
        m_inlineBroker->start();
    }
    if (m_ot)         m_ot->start();
    if (m_memFor)     m_memFor->start();
    if (m_yaraMgr)    m_yaraMgr->start();
    if (m_sigma)      m_sigma->start();
    if (m_darkweb && !m_airGapped) {
        m_darkweb->setFirewallEngine(this);
        m_darkweb->setXDREngine(m_xdr);
        m_darkweb->setForensicTimeline(m_timeline);
        m_darkweb->setPostExploitLogger(m_postExploit);
        m_darkweb->setSecretStore(m_secrets);
        m_darkweb->start();
    }
    if (m_waf)        m_waf->start();
    if (m_container) {
        m_container->setFirewallEngine(this);
        m_container->setAutoIsolation(m_isolation);
        m_container->setForensicTimeline(m_timeline);
        m_container->setPostExploitLogger(m_postExploit);
        m_container->setXDREngine(m_xdr);
        m_container->start();
    }
    if (m_emailDLP)   m_emailDLP->start();
    if (m_checkpoint) {
        m_checkpoint->start();
        m_checkpoint->createFirewallCheckpoint("initial baseline at firewall startup");
    }
    if (m_isolation)  m_isolation->start();
    if (m_dlInspector) m_dlInspector->start();
    if (m_health)     m_health->start();
    if (m_commanderFix) m_commanderFix->start();

    if (m_xdr) {
        if (m_beacon) {
            connect(m_beacon, &BeaconDetector::c2BeaconDetected, this,
                [this](const C2Beacon& b) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = b.id;
                    e.sourceEngine = "BeaconDetector";
                    e.eventType    = "c2_beacon";
                    e.severity     = (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2) ? "CRITICAL" :
                                     (b.verdict == BeaconVerdict::SUSPICIOUS) ? "HIGH" : "MEDIUM";
                    e.srcIp        = b.srcIp;
                    e.dstIp        = b.dstIp;
                    e.dstPort      = b.dstPort;
                    e.tlsJa4       = b.tlsJa4;
                    e.tlsJa3       = b.tlsJa3;
                    if (!b.domainsContacted.isEmpty()) e.domain = b.domainsContacted.first();
                    e.mitreTactics    = QStringList() << "Command and Control";
                    e.mitreTechniques = QStringList() << "T1071";
                    e.phase = KillChainPhase::COMMAND_AND_CONTROL;
                    e.description = QString("C2 beacon: %1 (score=%2)")
                        .arg(b.suspectedFamily).arg(b.beaconScore, 0, 'f', 2);
                    e.ts = b.detectedAt;
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_honeypot) {
            connect(m_honeypot, &HoneypotEngine::connectionDetected, this,
                [this](const HoneypotEvent& h) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = h.id;
                    e.sourceEngine = "HoneypotEngine";
                    e.eventType    = "honeypot_session";
                    e.severity     = (!h.username.isEmpty()) ? "HIGH" :
                                     (h.commandsTried.size() > 3) ? "MEDIUM" : "LOW";
                    e.srcIp        = h.srcIp;
                    e.dstPort      = h.dstPort;
                    e.user         = h.username;
                    e.mitreTactics = QStringList() << "Reconnaissance";
                    if (!h.username.isEmpty()) e.mitreTactics.append("Credential Access");
                    e.mitreTechniques = QStringList() << "T1595";
                    if (!h.username.isEmpty()) e.mitreTechniques.append("T1110");
                    e.phase = h.username.isEmpty() ? KillChainPhase::RECON
                                                    : KillChainPhase::CREDENTIAL_ACCESS;
                    e.description = QString("Honeypot %1 session - %2 cmds%3")
                        .arg(h.protocol).arg(h.commandsTried.size())
                        .arg(h.username.isEmpty() ? "" : QString(" creds=%1").arg(h.username));
                    e.ts = h.ts;
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_dlInspector) {
            connect(m_dlInspector, &DownloadInspector::verdictReached, this,
                [this](const InspectedDownload& d) {
                    if (!m_xdr) return;
                    if (d.verdict == DownloadVerdict::ALLOWED ||
                        d.verdict == DownloadVerdict::MONITOR) return;
                    XDREvent e;
                    e.id = d.id;
                    e.sourceEngine = "DownloadInspector";
                    e.eventType    = "malicious_download";
                    e.severity     = (d.verdict == DownloadVerdict::MALICIOUS_AUTO_REMOVED) ? "CRITICAL" :
                                     (d.verdict == DownloadVerdict::BLOCKED) ? "HIGH" : "MEDIUM";
                    e.srcIp        = d.sourceIp;
                    e.fileHash     = d.sha256;
                    e.filePath     = d.filePath;
                    if (!d.extractedDomains.isEmpty()) e.domain = d.extractedDomains.first();
                    if (!d.extractedIPs.isEmpty()) e.dstIp = d.extractedIPs.first();
                    e.mitreTactics    = QStringList() << "Initial Access" << "Execution";
                    e.mitreTechniques = d.mitreTechniques;
                    if (e.mitreTechniques.isEmpty())
                        e.mitreTechniques << "T1566";
                    e.phase = KillChainPhase::INITIAL_ACCESS;
                    e.description = QString("Malicious file %1 (family=%2 score=%3)")
                        .arg(d.fileName, d.family.isEmpty() ? "unknown" : d.family)
                        .arg(d.maliciousScore, 0, 'f', 2);
                    e.ts = d.verdictAt;
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_ids) {
            connect(m_ids, &IDSEngine::alertGenerated, this,
                [this](const IDSAlert& a) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                    e.sourceEngine = "IDSEngine";
                    e.eventType    = "ids_alert";
                    QString sev;
                    switch (a.severity) {
                        case AlertSeverity::CRITICAL: sev = "CRITICAL"; break;
                        case AlertSeverity::HIGH:     sev = "HIGH"; break;
                        case AlertSeverity::MEDIUM:   sev = "MEDIUM"; break;
                        default:                      sev = "LOW";
                    }
                    e.severity     = sev;
                    e.srcIp        = a.srcIP;
                    e.dstIp        = a.dstIP;
                    e.dstPort      = a.dstPort;
                    if (!a.mitreTechnique.isEmpty()) e.mitreTechniques << a.mitreTechnique;
                    e.description  = QString("[%1] %2").arg(a.ruleId, a.message);
                    e.ts = a.timestamp.isValid() ? a.timestamp : QDateTime::currentDateTimeUtc();
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_ztna) {
            connect(m_ztna, &ZTNABroker::accessDenied, this,
                [this](const QString& user, const QString& reason) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                    e.sourceEngine = "ZTNABroker";
                    e.eventType    = "ztna_denial";
                    e.severity     = "MEDIUM";
                    e.user         = user;
                    e.mitreTactics    = QStringList() << "Initial Access";
                    e.mitreTechniques = QStringList() << "T1078";
                    e.phase = KillChainPhase::INITIAL_ACCESS;
                    e.description = QString("ZTNA denial - %1").arg(reason);
                    e.ts = QDateTime::currentDateTimeUtc();
                    m_xdr->ingestStructuredEvent(e);
                });
            connect(m_ztna, &ZTNABroker::postureViolation, this,
                [this](const QString& deviceId, const QString& failedCheck) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                    e.sourceEngine = "ZTNABroker";
                    e.eventType    = "posture_violation";
                    e.severity     = "MEDIUM";
                    e.hostname     = deviceId;
                    e.mitreTactics    = QStringList() << "Defense Evasion";
                    e.phase = KillChainPhase::DEFENSE_EVASION;
                    e.description = QString("Device posture failed: %1").arg(failedCheck);
                    e.ts = QDateTime::currentDateTimeUtc();
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_ueba) {
            connect(m_ueba, &UEBAEngine::anomalyDetected, this,
                [this](const QString& entity, const QString& type, double score, const QString& context) {
                    if (!m_xdr) return;
                    if (score < 0.5) return;
                    XDREvent e;
                    e.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                    e.sourceEngine = "UEBAEngine";
                    e.eventType    = "ueba_anomaly";
                    e.severity     = score > 0.8 ? "HIGH" : "MEDIUM";
                    QHostAddress addr(entity);
                    if (!addr.isNull()) e.srcIp = entity;
                    else e.user = entity;
                    e.mitreTactics    = QStringList() << "Discovery";
                    e.phase = KillChainPhase::DISCOVERY;
                    e.description = QString("UEBA %1 anomaly score=%2 - %3")
                        .arg(type).arg(score, 0, 'f', 2).arg(context);
                    e.ts = QDateTime::currentDateTimeUtc();
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        if (m_poly) {
            connect(m_poly, &PolymorphicAnalyzer::maliciousDetected, this,
                [this](const PolymorphicVerdict& v) {
                    if (!m_xdr) return;
                    XDREvent e;
                    e.id = v.reportId.isEmpty()
                        ? QUuid::createUuid().toString(QUuid::WithoutBraces).left(12)
                        : v.reportId;
                    e.sourceEngine = "PolymorphicAnalyzer";
                    e.eventType    = v.isAIGenerated ? "ai_generated_malware" : "polymorphic_malware";
                    e.severity     = v.maliciousScore > 0.85 ? "CRITICAL" :
                                     v.maliciousScore > 0.65 ? "HIGH" : "MEDIUM";
                    e.fileHash     = v.sha256;
                    e.mitreTactics    = v.mitreTactics;
                    e.mitreTechniques = v.mitreTechniques;
                    if (e.mitreTechniques.isEmpty()) e.mitreTechniques << "T1027";
                    e.phase = KillChainPhase::EXECUTION;
                    e.description = QString("Polymorphic %1 family=%2 score=%3 ai=%4")
                        .arg(v.variant.isEmpty() ? "sample" : v.variant)
                        .arg(v.family.isEmpty() ? "unknown" : v.family)
                        .arg(v.maliciousScore, 0, 'f', 2)
                        .arg(v.isAIGenerated ? "yes" : "no");
                    e.ts = QDateTime::currentDateTimeUtc();
                    m_xdr->ingestStructuredEvent(e);
                });
        }
        emit logMessage("INFO", "[XDR] Ingest wired: 7 detection engines forwarding to correlation graph");
    }

    if (m_mlTrainer) {
        if (m_ueba) {
            connect(m_ueba, &UEBAEngine::anomalyDetected, this,
                [this](const QString& entity, const QString& type, double score, const QString& context) {
                    if (!m_mlTrainer) return;
                    TrainingExample ex;
                    ex.id = QUuid::createUuid().toString(QUuid::WithoutBraces).left(12);
                    ex.modelType = "ueba_anomaly";
                    ex.sourceEngine = "UEBAEngine";
                    ex.features["anomaly_score"] = score;
                    QHostAddress addr(entity);
                    ex.features["is_ip_entity"] = addr.isNull() ? 0.0 : 1.0;
                    ex.features["entity_length"] = entity.length();
                    ex.features["context_length"] = context.length();
                    int hour = QDateTime::currentDateTimeUtc().time().hour();
                    ex.features["hour_of_day"] = hour;
                    ex.features["is_business_hours"] = (hour >= 6 && hour < 22) ? 1.0 : 0.0;
                    ex.features["type_hash"] = qHash(type) % 1000;
                    ex.label = score > 0.7 ? 1 : 0;
                    ex.addedAt = QDateTime::currentDateTimeUtc();
                    m_mlTrainer->addTrainingExample(ex);
                });
        }
        if (m_beacon) {
            connect(m_beacon, &BeaconDetector::c2BeaconDetected, this,
                [this](const C2Beacon& b) {
                    if (!m_mlTrainer) return;
                    TrainingExample ex;
                    ex.id = b.id;
                    ex.modelType = "beacon_classifier";
                    ex.sourceEngine = "BeaconDetector";
                    ex.features["jitter_ratio"]        = b.jitterRatio;
                    ex.features["autocorr_peak"]       = b.autocorrelationPeak;
                    ex.features["autocorr_lag_ms"]     = b.autocorrelationPeakLagMs;
                    ex.features["interval_mean_ms"]    = b.intervalMean;
                    ex.features["interval_stddev_ms"]  = b.intervalStddev;
                    ex.features["coefficient_var"]     = b.coefficientOfVariation;
                    ex.features["chi_sq_stat"]         = b.chiSquaredStat;
                    ex.features["chi_sq_pvalue"]       = b.chiSquaredPValue;
                    ex.features["dga_score"]           = b.dgaScore;
                    ex.features["dns_tunnel_signals"] = b.dnsTunnelSignals;
                    ex.features["sample_count"]        = b.sampleCount;
                    ex.features["dst_port"]            = b.dstPort;
                    ex.features["has_ja4"]             = b.tlsJa4.isEmpty() ? 0.0 : 1.0;
                    ex.label = (b.verdict == BeaconVerdict::HIGH_CONFIDENCE_C2 ||
                                  b.verdict == BeaconVerdict::SUSPICIOUS) ? 1 : 0;
                    ex.addedAt = QDateTime::currentDateTimeUtc();
                    m_mlTrainer->addTrainingExample(ex);
                });
        }
        if (m_poly) {
            connect(m_poly, &PolymorphicAnalyzer::maliciousDetected, this,
                [this](const PolymorphicVerdict& v) {
                    if (!m_mlTrainer) return;
                    TrainingExample ex;
                    ex.id = v.reportId.isEmpty()
                        ? QUuid::createUuid().toString(QUuid::WithoutBraces).left(12)
                        : v.reportId;
                    ex.modelType = "malware_rf";
                    ex.sourceEngine = "PolymorphicAnalyzer";
                    ex.features["malicious_score"]   = v.maliciousScore;
                    ex.features["confidence"]        = v.confidence;
                    ex.features["is_polymorphic"]    = v.isPolymorphic ? 1.0 : 0.0;
                    ex.features["is_metamorphic"]    = v.isMetamorphic ? 1.0 : 0.0;
                    ex.features["is_packed"]         = v.isPacked ? 1.0 : 0.0;
                    ex.features["is_fileless"]       = v.isFileless ? 1.0 : 0.0;
                    ex.features["is_lolbin"]         = v.isLOLBin ? 1.0 : 0.0;
                    ex.features["is_byovd"]          = v.isBYOVD ? 1.0 : 0.0;
                    ex.features["is_ai_generated"]   = v.isAIGenerated ? 1.0 : 0.0;
                    ex.features["mitre_tech_count"]  = v.mitreTechniques.size();
                    ex.features["iocs_count"]        = v.iocsDerived.size();
                    ex.features["yara_rules_count"]  = v.yaraRulesGenerated.size();
                    ex.label = v.isMalicious ? 1 : 0;
                    ex.addedAt = QDateTime::currentDateTimeUtc();
                    m_mlTrainer->addTrainingExample(ex);
                });
        }
        emit logMessage("INFO", "[MLTrainer] Ingest wired: 3 detection engines (UEBA, Beacon, Polymorphic) feeding training examples");
    }

    m_scanTimer->start();
    m_running  = true;
    m_startTime= QDateTime::currentDateTime();

    // Kernel-level anti-Nmap defence (drops stealth scans + rate-limits SYN
    // scans before they even reach the engines). Best-effort: degrades cleanly
    // if nft is missing.
    installAntiScanRuleset();

    // Optional PUBLIC-SERVER STEALTH profile — opt-in only. A default-DROP table
    // would lock out a misconfigured remote admin, so it is OFF unless explicitly
    // enabled with SENTINEL_STEALTH=1. Ports come from SENTINEL_STEALTH_PORTS
    // (comma-separated TCP, default "80,443" so a website/portal stays reachable).
    if (qEnvironmentVariableIntValue("SENTINEL_STEALTH") == 1) {
        const QString portsCsv = qEnvironmentVariable("SENTINEL_STEALTH_PORTS", QStringLiteral("80,443"));
        QStringList tcp;
        for (const QString& p : portsCsv.split(',', Qt::SkipEmptyParts))
            tcp << p.trimmed();
        installStealthProfile(tcp, {});
    }

    // Fleet connector last — its first heartbeat then carries full subsystem status.
    if (m_fleet) m_fleet->start();

    emit engineStarted();
    emit logMessage("INFO", "[Engine] All subsystems online. Claude AI commander active.");
    return true;
}

void FirewallEngine::stop()
{
    if (!m_running) return;
    m_running = false;
    m_scanTimer->stop();
    removeAntiScanRuleset();
    removeStealthProfile();   // tear down default-DROP on clean stop so a stopped service can't lock out admin
    if (m_ai)      m_ai->stop();
    if (m_ids)     m_ids->stop();
    if (m_ueba)    m_ueba->stop();
    if (m_edr)     m_edr->stop();
    if (m_vulnFeed)m_vulnFeed->stop();
    if (m_python)  m_python->stop();
    if (m_api && m_apiThread && m_apiThread->isRunning()) {
        // stop() touches the QTcpServer/sockets, which live on the API thread —
        // run it there. Blocking so the port is released before we return.
        QMetaObject::invokeMethod(m_api, [api = m_api]{ api->stop(); },
                                  Qt::BlockingQueuedConnection);
    }
    if (m_icap && m_icapThread && m_icapThread->isRunning()) {
        QMetaObject::invokeMethod(m_icap, [icap = m_icap]{ icap->stop(); },
                                  Qt::BlockingQueuedConnection);
    }
    if (m_pentester) m_pentester->stop();
    if (m_ollama)    m_ollama->stop();
    if (m_dns)       m_dns->stop();
    if (m_honeypot)  m_honeypot->stop();
    if (m_sandbox)   m_sandbox->stop();
    if (m_beacon)    m_beacon->stop();
    if (m_connMonitor) m_connMonitor->stop();
    if (m_cloud)     m_cloud->stop();
    if (m_mlTrainer) m_mlTrainer->stop();
    if (m_deception) m_deception->stop();
    if (m_redTeam)   m_redTeam->stop();
    if (m_sigUpdater) m_sigUpdater->stop();
    if (m_aiDefense) m_aiDefense->stop();
    if (m_aiCodeCtx) m_aiCodeCtx->stop();
    if (m_poly)      m_poly->stop();
    if (m_timeline)  m_timeline->stop();
    if (m_d3fend)    m_d3fend->stop();
    if (m_decompiler) m_decompiler->stop();
    if (m_inlineBroker) m_inlineBroker->stop();
    if (m_ot)        m_ot->stop();
    if (m_memFor)    m_memFor->stop();
    if (m_yaraMgr)   m_yaraMgr->stop();
    if (m_sigma)     m_sigma->stop();
    if (m_darkweb)   m_darkweb->stop();
    if (m_waf)       m_waf->stop();
    if (m_container) m_container->stop();
    if (m_emailDLP)  m_emailDLP->stop();
    if (m_health)    m_health->stop();
    if (m_dlInspector) m_dlInspector->stop();
    if (m_isolation) m_isolation->stop();
    if (m_checkpoint) m_checkpoint->stop();
    if (m_commanderFix) m_commanderFix->stop();
    shutdownSubsystems();
    emit engineStopped();
    emit logMessage("INFO", "[Engine] Shutdown complete.");
}

void FirewallEngine::initSubsystems()
{
    
    QDir().mkpath("/var/log/sentinel");
    QDir().mkpath("/var/lib/sentinel");
    QDir().mkpath("/etc/sentinel");

    m_kb         = new KnowledgeBase("/var/lib/sentinel/knowledge.json", this);

    m_rules      = new RuleEngine(this);
    m_ebpf       = new EBPFLoader(this);
    m_geo        = new GeoBlocker(this);
    m_recon      = new ReconDetectionEngine(this);
    m_deviceMon  = new DeviceMonitor(this);

    m_ids        = new IDSEngine(this);
    m_ids->setMode(IDSEngine::Mode::PASSIVE_IDS);
    m_ids->setHomeNetwork(m_homeNetwork);
    m_ssl        = new SSLInspector(this);
    m_vpnDet     = new VPNTorDetector(this);
    m_ueba       = new UEBAEngine(this);
    m_edr        = new EDREngine(this);
    m_attackEngine = new AttackTechniqueEngine(this);
    m_dlp        = new DLPEngine(this);
    m_av         = new AntiVirus(this);

    m_nac        = new NACController(this);

    m_siem       = new SIEMConnector(this);
    m_siem->setConfigPath("/etc/sentinel/siem.json");   // persisted SIEM targets (0600)
    m_siem->loadTargets();                               // restore operator-configured targets
    m_soar       = new SOAREngine(this);
    m_xdr        = new XDREngine(this);
    m_ha         = new HAController(this);

    // Central-managed fleet (enterprise/ministry). Dormant unless SENTINEL_FLEET_URL
    // is set. Ships health/telemetry up to the manager; policy-apply is a separate,
    // validated path (see FleetConnector::policyReceived).
    m_fleet      = new FleetConnector(this);
    m_fleet->setConfigPath("/etc/sentinel/fleet.json");
    m_fleet->setManagerUrl(qEnvironmentVariable("SENTINEL_FLEET_URL").trimmed());
    m_fleet->setEnrollmentToken(qEnvironmentVariable("SENTINEL_FLEET_TOKEN").trimmed());
    if (qEnvironmentVariableIsSet("SENTINEL_FLEET_NOVERIFY")) m_fleet->setVerifyTls(false);
    m_fleet->setStatusProvider([this]() { return statistics(); });
    connect(m_fleet, &FleetConnector::logMessage, this, &FirewallEngine::logMessage);
    // Remote-policy apply: opt-in (default OFF), and even when on it can only TIGHTEN.
    m_fleetApplyEnabled = (qEnvironmentVariableIntValue("SENTINEL_FLEET_APPLY") != 0);
    connect(m_fleet, &FleetConnector::policyReceived, this,
            [this](const QString& id, const QVariantMap& p) { applyFleetPolicy(id, p); });

    m_deviceScanner = new DeviceScanner(this);
    m_winAgent      = new WindowsDeviceAgent(this);

    m_vulnFeed   = new VulnerabilityFeedEngine(this);

    m_winAgent->setCVEChecker([this](const QString& product, const QString& version) {
        QStringList cves;
        if (!m_vulnFeed) return cves;
        for (const CVEEntry& e : m_vulnFeed->getAffecting(product, version))
            cves.append(e.id + " (CVSS " + QString::number(e.cvssV3,'f',1) + ")");
        return cves;
    });

    m_ai         = new AIOrchestrator(this);

    // All AI agents are Claude — one key, resolved once (env var, else the
    // GUI-persisted key file) and shared by every agent. Settable live from the
    // GUI via setAnthropicKeyRuntime() so the operator never has to touch systemd.
    m_anthropicKey = loadAnthropicKey();
    m_ai->setAnthropicKey(m_anthropicKey);
    // Orchestrator safety defaults: autonomous actions are allowed but bounded.
    // The AI can act (block/isolate/patch-safe-keys) so the system is functional,
    // but every action is rate-limited and written to the audit log, and a kill
    // switch can disable all actions instantly via the API. Operators who want
    // a recommend-only posture can flip actions off and the AI will still
    // analyze + log what it WOULD have done.
    m_ai->setAutonomousActionsEnabled(true);
    m_ai->setMaxActionsPerMinute(20);
    m_ai->setAuditLogPath("/var/log/sentinel/ai-actions.jsonl");

    // ACTIVE-DEBUG fix (API server not responding): the server used to share
    // the MAIN event loop, where heavy startup work (VulnFeed CVE burst,
    // Suricata rule tar extraction, the PythonBridge processEvents busy-loop)
    // starved it — curl could complete the TCP handshake (kernel backlog), but
    // incomingConnection/readyRead never fired, so the GUI sat at "connecting"
    // forever. The server now lives on its OWN QThread with its own event
    // loop: accept, TLS handshake, parsing and route dispatch all run there,
    // so the API answers regardless of what blocks the main thread.
    // NOTE: APIServer must be parentless to be movable across threads;
    // FirewallEngine tears it down explicitly in shutdownSubsystems().
    // Route handlers now execute on the API thread — anything they touch on
    // the engine side must be (and is) mutex-guarded or read-only.
    m_api        = new APIServer(this /* engine */, nullptr /* no parent */);
    m_apiThread  = new QThread(this);
    m_apiThread->setObjectName("sentinel-api");
    m_api->moveToThread(m_apiThread);
    m_apiThread->start();

    // Inline ICAP RESPMOD gateway — same own-thread model as the API server.
    // Parentless so it can be moved across threads; torn down explicitly.
    m_icap       = new ICAPServer(this /* engine */, nullptr /* no parent */);
    m_icapThread = new QThread(this);
    m_icapThread->setObjectName("sentinel-icap");
    m_icap->moveToThread(m_icapThread);
    m_icapThread->start();

    m_python     = new PythonBridge(this);

    m_ja4        = new JA4Fingerprinter(this);
    m_ja4->openIdentificationDB("/var/lib/sentinel/ja4_db.sqlite");

    m_eta        = new EncryptedTrafficAnalyst(this);
    // NOTE: intentionally NOT started. EncryptedTrafficAnalyst::ingestPacket
    // needs per-packet lengths + direction, which require real packet capture
    // (pcap/AF_PACKET) that this build does not have. ConnectionMonitor only
    // sees connection-level data from /proc/net/tcp, which cannot feed it
    // meaningfully. Wiring it to a zero-length feed would produce fake results,
    // so it stays dormant until a real packet source exists (roadmap).
    m_redTeam    = new RedTeamHunter(this);
    m_sigUpdater = new SignatureUpdater(this);
    m_secrets    = new SecretStore("/var/lib/sentinel/secrets.enc", this);
    m_dept       = new DepartmentManager(this);
    m_segmentation = new SegmentationPolicy(this);
    m_segmentation->seedDefaultEnterpriseLayout();   // demonstrable default; operator overrides
    m_dept->setFirewallEngine(this);
    m_dept->setForensicTimeline(m_timeline);
    m_dept->setXDREngine(m_xdr);
    m_dept->start();

    m_ollama     = new OllamaBridge(this);
    m_ollama->setEndpoint("http://127.0.0.1:11434");
    m_ollama->setModel("llama3.1:70b");
    m_ollama->setTeachingDataPath("/var/lib/sentinel/ollama_teaching.jsonl");

    m_pentester  = new PenTesterAgent(this);
    m_pentester->setOllamaBridge(m_ollama);
    m_pentester->setFirewallEngine(this);
    m_pentester->setCycleInterval(900);
    m_pentester->setAnthropicKey(m_anthropicKey);
    // Surface its self-audit reasoning in the main log (was previously unwired).
    connect(m_pentester, &PenTesterAgent::logMessage, this, &FirewallEngine::logMessage);

    if (m_ai) m_ai->setOllamaBridge(m_ollama);
    if (m_redTeam) {
        m_redTeam->setOllamaBridge(m_ollama);
        m_redTeam->setScanIntervalSec(3600);
        // Auto-remediate is OFF by default: RedTeamHunter's remediation applies
        // kernel sysctl changes, which should be a deliberate operator choice,
        // not a silent autonomous action. Enable via config if desired.
        m_redTeam->setAutoRemediate(false);
        // Surface its self-audit findings in the main log (was previously unwired).
        connect(m_redTeam, &RedTeamHunter::logMessage, this, &FirewallEngine::logMessage);
        // ── AI wiring (was entirely DEAD — the self-audit half never reached Claude
        // and findings drove no action; only logMessage was connected). Critical
        // findings now raise a CRIT alert AND are sent to Claude for analysis;
        // explicit rule/block requests reuse the SAME guarded handlers as the
        // orchestrator. Config-patch stays manual (auto-remediate is off).
        connect(m_redTeam, &RedTeamHunter::criticalFindingDetected, this,
                [this](const RedTeamFinding& f){
                    emit logMessage("CRIT", QString("[RedTeam] CRITICAL: %1 (%2) — %3")
                        .arg(f.title, f.affectedComponent, f.remediation));
                    if (m_ai)
                        // Kill-chain COA framing: analyse the weakness like a defender —
                        // which phase an attacker exploits it in, which MITRE technique,
                        // and the earliest-link DETECT/DENY/DISRUPT fix.
                        issueAICommand(QString(
                            "RedTeam self-audit found a CRITICAL posture weakness in %1: %2. Scenario: %3. "
                            "Analyse as a defender: which Cyber Kill Chain phase would an attacker exploit "
                            "this in, which MITRE technique, the real-world risk, and the safest "
                            "DETECT/DENY/DISRUPT course of action to break the chain at the earliest link.")
                            .arg(f.affectedComponent, f.description, f.scenario));
                });
        connect(m_redTeam, &RedTeamHunter::requestAIAnalysis, this,
                [this](const QVariantMap& finding){
                    if (!m_ai) return;
                    const QString t = finding.value("title", finding.value("id", "posture finding")).toString();
                    issueAICommand("Analyse this firewall self-audit finding through the Cyber Kill Chain "
                        "(attacker phase + MITRE technique) and recommend the safest earliest-link "
                        "DETECT/DENY/DISRUPT fix: " + t);
                });
        // requestAddRule only fires from RedTeamHunter::autoRemediate(), which is
        // gated on setAutoRemediate(false) above — so this is wired but intentionally
        // inert until an operator enables auto-remediation. (requestBlockIP is NOT
        // wired: RedTeamHunter audits the host's own posture and never emits it.)
        connect(m_redTeam, &RedTeamHunter::requestAddRule, this, &FirewallEngine::onAIRuleAdd);
    }

    m_dns        = new DNSFirewall(this);
    m_devCtrl    = new DeviceController(this);
    m_honeypot   = new HoneypotEngine(this);
    m_sandbox    = new SandboxDetonator(this);
    m_ztna       = new ZTNABroker(this);
    m_beacon     = new BeaconDetector(this);
    m_deception  = new DeceptionEngine(this);
    m_devFp      = new DeviceFingerprint(this);
    m_cloud      = new CloudConnector(this);
    m_mlTrainer  = new MLTrainer(this);

    // ConnectionMonitor is the LIVE DATA SOURCE for the network-behavioral
    // engines. BeaconDetector/UEBAEngine/SSLInspector have real analysis logic
    // but no feed; this polls /proc/net/tcp and routes observed connections to
    // them. Without it, those engines analyze empty tables.
    m_connMonitor = new ConnectionMonitor(this);
    m_connMonitor->setFirewallEngine(this);
    m_connMonitor->setBeaconDetector(m_beacon);
    m_connMonitor->setUEBAEngine(m_ueba);
    m_connMonitor->setSSLInspector(m_ssl);
    connect(m_connMonitor, &ConnectionMonitor::logMessage, this, &FirewallEngine::logMessage);

    m_aiDefense  = new AIPentestDefense(this);
    m_aiDefense->setFirewallEngine(this);
    m_aiDefense->setOllamaBridge(m_ollama);
    m_aiDefense->setEnableTarPit(true);
    m_aiDefense->setEnableCounterInjection(true);
    m_aiDefense->setEnableHoneypotResponses(true);
    m_aiDefense->setBlockThreshold(0.75);
    // Surface its alerts in the main log (was unwired → every [AIDefense] alert was
    // emitted into the void) and ENFORCE its block decision (was log-only → a
    // detected AI-pentest actor was never actually cut off at the firewall).
    connect(m_aiDefense, &AIPentestDefense::logMessage, this, &FirewallEngine::logMessage);
    connect(m_aiDefense, &AIPentestDefense::actorBlockRequested, this,
            [this](const QString& ip, const QString& reason){ onAIBlockIP(ip, reason, 4); });

    m_postExploit = new PostExploitLogger(this);
    m_postExploit->setLogPath("/var/lib/sentinel/post_exploit_findings.json");
    m_postExploit->setFirewallEngine(this);
    m_postExploit->setXDREngine(m_xdr);
    m_postExploit->setForensicTimeline(m_timeline);
    m_postExploit->start();

    m_ida = new IDAEngine(this);

    m_aiCodeCtx = new AICodeContextAnalyzer(this);
    m_aiCodeCtx->setIDAEngine(m_ida);
    m_aiCodeCtx->setPostExploitLogger(m_postExploit);
    m_aiCodeCtx->setOllamaBridge(m_ollama);
    m_aiCodeCtx->setSuspicionBlockThreshold(0.55);

    m_poly = new PolymorphicAnalyzer(this);
    m_poly->setIDAEngine(m_ida);
    m_poly->setOllamaBridge(m_ollama);
    m_poly->setFirewallEngine(this);
    m_poly->setPostExploitLogger(m_postExploit);
    m_poly->setAnthropicKey(m_anthropicKey);
    m_poly->setMaliciousScoreBlockThreshold(0.70);

    // NEW AI agent: pre-attack analyst on top of ReconDetectionEngine. Reasons
    // about a source's recon profile via the Cyber Kill Chain to predict and
    // (on a confirmed imminent attacker) pre-emptively, guardedly block it.
    m_reconAI = new ReconAIAgent(this);
    m_reconAI->setAnthropicKey(m_anthropicKey);
    m_reconAI->setFirewallEngine(this);
    m_reconAI->setOllamaBridge(m_ollama);

    if (m_sandbox) {
        m_sandbox->setIDAEngine(m_ida);
        m_sandbox->setPolymorphicAnalyzer(m_poly);
        m_sandbox->setAICodeContextAnalyzer(m_aiCodeCtx);
        m_sandbox->setSandboxRoot("/var/lib/sentinel/sandbox");
        m_sandbox->setRuntimeTimeoutSec(8);
        // Contained "simulated internet": connect-intent is captured via strace
        // (nothing leaves the box); pair with a host INetSim/FakeNet sink for L7
        // C2 detail. Never real egress by default.
        m_sandbox->setNetworkMode(SandboxNetMode::Simulated);
    }

    m_commanderFix = new CommanderAutoFix(this);
    m_commanderFix->setPostExploitLogger(m_postExploit);
    m_commanderFix->setFirewallEngine(this);
    m_commanderFix->setOllamaBridge(m_ollama);
    m_commanderFix->setAnthropicKey(m_anthropicKey);
    m_commanderFix->setCheckIntervalSec(60);
    // Surface the auto-fixer in the main log — its signals were never connected, so
    // it was reading findings, asking Claude, and applying shell/nft/sysctl/apt
    // changes to the host INVISIBLY. Now every attempt is auditable.
    connect(m_commanderFix, &CommanderAutoFix::logMessage, this, &FirewallEngine::logMessage);
    connect(m_commanderFix, &CommanderAutoFix::fixApplied, this,
            [this](const QString& id, const QString& desc){
                emit logMessage("WARN", QString("[Commander-AutoFix] APPLIED fix for %1: %2").arg(id, desc)); });
    connect(m_commanderFix, &CommanderAutoFix::fixFailed, this,
            [this](const QString& id, const QString& reason){
                emit logMessage("INFO", QString("[Commander-AutoFix] could not fix %1: %2").arg(id, reason)); });

    if (m_pentester) m_pentester->setPostExploitLogger(m_postExploit);

    m_timeline = new ForensicTimeline(this);
    m_d3fend   = new D3FENDMapper(this);
    m_decompiler = new DecompilerEngine(this);
    m_inlineBroker = new InlineAnalysisBroker(this);

    m_ot = new OTProtocolParser(this);
    m_ot->setProtectMode(true);

    m_memFor = new MemoryForensics(this);

    m_yaraMgr = new YARARuleManager(this);

    m_sigma = new SigmaHunter(this);
    m_sigma->setForensicTimeline(m_timeline);

    m_darkweb = new DarkwebMonitor(this);

    m_waf = new WAFEngine(this);
    m_waf->setBlockingMode(true);
    m_waf->setBlockThreshold(5);

    m_container = new ContainerSecurity(this);

    m_emailDLP = new EmailDLP(this);

    m_checkpoint = new CheckpointEngine(this);
    m_checkpoint->setStorageRoot("/var/lib/sentinel/checkpoints");
    m_checkpoint->setMaxCheckpointsPerHost(5);
    m_checkpoint->setAutoCheckpointOnDeviceBoot(true);
    m_checkpoint->setForensicTimeline(m_timeline);
    m_checkpoint->setDeviceController(m_devCtrl);
    m_checkpoint->setWindowsAgent(m_winAgent);

    m_isolation = new AutoIsolation(this);
    m_isolation->setFirewallEngine(this);
    m_isolation->setDeviceController(m_devCtrl);
    m_isolation->setCheckpointEngine(m_checkpoint);
    m_isolation->setForensicTimeline(m_timeline);
    m_isolation->setHomeNetwork(m_homeNetwork);
    m_isolation->setAutoRestoreEnabled(true);
    m_isolation->setAutoRestoreThreshold(0.85);

    m_health = new HealthMonitor(this);
    m_health->setFirewallEngine(this);
    m_health->setCheckIntervalSec(30);

    m_dlInspector = new DownloadInspector(this);
    m_dlInspector->setFirewallEngine(this);
    m_dlInspector->setSandboxDetonator(m_sandbox);
    m_dlInspector->setIDAEngine(m_ida);
    m_dlInspector->setPolymorphicAnalyzer(m_poly);
    m_dlInspector->setAICodeContextAnalyzer(m_aiCodeCtx);
    m_dlInspector->setAntiVirus(m_av);
    m_dlInspector->setDecompilerEngine(m_decompiler);  // Stage C: pseudo-C → AICodeContext
    // Stage C2: optional real-Claude second opinion (async, advisory, key-gated).
    // The decompiler's imports/exports/calls are sent to Claude via the
    // orchestrator; verdict enriches the forensic record. No-op without a key.
    if (m_ai) m_dlInspector->setAIOrchestrator(m_ai);
    m_dlInspector->setAutoIsolation(m_isolation);
    m_dlInspector->setForensicTimeline(m_timeline);
    m_dlInspector->setPostExploitLogger(m_postExploit);
    m_dlInspector->setRuleEngine(m_rules);
    m_dlInspector->setDNSFirewall(m_dns);
    m_dlInspector->setBeaconDetector(m_beacon);

    if (m_poly) {
        connect(m_poly, &PolymorphicAnalyzer::maliciousDetected, this,
            [this](const PolymorphicVerdict& v) {
                if (m_isolation && !v.iocsDerived.isEmpty()) {
                    QString srcIp;
                    for (const QString& ioc : v.iocsDerived) {
                        if (ioc.startsWith("ip:")) { srcIp = ioc.mid(3).trimmed(); break; }
                    }
                    if (!srcIp.isEmpty()) {
                        IsolationReason reason = v.family.contains("ransom", Qt::CaseInsensitive) ?
                            IsolationReason::RANSOMWARE_BEHAVIOR :
                            (v.isAIGenerated ? IsolationReason::AI_USING_MALWARE : IsolationReason::POLYMORPHIC_MALWARE);
                        m_isolation->isolateDevice(srcIp, IsolationMode::LAN_ONLY, reason,
                            "PolymorphicAnalyzer",
                            v.maliciousScore >= 0.85 ? "CRITICAL" : "HIGH",
                            QString("family=%1 score=%2").arg(v.family).arg(v.maliciousScore));
                    }
                }
            });
    }
    if (m_aiCodeCtx) {
        connect(m_aiCodeCtx, &AICodeContextAnalyzer::aiUsingMalwareDetected, this,
            [this](const AICodeContextVerdict&) {
                emit logMessage("INFO", "[Engine] AICodeContext flagged AI-using malware - PolymorphicAnalyzer will follow up");
            });
    }
    if (m_ot) {
        connect(m_ot, &OTProtocolParser::otAnomalyBlocked, this,
            [this](const OTEvent& e) {
                if (m_isolation && (e.severity == OTSeverity::CRITICAL || e.severity == OTSeverity::HIGH)) {
                    m_isolation->isolateDevice(e.srcIp, IsolationMode::BLOCK_ALL,
                        IsolationReason::OT_DANGEROUS_COMMAND,
                        "OTProtocolParser",
                        e.severity == OTSeverity::CRITICAL ? "CRITICAL" : "HIGH",
                        QString("OT %1 fc=%2 anomaly=%3").arg(e.functionName).arg(e.functionCode).arg(e.anomaly));
                }
            });
    }

    emit logMessage("INFO", "[Engine] All 62 subsystems instantiated.");
}

void FirewallEngine::shutdownSubsystems()
{
    // The API server is parentless (it lives on its own thread), so unlike the
    // other engines Qt parent-ownership will NOT free it — tear it down here.
    // stop() already ran on the API thread (see FirewallEngine::stop); once the
    // thread has quit, deleting the object from this thread is safe.
    if (m_apiThread) {
        m_apiThread->quit();
        m_apiThread->wait(5000);
        delete m_api;          // parentless — explicit delete required
        m_api = nullptr;
        m_apiThread = nullptr; // QThread itself is a child of `this`
    }
    if (m_icapThread) {
        m_icapThread->quit();
        m_icapThread->wait(5000);
        delete m_icap;         // parentless — explicit delete required
        m_icap = nullptr;
        m_icapThread = nullptr;
    }

    m_rules=nullptr; m_ebpf=nullptr; m_geo=nullptr; m_recon=nullptr; m_reconAI=nullptr; m_deviceMon=nullptr; m_ids=nullptr; m_ssl=nullptr;
    m_vpnDet=nullptr; m_ueba=nullptr; m_edr=nullptr; m_dlp=nullptr; m_av=nullptr;
    m_nac=nullptr; m_siem=nullptr; m_soar=nullptr; m_xdr=nullptr; m_ha=nullptr; m_fleet=nullptr;
    m_deviceScanner=nullptr; m_winAgent=nullptr;
    m_vulnFeed=nullptr; m_ai=nullptr; m_kb=nullptr; m_api=nullptr; m_python=nullptr;
    m_ja4=nullptr; m_eta=nullptr; m_redTeam=nullptr; m_sigUpdater=nullptr;
    m_secrets=nullptr; m_dept=nullptr;
    m_ollama=nullptr; m_pentester=nullptr; m_dns=nullptr; m_devCtrl=nullptr;
    m_honeypot=nullptr; m_sandbox=nullptr; m_ztna=nullptr; m_beacon=nullptr; m_connMonitor=nullptr;
    m_deception=nullptr; m_devFp=nullptr; m_cloud=nullptr; m_mlTrainer=nullptr;
    m_aiDefense=nullptr;
    m_postExploit=nullptr; m_commanderFix=nullptr;
    m_ida=nullptr; m_poly=nullptr; m_aiCodeCtx=nullptr;
    m_ot=nullptr; m_memFor=nullptr; m_timeline=nullptr;
    m_yaraMgr=nullptr; m_sigma=nullptr; m_d3fend=nullptr; m_decompiler=nullptr; m_inlineBroker=nullptr;
    m_darkweb=nullptr; m_waf=nullptr; m_container=nullptr; m_emailDLP=nullptr;
    m_health=nullptr; m_checkpoint=nullptr; m_isolation=nullptr; m_dlInspector=nullptr;
}

void FirewallEngine::wireSignals()
{
    
    if (m_ai) {
        connect(m_ai, &AIOrchestrator::blockIPRequested,
                this, &FirewallEngine::onAIBlockIP);
        connect(m_ai, &AIOrchestrator::ruleAddRequested,
                this, &FirewallEngine::onAIRuleAdd);
        connect(m_ai, &AIOrchestrator::deviceIsolationRequested,
                this, &FirewallEngine::onAIDeviceIsolate);
        connect(m_ai, &AIOrchestrator::playbookTriggered,
                this, &FirewallEngine::onAIPlaybookTriggered);
        connect(m_ai, &AIOrchestrator::logMessage,
                this, &FirewallEngine::logMessage);
        connect(m_ai, &AIOrchestrator::knowledgeAdded,
                this, [this](const KnowledgeEntry& e) {
                    if (m_kb) {
                        KBEntry kbe;
                        kbe.content  = e.content;
                        kbe.tags     = e.tags;
                        kbe.metadata = e.metadata;
                        m_kb->store(kbe);
                    }
                });
    }

    if (m_ids) {
        connect(m_ids, &IDSEngine::alertGenerated,
                this, [this](const IDSAlert& alert) {
                    QVariantMap a{
                        {"rule_id",   alert.ruleId},
                        {"message",   alert.message},
                        {"src_ip",    alert.srcIP},
                        {"dst_ip",    alert.dstIP},
                        {"severity",  (int)alert.severity},
                        {"mitre",     alert.mitreTechnique},
                        {"timestamp", alert.timestamp.toString(Qt::ISODate)},
                    };
                    onIDSAlert(a);
                    if (m_siem) m_siem->sendAlert(a);
                    // Auto-block network scanners (Nmap port sweeps). T1046 =
                    // Network Service Discovery — our IDS port-scan detector.
                    if (alert.mitreTechnique == "T1046" && !alert.srcIP.isEmpty())
                        blockScanner(alert.srcIP, alert.message);
                    if ((int)alert.severity >= 2 && m_ai)
                        m_ai->analyzeThreat(a);
                });
        connect(m_ids, &IDSEngine::criticalThreatDetected,
                this, [this](const QString& ip, const QString& desc) {
                    emit threatDetected(ip, 4, desc);
                    if (m_soar) m_soar->triggerPlaybook("critical_threat", {{"ip",ip},{"desc",desc}});
                });
        connect(m_ids, &IDSEngine::logMessage, this, &FirewallEngine::logMessage);
    }

    // ── Pre-attack / reconnaissance early warning ──
    // The recon engine scores how close a source is to launching an attack
    // (port sweeps, vuln probes, scanner fingerprints, enumeration). It only
    // DETECTS; the firewall decides the response on its alert signals.
    if (m_recon) {
        connect(m_recon, &ReconDetectionEngine::logMessage, this, &FirewallEngine::logMessage);
        connect(m_recon, &ReconDetectionEngine::reconAlert, this,
                [this](const QString& ip, double imm, const QString& tier, const QVariantMap& detail) {
                    emit threatDetected(ip, tier == "ATTACK_IMMINENT" ? 4 : 3,
                        QString("Recon %1 (imminence %2): %3")
                            .arg(tier).arg(imm, 0, 'f', 2)
                            .arg(detail.value("techniques").toStringList().join(',')));
                    if (m_siem) m_siem->sendAlert(QVariantMap{
                        {"type","recon"}, {"src_ip",ip}, {"tier",tier},
                        {"imminence",imm}, {"detail",detail}});
                });
        connect(m_recon, &ReconDetectionEngine::attackImminent, this,
                [this](const QString& ip, const QVariantMap& detail) {
                    // An attack is about to start: pre-emptively blackhole the
                    // source (never our own infra) and have Claude assess what
                    // they're likely to try next.
                    if (!isInfrastructureIP(ip)) {
                        blockScanner(ip, "pre-attack recon — attack imminent (ReconDetectionEngine)");
                        emit logMessage("CRIT", QString("[Recon] PRE-EMPTIVE BLOCK of %1 — attack imminent").arg(ip));
                    }
                    if (m_ai) m_ai->analyzeThreat(QVariantMap{
                        {"type","pre_attack_recon"}, {"src_ip",ip}, {"recon_profile",detail}});
                });
    }

    // ── ReconAIAgent: the Claude pre-attack analyst layered on the recon engine ──
    if (m_recon && m_reconAI) {
        connect(m_reconAI, &ReconAIAgent::logMessage, this, &FirewallEngine::logMessage);
        // Feed it the same tier-crossing signals the deterministic path uses.
        connect(m_recon, &ReconDetectionEngine::reconAlert,
                m_reconAI, &ReconAIAgent::onReconAlert);
        connect(m_recon, &ReconDetectionEngine::attackImminent,
                m_reconAI, &ReconAIAgent::onAttackImminent);
        // Its prediction → SIEM + a threat alert (so the operator SEES the catch).
        connect(m_reconAI, &ReconAIAgent::attackPrediction, this,
                [this](const ReconAssessment& a) {
                    if (m_siem) m_siem->sendAlert(QVariantMap{
                        {"type","pre_attack_prediction"}, {"src_ip", a.srcIP},
                        {"is_real_attacker", a.isRealAttacker}, {"confidence", a.confidence},
                        {"kill_chain_phase", a.killChainPhase}, {"predicted_next_move", a.predictedNextMove},
                        {"predicted_target", a.predictedTarget}, {"imminence", a.imminence},
                        {"recommended_coa", a.recommendedCOA}});
                    if (a.isRealAttacker && (a.imminence == "HIGH" || a.imminence == "CRITICAL"))
                        emit threatDetected(a.srcIP, 4,
                            QString("ReconAI predicts attack: %1 (%2)").arg(a.predictedNextMove, a.killChainPhase));
                });
        // Its pre-emptive block request → guarded block (never our own infra).
        connect(m_reconAI, &ReconAIAgent::requestPreemptiveBlock, this,
                [this](const QString& ip, const QString& reason) {
                    if (isInfrastructureIP(ip)) {
                        emit logMessage("WARN", QString("[ReconAI] refused pre-emptive block of "
                            "infrastructure IP %1").arg(ip));
                        return;
                    }
                    blockScanner(ip, reason);
                });
    }

    // ── Per-device endpoint monitoring ──
    // Abnormal device behaviour → IT alert + AI evaluation; dangerous → the AI
    // (and/or admin) isolates the device and Claude writes a full report.
    if (m_deviceMon) {
        connect(m_deviceMon, &DeviceMonitor::logMessage, this, &FirewallEngine::logMessage);
        connect(m_deviceMon, &DeviceMonitor::deviceAnomaly, this,
                [this](const QString& ip, double risk, const QStringList& anomalies, const QVariantMap& detail) {
                    emit threatDetected(ip, risk >= 0.7 ? 4 : 2,
                        QString("Device anomaly (risk %1): %2").arg(risk, 0, 'f', 2).arg(anomalies.join("; ")));
                    if (m_siem) m_siem->sendAlert(QVariantMap{
                        {"type","device_anomaly"}, {"device_ip",ip}, {"risk",risk}, {"detail",detail}});
                    if (m_ai) m_ai->analyzeThreat(QVariantMap{
                        {"type","device_anomaly"}, {"device_ip",ip}, {"device",detail}});
                });
        connect(m_deviceMon, &DeviceMonitor::deviceDangerous, this,
                [this](const QString& ip, const QVariantMap& detail) {
                    // Isolate the device (until IT clears it) and have Claude write a
                    // full report of what the app did + what it touched/changed.
                    if (m_devCtrl && !isInfrastructureIP(ip)) {
                        m_devCtrl->isolate(ip, "DeviceMonitor: dangerous endpoint behaviour",
                                           ControlReason::AUTOMATED_DETECTION);
                        if (m_deviceMon) m_deviceMon->markIsolated(ip, true);
                        emit logMessage("CRIT", QString("[DeviceMonitor] ISOLATED dangerous device %1").arg(ip));
                    }
                    if (m_ai) m_ai->analyzeThreat(QVariantMap{
                        {"type","dangerous_device"}, {"device_ip",ip}, {"device",detail}});
                });
    }

    // ── ATT&CK technique engine: endpoint behaviour → graded response ──
    // The engine knows the attack METHODS (mapped to MITRE ATT&CK). A detection
    // becomes a graded response: log/alert → SIEM + Claude triage; kill → tell the
    // device's agent to terminate the process + remove its artifacts; isolate →
    // cut the device off the network. A device that crosses the kill-chain
    // escalation threshold is isolated outright and Claude writes the report.
    if (m_attackEngine) {
        connect(m_attackEngine, &AttackTechniqueEngine::logMessage, this, &FirewallEngine::logMessage);
        connect(m_attackEngine, &AttackTechniqueEngine::techniqueDetected, this,
                [this](const AttackDetection& d) {
                    emit logMessage(d.score >= 0.8 ? "CRIT" : "WARN",
                        QString("[ATT&CK] %1 %2 on %3 — %4 (pid %5)")
                            .arg(d.technique, d.tactic, d.deviceIp, d.name).arg(d.pid));
                    emit threatDetected(d.deviceIp, d.score >= 0.85 ? 4 : 3,
                        QString("ATT&CK %1 (%2): %3").arg(d.technique, d.tactic, d.name));
                    if (m_siem) m_siem->sendAlert(QVariantMap{
                        {"type","attack_technique"}, {"device_ip",d.deviceIp},
                        {"technique",d.technique}, {"tactic",d.tactic}, {"name",d.name},
                        {"process",d.process}, {"pid",d.pid}, {"cmdline",d.cmdline},
                        {"score",d.score}, {"response",d.recommendedResponse}});
                    // Decisive responses: tell the endpoint agent to act.
                    if ((d.recommendedResponse == "kill" || d.recommendedResponse == "isolate")
                        && d.pid > 0 && m_deviceMon) {
                        m_deviceMon->queueAgentCommand(d.deviceIp, QVariantMap{
                            {"action","kill"}, {"pid",d.pid}, {"process",d.process},
                            {"reason", d.technique + " " + d.name}, {"remediate", true}});
                    }
                    if (d.recommendedResponse == "isolate" && m_devCtrl && !isInfrastructureIP(d.deviceIp)) {
                        m_devCtrl->isolate(d.deviceIp, QString("ATT&CK %1: %2").arg(d.technique, d.name),
                                           ControlReason::AUTOMATED_DETECTION);
                        if (m_deviceMon) m_deviceMon->markIsolated(d.deviceIp, true);
                    }
                    if (m_ai && d.score >= 0.8) m_ai->analyzeThreat(QVariantMap{
                        {"type","attack_technique"}, {"device_ip",d.deviceIp},
                        {"technique",d.technique}, {"name",d.name}, {"cmdline",d.cmdline}});
                });
        connect(m_attackEngine, &AttackTechniqueEngine::deviceUnderAttack, this,
                [this](const QString& ip, double score, const QStringList& tactics, const QVariantMap& detail) {
                    emit threatDetected(ip, 5, QString("Device under multi-stage attack (%1 tactics): %2")
                        .arg(tactics.size()).arg(tactics.join(", ")));
                    if (m_devCtrl && !isInfrastructureIP(ip)) {
                        m_devCtrl->isolate(ip, QString("ATT&CK kill-chain: %1").arg(tactics.join(", ")),
                                           ControlReason::AUTOMATED_DETECTION);
                        if (m_deviceMon) {
                            m_deviceMon->markIsolated(ip, true);
                            m_deviceMon->queueAgentCommand(ip, QVariantMap{
                                {"action","isolate"}, {"reason","ATT&CK kill-chain"}, {"collect", true}});
                        }
                        emit logMessage("CRIT", QString("[ATT&CK] ISOLATED %1 — multi-stage attack").arg(ip));
                    }
                    if (m_siem) m_siem->sendAlert(QVariantMap{
                        {"type","device_under_attack"}, {"device_ip",ip}, {"score",score}, {"detail",detail}});
                    if (m_ai) m_ai->analyzeThreat(QVariantMap{
                        {"type","device_under_attack"}, {"device_ip",ip}, {"device",detail}});
                });
    }

    if (m_vpnDet) {
        connect(m_vpnDet, &VPNTorDetector::anonymousIPDetected,
                this, [this](const QString& ip, const AnonResult& r) {
                    QVariantMap det{{"ip",ip},{"type",r.provider},
                                    {"confidence",r.confidence},
                                    {"methods",r.detectionMethods.join(", ")}};
                    onVPNTorDetected(ip, det);
                    if (m_ai) m_ai->analyzeVPNTorUser(ip, det);
                });
        connect(m_vpnDet, &VPNTorDetector::logMessage, this, &FirewallEngine::logMessage);
    }

    if (m_vulnFeed) {
        connect(m_vulnFeed, &VulnerabilityFeedEngine::criticalCVEFound,
                this, [this](const CVEEntry& cve) {
                    onNewCVE(QVariantMap{
                        {"id",cve.id},{"cvss",cve.cvssV3},
                        {"description",cve.description},
                        {"exploited",cve.activelyExploited},
                        {"kev",cve.inCISAKEV},{"patch",cve.patchUrl},
                        {"rule",cve.firewallRule}
                    });
                });
        connect(m_vulnFeed, &VulnerabilityFeedEngine::firewallRuleRecommended,
                this, [this](const QString& cveId, const QString& rule) {
                    emit logMessage("INFO",
                        QString("[VulnFeed] Auto-rule for %1: %2").arg(cveId, rule));
                    
                    if (m_kb) {
                        KBEntry ke;
                        ke.category = KBCategory::FIREWALL_RULE;
                        ke.title    = "Auto-rule: " + cveId;
                        ke.content  = rule;
                        ke.tags     = {cveId, "auto", "vuln-feed"};
                        m_kb->store(ke);
                    }

                    CVEEntry cve = m_vulnFeed->getCVE(cveId);
                    bool autoInstall = false;
                    QString tier;

                    if (cve.activelyExploited || cve.inCISAKEV) {
                        autoInstall = true;
                        tier = "T1-KEV";
                    } else if (cve.cvssV3 >= 9.8) {
                        autoInstall = true;
                        tier = "T2-CRITICAL";
                    }

                    if (autoInstall && m_rules) {
                        
                        bool ok = m_rules->installCVERule(cveId, rule, tier);
                        if (ok) {
                            emit logMessage("CRIT", QString(
                                "[VulnFeed] %1 AUTO-INSTALLED rule for %2: %3"
                            ).arg(tier, cveId, rule));
                            emit ruleAutoApplied(cveId, rule, tier);
                        } else {
                            emit logMessage("WARN", QString(
                                "[VulnFeed] Failed to install rule for %1"
                            ).arg(cveId));
                        }
                    } else {
                        emit logMessage("INFO", QString(
                            "[VulnFeed] %1 stored as recommendation (awaiting AI Manager review)"
                        ).arg(cveId));
                    }
                });
        connect(m_vulnFeed, &VulnerabilityFeedEngine::logMessage,
                this, &FirewallEngine::logMessage);
    }

    if (m_ueba) {
        connect(m_ueba, &UEBAEngine::anomalyDetected,
                this, &FirewallEngine::onUEBAAnomaly);
        connect(m_ueba, &UEBAEngine::highRiskEntityDetected,
                this, [this](const QString& entity, double score) {
                    emit logMessage("WARN",
                        QString("[UEBA] HIGH RISK entity %1 score=%.2f").arg(entity).arg(score));
                    if (m_soar) m_soar->triggerPlaybook("ueba_high_risk",
                                                         {{"entity",entity},{"score",score}});
                });
    }

    if (m_deviceScanner) {
        connect(m_deviceScanner, &DeviceScanner::malwareDetected,
                this, [this](const QString& ip, const QString& name, const QString& detail) {
                    emit threatDetected(ip, 4, "MALWARE: " + name);
                    if (m_ai) m_ai->analyzeThreat({{"ip",ip},{"malware",name},{"detail",detail},{"severity",4}});
                    if (m_soar) m_soar->triggerPlaybook("malware_detected", {{"ip",ip},{"malware",name}});
                });
        connect(m_deviceScanner, &DeviceScanner::ransomwareDetected,
                this, [this](const QString& ip, const QString& detail) {
                    emit logMessage("CRIT", "[SCANNER] RANSOMWARE on " + ip);
                    emit threatDetected(ip, 4, "RANSOMWARE DETECTED");
                    blockIP(ip, "Ransomware containment");
                    if (m_soar) m_soar->triggerPlaybook("ransomware_response", {{"ip",ip}});
                });
        connect(m_deviceScanner, &DeviceScanner::logMessage,
                this, &FirewallEngine::logMessage);
    }

    if (m_winAgent) {
        connect(m_winAgent, &WindowsDeviceAgent::credentialDumpDetected,
                this, [this](const QString& ip) {
                    emit logMessage("CRIT",
                        "[WinAgent] CREDENTIAL DUMP DETECTED on " + ip);
                    if (m_soar)
                        m_soar->triggerPlaybook("credential_dump", {{"ip",ip}});
                    if (m_ai)
                        m_ai->analyzeWindowsDevice({{"ip",ip},{"credential_dump",true}});
                });
        connect(m_winAgent, &WindowsDeviceAgent::logMessage,
                this, &FirewallEngine::logMessage);
    }

    if (m_ssl) {
        connect(m_ssl, &SSLInspector::maliciousCertificateDetected,
                this, [this](const QString& fp, const QString& reason) {
                    emit logMessage("WARN",
                        "[SSL] Malicious cert: " + fp.left(24) + " — " + reason);
                    if (m_ai)
                        m_ai->analyzeThreat({{"cert_fp",fp},{"reason",reason},
                                             {"type","malicious_cert"},{"severity",3}});
                });
        connect(m_ssl, &SSLInspector::logMessage, this, &FirewallEngine::logMessage);
    }

    if (m_ha) {
        connect(m_ha, &HAController::failoverTriggered,
                this, [this](const QString& reason) {
                    emit logMessage("CRIT", "[HA] FAILOVER: " + reason);
                });
        connect(m_ha, &HAController::logMessage, this, &FirewallEngine::logMessage);
    }

    if (m_api) {
        connect(m_api, &APIServer::logMessage, this, &FirewallEngine::logMessage);
    }
    if (m_icap) {
        connect(m_icap, &ICAPServer::logMessage, this, &FirewallEngine::logMessage);
    }

    // BUG #6 (continued) — the following engines were instantiated but their
    // logMessage signals were never connected to FirewallEngine. Without
    // these the engines run silently and we can't diagnose anything they do.
    // Particularly important for the polymorphic-detection pipeline because
    // InlineAnalysisBroker, DownloadInspector, AntiVirus, IDAEngine,
    // PolymorphicAnalyzer, and DecompilerEngine are all on the critical path
    // for /api/v1/inline/submit.
    if (m_inlineBroker) {
        connect(m_inlineBroker, &InlineAnalysisBroker::logMessage,
                this, &FirewallEngine::logMessage);
    }
    if (m_dlInspector) {
        connect(m_dlInspector, &DownloadInspector::logMessage,
                this, &FirewallEngine::logMessage);
    }
    if (m_av) {
        connect(m_av, &AntiVirus::logMessage,
                this, &FirewallEngine::logMessage);
    }
    if (m_ida) {
        connect(m_ida, &IDAEngine::logMessage,
                this, &FirewallEngine::logMessage);
    }
    if (m_poly) {
        connect(m_poly, &PolymorphicAnalyzer::logMessage,
                this, &FirewallEngine::logMessage);
    }
    if (m_decompiler) {
        connect(m_decompiler, &DecompilerEngine::logMessage,
                this, &FirewallEngine::logMessage);
    }

    emit logMessage("INFO", "[Engine] All signals wired.");
}

void FirewallEngine::mainScanCycle()
{
    if (!m_running) return;

    if (m_ueba) {

    }

    if (m_xdr) {
        QVariantMap xdrCtx;
        if (m_ids)  xdrCtx["ids_alerts"]  = m_ids->statistics()["total_alerts"];
        if (m_ueba) xdrCtx["ueba_anomalies"] = m_ueba->statistics()["alerts_total"];
        if (m_edr)  xdrCtx["edr_events"]  = m_edr->statistics()["events_total"];
        m_xdr->correlate(xdrCtx);
    }

    m_packetsProcessed++;
}

void FirewallEngine::onAIBlockIP(const QString& ip, const QString& reason, int severity)
{
    blockIP(ip, "Claude AI: " + reason);
    emit logMessage("CRIT",
        QString("[AI-ACTION] Claude blocked IP %1 (severity %2): %3").arg(ip).arg(severity).arg(reason));
    m_threatsBlocked++;

    if (m_kb) {
        KBEntry ke;
        ke.category = KBCategory::AI_DECISION;
        ke.title    = "Block IP: " + ip;
        ke.content  = QString("Claude Manager blocked %1. Reason: %2. Severity: %3").arg(ip, reason).arg(severity);
        ke.tags     = {ip, "block", "claude", "auto-action"};
        ke.sourceAgent = "Claude Opus (Manager)";
        m_kb->store(ke);
    }
}

void FirewallEngine::onAIRuleAdd(const QVariantMap& rule)
{
    addRule(rule);
    emit logMessage("INFO",
        "[AI-ACTION] Claude added rule: " + rule.value("rule","").toString().left(80));
}

void FirewallEngine::onAIDeviceIsolate(const QString& ip, const QString& reason)
{
    
    if (m_rules) {
        FirewallRule isolate;
        isolate.name    = "ISOLATE: " + ip;
        isolate.src     = ip;
        isolate.dst     = "any";
        isolate.action  = "DENY";
        isolate.priority= 1;
        isolate.comment = "Claude AI isolation: " + reason;
        m_rules->addRule(isolate);
        FirewallRule isolate2 = isolate;
        isolate2.name = "ISOLATE-IN: " + ip;
        isolate2.src  = "any";
        isolate2.dst  = ip;
        m_rules->addRule(isolate2);
    }
    emit logMessage("CRIT",
        "[AI-ACTION] Claude ISOLATED device " + ip + ": " + reason);
}

void FirewallEngine::onAIPlaybookTriggered(const QString& name, const QVariantMap& ctx)
{
    if (m_soar) m_soar->triggerPlaybook(name, ctx);
    emit logMessage("INFO", "[AI-ACTION] Claude triggered playbook: " + name);
}

void FirewallEngine::onVPNTorDetected(const QString& ip, const QVariantMap& det)
{
    QMutexLocker lk(&m_mutex);
    m_vpnDetections.prepend(QVariantMap{
        {"ip",ip}, {"type",det["type"]}, {"confidence",det["confidence"]},
        {"timestamp",QDateTime::currentDateTime().toString(Qt::ISODate)}
    });
    while (m_vpnDetections.size() > 2000) m_vpnDetections.removeLast();
    lk.unlock();
    emit logMessage("WARN", QString("[VPN/Tor] Anonymous IP: %1 type=%2 conf=%3%")
                    .arg(ip, det["type"].toString()).arg(det["confidence"].toInt()));
}

void FirewallEngine::onIDSAlert(const QVariantMap& alert)
{
    {
        QMutexLocker lk(&m_mutex);
        m_recentAlerts.prepend(alert);
        while (m_recentAlerts.size() > 5000) m_recentAlerts.removeLast();
    }
    // Feed the recon early-warning engine OUTSIDE the lock — its alert signals
    // re-enter FirewallEngine (blockScanner/threatDetected) and would deadlock on
    // m_mutex if held here.
    if (m_recon) {
        const QString srcIP = alert.value("src_ip").toString();
        if (!srcIP.isEmpty() && !isInfrastructureIP(srcIP))
            m_recon->observeIDSAlert(srcIP, alert);
    }
}

void FirewallEngine::onNewCVE(const QVariantMap& cve)
{
    QString cveId = cve["id"].toString();
    double  cvss  = cve["cvss"].toDouble();
    bool    kev   = cve["kev"].toBool();

    emit logMessage(cvss >= 9.0 ? "CRIT" : "WARN",
        QString("[CVE] %1 CVSS=%2 KEV=%3 Exploited=%4")
        .arg(cveId).arg(cvss,0,'f',1)
        .arg(kev?"YES":"no")
        .arg(cve["exploited"].toBool()?"YES":"no"));

    if (m_ai) m_ai->analyzeVulnerability(cveId, cve);

    if (m_kb) {
        KBEntry ke;
        ke.category = KBCategory::VULNERABILITY;
        ke.title    = cveId + " (CVSS " + QString::number(cvss,'f',1) + ")";
        ke.content  = cve["description"].toString();
        ke.tags     = {cveId, kev?"cisa-kev":"", cvss>=9.0?"critical":"high"};
        ke.metadata = cve;
        m_kb->store(ke);
    }

    QString rule = cve["rule"].toString();
    if (!rule.isEmpty() && (kev || cvss >= 9.8)) {
        // SECURITY (injection): CVE feed content is UNTRUSTED (NVD/GHSA/CISA, and
        // attacker-influenceable). Concatenating it raw into a Suricata rule lets an
        // embedded '"' / ';' / '\' / '(' / ')' break out of the rule and inject
        // attacker-chosen directives (e.g. a 'pass' rule that whitelists their
        // traffic) or corrupt the ruleset so reloads silently fail. Validate the CVE
        // id strictly, strip rule metacharacters, and require a purely-numeric sid.
        static const QRegularExpression kCve(QStringLiteral("^CVE-(\\d{4})-(\\d{1,12})$"));
        const QRegularExpressionMatch m = kCve.match(cveId);
        QString content = rule.left(50);
        content.remove('"').remove(';').remove('\\').remove('(').remove(')')
               .remove('\r').remove('\n');
        if (!m.hasMatch()) {
            emit logMessage("WARN", "[CVE] refused auto-rule — malformed CVE id: " + cveId);
        } else if (content.isEmpty()) {
            emit logMessage("WARN", "[CVE] refused auto-rule — empty content after sanitize: " + cveId);
        } else {
            const QString sid = m.captured(1) + m.captured(2);   // digits only
            emit logMessage("INFO", "[CVE] Auto-deploying blocking rule for " + cveId);
            if (m_ids) m_ids->writeCustomRule(
                "alert any any -> any any (msg:\"" + cveId + "\"; content:\"" +
                content + "\"; sid:" + sid + ";)");
        }
    }
}

void FirewallEngine::onUEBAAnomaly(const QString& entity, const QString& type,
                                    double score, const QString& ctx)
{
    emit logMessage("WARN",
        QString("[UEBA] Anomaly: entity=%1 type=%2 score=%.2f").arg(entity, type).arg(score));

    if (m_ai)
        m_ai->analyzeThreat({{"entity",entity},{"anomaly_type",type},
                              {"score",score},{"context",ctx},{"source","UEBA"}});
    if (m_kb) {
        KBEntry ke;
        ke.category = KBCategory::UEBA_ANOMALY;
        ke.title    = "UEBA: " + entity + " — " + type;
        ke.content  = ctx;
        ke.tags     = {entity, type, score >= 0.85 ? "high-risk" : "medium-risk"};
        ke.metadata = {{"score",score},{"entity",entity},{"type",type}};
        m_kb->store(ke);
    }
}

void FirewallEngine::blockIP(const QString& ip, const QString& reason)
{
    if (m_ebpf)  m_ebpf->blockIP(ip);
    if (m_rules) {
        FirewallRule r;
        r.name    = "BLOCK: " + ip;
        r.src     = ip;
        r.action  = "DENY";
        r.priority= 1;
        r.comment = reason;
        m_rules->addRule(r);
    }
    if (m_siem) m_siem->sendEvent({{"type","block_ip"},{"ip",ip},{"reason",reason}});
    emit logMessage("WARN", "[Block] IP blocked: " + ip + " — " + reason);
}

void FirewallEngine::unblockIP(const QString& ip)
{
    if (m_ebpf)  m_ebpf->unblockIP(ip);
    // Also drop them from the anti-scan blackhole sets if present. Canonicalize via
    // QHostAddress so only a syntactically valid, re-serialized address is ever
    // placed inside the nft element expression (no nft-syntax injection).
    QHostAddress uh(ip);
    if (m_antiScanInstalled && !uh.isNull()) {
        const QString canon = uh.toString();
        const QString set = canon.contains(':') ? "blackhole6" : "blackhole";
        QProcess p; p.start("nft", {"delete","element","inet","sentinel_scan", set,
                                    QString("{ %1 }").arg(canon)});
        p.waitForFinished(2000);
    }
    emit logMessage("INFO", "[Block] IP unblocked: " + ip);
}

bool FirewallEngine::isInfrastructureIP(const QString& ip) const
{
    // Never blackhole our own plumbing. Loopback, "any", link-local and the
    // default gateway must stay reachable or we cut ourselves off.
    if (ip.isEmpty()) return true;
    // Treat anything that is not a syntactically valid IP as "infrastructure"
    // (i.e. NEVER act on it) — a spoofed/garbage srcIP carrying nft-syntax
    // metacharacters must not reach an nft element expression.
    if (QHostAddress(ip).isNull()) return true;
    if (ip == "127.0.0.1" || ip == "::1" || ip.startsWith("127.")) return true;
    if (ip == "0.0.0.0" || ip.startsWith("0.")) return true;
    if (ip.startsWith("169.254.") || ip.startsWith("fe80:")) return true;  // link-local
    return false;
}

void FirewallEngine::installAntiScanRuleset()
{
    if (m_antiScanInstalled) return;
    // Probe nft first — if it's missing we degrade gracefully (the IDS detector
    // still raises alerts, just without the kernel-level pre-emptive drop).
    {
        QProcess v; v.start("nft", {"--version"}); v.waitForFinished(2500);
        if (v.exitCode() != 0) {
            emit logMessage("WARN", "[AntiScan] nft not available — kernel anti-scan ruleset NOT installed "
                                    "(install nftables). IDS port-scan detection still active.");
            return;
        }
    }
    // A self-contained table so we never clobber other firewall rules. It:
    //  • drops sources already in the timed blackhole set,
    //  • flags+drops Nmap stealth scans (NULL / FIN / Xmas / SYN-FIN / SYN-RST)
    //    which use illegal TCP flag combinations no real client sends,
    //  • rate-limits new TCP connections per source (SYN/connect scans) and
    //    blackholes anything over 25 new conn/s.
    // Offenders auto-expire after 1h (timeout) so a transient false hit recovers.
    const QString ruleset = R"NFT(
table inet sentinel_scan {
    set blackhole  { type ipv4_addr; flags timeout; }
    set blackhole6 { type ipv6_addr; flags timeout; }
    chain input {
        type filter hook input priority -150; policy accept;
        iif "lo" accept
        ip  saddr @blackhole  counter drop
        ip6 saddr @blackhole6 counter drop
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 add @blackhole { ip saddr timeout 1h } counter drop
        tcp flags & (fin|syn|rst|psh|ack|urg) == fin|psh|urg add @blackhole { ip saddr timeout 1h } counter drop
        tcp flags & (fin|syn) == fin|syn add @blackhole { ip saddr timeout 1h } counter drop
        tcp flags & (syn|rst) == syn|rst add @blackhole { ip saddr timeout 1h } counter drop
        tcp flags & (syn|ack) == syn ct state new meter synscan { ip saddr limit rate over 25/second burst 50 packets } add @blackhole { ip saddr timeout 1h } counter drop
    }
}
)NFT";
    // Flush any stale copy first (idempotent), then load via `nft -f -`.
    { QProcess del; del.start("nft", {"delete","table","inet","sentinel_scan"}); del.waitForFinished(2000); }
    QProcess p;
    p.start("nft", {"-f","-"});
    if (!p.waitForStarted(2500)) {
        emit logMessage("WARN", "[AntiScan] could not launch nft — anti-scan ruleset not installed");
        return;
    }
    p.write(ruleset.toUtf8());
    p.closeWriteChannel();
    p.waitForFinished(4000);
    if (p.exitCode() == 0) {
        m_antiScanInstalled = true;
        emit logMessage("INFO", "[AntiScan] Kernel nftables anti-scan ruleset installed "
                                "(stealth-scan drop + SYN-scan rate-limit, 1h auto-block).");
    } else {
        emit logMessage("WARN", "[AntiScan] nft refused the ruleset: "
                        + QString::fromUtf8(p.readAllStandardError()).left(300));
    }
}

void FirewallEngine::removeAntiScanRuleset()
{
    if (!m_antiScanInstalled) return;
    QProcess p; p.start("nft", {"delete","table","inet","sentinel_scan"}); p.waitForFinished(2000);
    m_antiScanInstalled = false;
    emit logMessage("INFO", "[AntiScan] anti-scan ruleset removed.");
}

void FirewallEngine::installStealthProfile(const QStringList& tcpPorts, const QStringList& udpPorts)
{
    if (m_stealthInstalled) return;
    {
        QProcess v; v.start("nft", {"--version"}); v.waitForFinished(2500);
        if (v.exitCode() != 0) {
            emit logMessage("WARN", "[Stealth] nft unavailable — public-server stealth profile NOT installed.");
            return;
        }
    }
    QStringList tcp = tcpPorts.isEmpty() ? QStringList{"80","443"} : tcpPorts;
    const QString tcpElem = tcp.isEmpty() ? QString() : ("elements = { " + tcp.join(", ") + " }");
    const QString udpElem = udpPorts.isEmpty() ? QString() : ("elements = { " + udpPorts.join(", ") + " }");

    // Self-contained default-DROP table. Loopback + established/related always pass
    // (so the loopback control plane and EXISTING admin SSH sessions survive), the
    // essential ICMP/ICMPv6 needed for PMTU + IPv6 neighbour discovery is allowed
    // (otherwise the network breaks under default-drop), the operator's service
    // ports accept NEW connections, and everything else is SILENTLY dropped — a
    // scanner sees only filtered ports, never an open-port map, while real visitors
    // reach the service normally. We deliberately impose NO per-source SYN limit on
    // the service ports (that would false-block CDN/NAT/shared-IP visitors on a
    // busy public site — the very thing the operator asked about).
    const QString ruleset = QString(R"NFT(
table inet sentinel_stealth {
    set svc_tcp { type inet_service; %1 }
    set svc_udp { type inet_service; %2 }
    chain input {
        type filter hook input priority -100; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, packet-too-big, time-exceeded, parameter-problem } accept
        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        tcp dport @svc_tcp ct state new accept
        udp dport @svc_udp accept
    }
}
)NFT").arg(tcpElem, udpElem);

    { QProcess del; del.start("nft", {"delete","table","inet","sentinel_stealth"}); del.waitForFinished(2000); }
    QProcess p;
    p.start("nft", {"-f","-"});
    if (!p.waitForStarted(2500)) {
        emit logMessage("WARN", "[Stealth] could not launch nft — stealth profile not installed.");
        return;
    }
    p.write(ruleset.toUtf8());
    p.closeWriteChannel();
    p.waitForFinished(4000);
    if (p.exitCode() == 0) {
        m_stealthInstalled = true;
        emit logMessage("WARN", QString("[Stealth] PUBLIC-SERVER STEALTH ACTIVE — default-DROP. Reachable: TCP{%1}%2 + established/related + essential ICMP. All other ports invisible to scanners. NOTE: NEW inbound SSH/admin is dropped unless its port is in SENTINEL_STEALTH_PORTS (existing sessions survive via established/related).")
            .arg(tcp.join(","))
            .arg(udpPorts.isEmpty() ? QString() : " UDP{" + udpPorts.join(",") + "}"));
    } else {
        emit logMessage("WARN", "[Stealth] nft refused the stealth ruleset: "
            + QString::fromUtf8(p.readAllStandardError()).left(300));
    }
}

void FirewallEngine::removeStealthProfile()
{
    if (!m_stealthInstalled) return;
    QProcess p; p.start("nft", {"delete","table","inet","sentinel_stealth"}); p.waitForFinished(2000);
    m_stealthInstalled = false;
    emit logMessage("INFO", "[Stealth] public-server stealth profile removed.");
}

// Org-critical destinations that must NEVER be auto-blackholed (resolvers + the
// default gateway). An attacker can spoof a scan's source IP to be one of these and
// trick our own auto-defense into cutting the operator off / reflecting a DoS at a
// third party — so we refuse to block them. Computed once from the live system.
static const QSet<QString>& fw_protectedDestinations()
{
    static const QSet<QString> s = []{
        QSet<QString> out;
        QFile rc("/etc/resolv.conf");
        if (rc.open(QIODevice::ReadOnly)) {
            const QList<QByteArray> lines = rc.readAll().split('\n');
            for (const QByteArray& ln : lines) {
                const QByteArray t = ln.trimmed();
                if (t.startsWith("nameserver")) {
                    QHostAddress a(QString::fromLatin1(t.mid(10).trimmed()));
                    if (!a.isNull()) out.insert(a.toString());
                }
            }
        }
        QProcess p; p.start("ip", {"route", "show", "default"});
        p.waitForFinished(1500);
        const QString route = QString::fromUtf8(p.readAllStandardOutput());
        static const QRegularExpression reGw(QStringLiteral("default via (\\S+)"));
        const QRegularExpressionMatch m = reGw.match(route);
        if (m.hasMatch()) { QHostAddress a(m.captured(1)); if (!a.isNull()) out.insert(a.toString()); }
        return out;
    }();
    return s;
}

void FirewallEngine::blockScanner(const QString& ip, const QString& reason)
{
    if (isInfrastructureIP(ip)) return;          // also rejects non-parseable IPs
    QHostAddress h(ip);
    if (h.isNull()) return;                      // defensive: never interpolate garbage into nft
    const QString canon = h.toString();          // canonical form — no nft metacharacters

    // REFLECTED-DoS GUARD: scan/SYN source IPs are trivially spoofable. (1) Never
    // blackhole an org-critical destination (resolver/gateway) — that turns our
    // auto-defense into a self-inflicted outage. (2) Rate-limit auto-blocks so a
    // spoofed-source flood can't mass-blackhole arbitrary third parties.
    if (fw_protectedDestinations().contains(canon)) {
        emit logMessage("WARN", "[AntiScan] refusing to auto-block protected destination " + canon);
        return;
    }
    {
        static QElapsedTimer win;
        static int count = 0;
        if (!win.isValid()) win.start();
        if (win.elapsed() > 60000) { win.restart(); count = 0; }
        if (++count > 60) {
            emit logMessage("WARN", "[AntiScan] auto-block rate cap reached — suppressing further "
                                    "auto-blocks this minute (possible spoofed-source flood)");
            return;
        }
    }

    if (m_antiScanInstalled) {
        const QString set = canon.contains(':') ? "blackhole6" : "blackhole";
        QProcess p; p.start("nft", {"add","element","inet","sentinel_scan", set,
                                    QString("{ %1 timeout 1h }").arg(canon)});
        p.waitForFinished(2000);
    }
    // Belt-and-suspenders: also push it through the normal block path (eBPF/XDP
    // + rule engine + SIEM), so the block survives even if nft isn't present.
    blockIP(canon, "port-scan — " + reason);
    emit logMessage("WARN", "[AntiScan] Auto-blocked scanner " + canon + " — " + reason);
}

void FirewallEngine::addRule(const QVariantMap& ruleMap)
{
    if (!m_rules) return;
    FirewallRule r;
    r.name    = ruleMap.value("name","Auto-rule").toString();
    r.src     = ruleMap.value("src","any").toString();
    r.dst     = ruleMap.value("dst","any").toString();
    r.port    = ruleMap.value("port","any").toString();
    r.proto   = ruleMap.value("proto","any").toString();
    r.action  = ruleMap.value("action","DENY").toString();
    r.priority= ruleMap.value("priority",100).toInt();
    r.comment = ruleMap.value("comment","").toString();
    m_rules->addRule(r);
    m_rulesEvaluated++;
}

void FirewallEngine::removeRule(const QString& ruleId)
{
    if (m_rules) m_rules->removeRule(ruleId);
}

QVariantList FirewallEngine::getRules() const
{
    if (!m_rules) return {};
    QVariantList out;
    for (const FirewallRule& r : m_rules->allRules())
        out.append(QVariantMap{{"id",r.id},{"name",r.name},{"src",r.src},
                                {"dst",r.dst},{"port",r.port},{"proto",r.proto},
                                {"action",r.action},{"priority",r.priority},
                                {"hits",r.hitCount},{"enabled",r.enabled}});
    return out;
}

void FirewallEngine::triggerDeviceScan(const QString& cidr, bool deep)
{
    if (m_deviceScanner) m_deviceScanner->scanSubnet(cidr, deep);
    if (m_winAgent) {
        
        emit logMessage("INFO", "[Scanner] Windows device scan initiated for " + cidr);
    }
}

QVariantList FirewallEngine::getDeviceScanResults() const
{
    if (!m_deviceScanner) return {};
    QVariantList out;
    for (const DeviceScanResult& r : m_deviceScanner->allResults())
        out.append(m_deviceScanner->lastResultAsMap(r.deviceIP));
    return out;
}

QVariantMap FirewallEngine::getAIStatus() const
{
    if (!m_ai) return {{"status","AI not initialized"}};
    QVariantMap status = m_ai->statistics();
    status["agents"] = QVariant(m_ai->agentStatus());
    status["recent_results"] = QVariant(m_ai->recentResults(20));
    return status;
}

QString FirewallEngine::loadAnthropicKey() const
{
    // Precedence: an explicit env var wins (lets Docker/systemd override), else
    // the GUI-persisted key file written by setAnthropicKeyRuntime().
    const QString env = qEnvironmentVariable("ANTHROPIC_API_KEY").trimmed();
    if (!env.isEmpty()) return env;
    QFile f(m_aiKeyPath);
    if (f.open(QFile::ReadOnly)) {
        const QString k = QString::fromUtf8(f.readAll()).trimmed();
        f.close();
        return k;
    }
    return QString();
}

QVariantMap FirewallEngine::aiKeyStatus() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    const bool configured = !m_anthropicKey.isEmpty();
    m["configured"] = configured;
    // Mask: show only the prefix + last 4 so the operator can confirm WHICH key
    // is set without ever exposing it. NEVER return the full key.
    if (configured && m_anthropicKey.size() > 12)
        m["masked"] = m_anthropicKey.left(8) + "…" + m_anthropicKey.right(4);
    else
        m["masked"] = configured ? QStringLiteral("set") : QString();
    // Where it came from — env vars cannot be changed from the GUI (the file can).
    const bool fromEnv = !qEnvironmentVariable("ANTHROPIC_API_KEY").trimmed().isEmpty();
    m["source"]   = fromEnv ? "environment" : (QFile::exists(m_aiKeyPath) ? "file" : "none");
    m["editable"] = !fromEnv;   // GUI edits write the file; an env override takes precedence
    return m;
}

bool FirewallEngine::setAnthropicKeyRuntime(const QString& keyIn, bool persist, QString& err)
{
    const QString key = keyIn.trimmed();
    // Light validation so a typo/paste-error doesn't silently disable the arbiter.
    // (Empty is allowed — it intentionally CLEARS the key / disables the AI layer.)
    if (!key.isEmpty() && !key.startsWith("sk-ant-")) {
        err = "That does not look like an Anthropic API key (it should start with 'sk-ant-').";
        return false;
    }
    if (!qEnvironmentVariable("ANTHROPIC_API_KEY").trimmed().isEmpty()) {
        err = "An ANTHROPIC_API_KEY environment variable is set and takes precedence; "
              "unset it to manage the key from here.";
        return false;
    }

    {
        QMutexLocker lk(&m_mutex);
        m_anthropicKey = key;
    }
    // Apply to every Claude consumer immediately — no restart needed.
    if (m_ai)           m_ai->setAnthropicKey(key);
    if (m_pentester)    m_pentester->setAnthropicKey(key);
    if (m_poly)         m_poly->setAnthropicKey(key);
    if (m_commanderFix) m_commanderFix->setAnthropicKey(key);
    if (m_reconAI)      m_reconAI->setAnthropicKey(key);

    if (persist) {
        QDir().mkpath(QFileInfo(m_aiKeyPath).absolutePath());
        if (key.isEmpty()) {
            QFile::remove(m_aiKeyPath);
        } else {
            QFile f(m_aiKeyPath);
            if (!f.open(QFile::WriteOnly | QFile::Truncate)) {
                err = "Key applied for this session, but could not be saved to "
                      + m_aiKeyPath + " (check permissions).";
                return false;
            }
            f.write(key.toUtf8());
            f.close();
            // 0600 — readable only by root (the service user). The key never sits
            // world-readable on disk.
            QFile::setPermissions(m_aiKeyPath, QFile::ReadOwner | QFile::WriteOwner);
        }
    }
    emit logMessage("INFO", QString("[AI] Anthropic API key %1 (%2) — arbiter %3")
        .arg(key.isEmpty() ? "cleared" : "updated",
             persist ? "saved" : "session-only",
             key.isEmpty() ? "disabled" : "enabled"));
    return true;
}

QVariantList FirewallEngine::getCriticalVulnerabilities() const
{
    if (!m_vulnFeed) return {};
    QVariantList out;
    for (const CVEEntry& e : m_vulnFeed->getCritical()) {
        out.append(QVariantMap{
            {"id",e.id},{"cvss",e.cvssV3},{"severity",e.severity},
            {"description",e.description.left(200)},{"patch",e.patchUrl},
            {"exploited",e.activelyExploited},{"kev",e.inCISAKEV},
            {"rule",e.firewallRule}
        });
        if (out.size() >= 100) break;
    }
    return out;
}

QVariantList FirewallEngine::getVPNTorDetections() const
{
    QMutexLocker lk(&m_mutex);
    return m_vpnDetections.mid(0, 500);
}

QVariantList FirewallEngine::getRecentAlerts(int max) const
{
    QMutexLocker lk(&m_mutex);
    return m_recentAlerts.mid(0, max);
}

QVariantMap FirewallEngine::getKnowledgeBaseStats() const
{
    if (!m_kb) return {};
    return m_kb->statistics();
}

void FirewallEngine::issueAICommand(const QString& command)
{
    if (m_ai) m_ai->claudeIssueDirective(command);
    emit logMessage("INFO", "[AI-CMD] Command issued to Claude: " + command.left(100));
}

QVariantMap FirewallEngine::statistics() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap s;
    s["running"]             = m_running;
    s["uptime_seconds"]      = m_startTime.secsTo(QDateTime::currentDateTime());
    s["interface"]           = m_interface;
    s["home_network"]        = m_homeNetwork;
    s["packets_processed"]   = m_packetsProcessed;
    s["threats_blocked"]     = m_threatsBlocked;
    s["rules_evaluated"]     = m_rulesEvaluated;
    s["recent_alerts"]       = m_recentAlerts.size();
    s["vpn_tor_detections"]  = m_vpnDetections.size();

    if (m_rules)      s["rules"]           = m_rules->statistics();
    if (m_ids)        s["ids"]             = m_ids->statistics();
    if (m_ueba)       s["ueba"]            = m_ueba->statistics();
    if (m_ssl)        s["ssl"]             = m_ssl->statistics();
    if (m_vpnDet)     s["vpn_tor"]         = m_vpnDet->statistics();
    if (m_vulnFeed)   s["vuln_feed"]       = m_vulnFeed->statistics();
    if (m_ai)         s["ai"]              = m_ai->statistics();
    if (m_kb)         s["knowledge_base"]  = m_kb->statistics();
    if (m_deviceScanner) s["scanner"]      = m_deviceScanner->statistics();
    if (m_ha)         s["ha"]              = m_ha->statistics();
    if (m_fleet)      s["fleet"]           = m_fleet->statistics();
    if (m_api)        s["api"]             = m_api->statistics();
    if (m_icap)       s["icap"]            = m_icap->statistics();
    return s;
}

// ── Engine on/off control ─────────────────────────────────────────────────
// A small registry of the engines that genuinely support being toggled. Each
// entry knows how to report its state and how to enable/disable itself. We only
// list engines with real start/stop (or setEnabled) — IDSEngine, DeviceScanner,
// VPNTorDetector etc. have no such control and are deliberately NOT exposed as
// toggles (a toggle that did nothing would be dishonest).
QVariantList FirewallEngine::engineStates() const
{
    QVariantList out;
    auto add = [&](const QString& name, const QString& desc, bool present, bool enabled) {
        if (!present) return;
        QVariantMap m;
        m["name"]    = name;
        m["description"] = desc;
        m["enabled"] = enabled;
        out.append(m);
    };
    add("BeaconDetector",      "C2 beaconing / periodicity detection",
        m_beacon != nullptr,      m_beacon && m_beacon->isRunning());
    add("ConnectionMonitor",   "Live /proc/net connection feed",
        m_connMonitor != nullptr, m_connMonitor && m_connMonitor->isRunning());
    add("DNSFirewall",         "DNS filtering / blocklist",
        m_dns != nullptr,         m_dnsEnabled);
    add("UEBAEngine",          "User/entity behavioral analytics",
        m_ueba != nullptr,        m_uebaEnabled);
    add("SSLInspector",        "TLS connection inspection",
        m_ssl != nullptr,         m_sslEnabled);
    add("VulnerabilityFeed",   "NVD / CISA KEV / GHSA feed",
        m_vulnFeed != nullptr,    m_vulnEnabled);
    add("DownloadInspector",   "File-analysis pipeline + watcher",
        m_dlInspector != nullptr, m_dlEnabled);
    add("DeceptionEngine",     "Decoy / honeytoken deployment",
        m_deception != nullptr,   m_deceptionEnabled);
    add("HoneypotEngine",      "Honeypot services",
        m_honeypot != nullptr,    m_honeypotEnabled);
    add("AIOrchestrator",      "AI analysis layer (needs API key)",
        m_ai != nullptr,          m_aiEnabled);
    add("PenTesterAgent",      "Read-only self-audit (AI reasoning)",
        m_pentester != nullptr,   m_pentesterEnabled);
    add("RedTeamHunter",       "Read-only self red-team checks",
        m_redTeam != nullptr,     m_redTeamEnabled);
    add("AttackTechniqueEngine","MITRE ATT&CK technique detection over endpoint telemetry",
        m_attackEngine != nullptr, m_attackEngine && m_attackEngine->isRunning());
    return out;
}

bool FirewallEngine::setEngineEnabled(const QString& name, bool enabled)
{
    auto toggle = [&](bool present, std::function<void()> on, std::function<void()> off,
                      bool& flag) -> bool {
        if (!present) return false;
        if (enabled) { on(); } else { off(); }
        flag = enabled;
        emit logMessage("INFO", QString("[Engine] %1 %2 via control API")
                        .arg(name, enabled ? "ENABLED" : "DISABLED"));
        return true;
    };

    if (name == "AttackTechniqueEngine") {
        bool tmp = enabled;   // real state is tracked by the engine's isRunning()
        return toggle(m_attackEngine, [&]{m_attackEngine->start();}, [&]{m_attackEngine->stop();}, tmp);
    }
    if (name == "BeaconDetector")
        return toggle(m_beacon, [&]{m_beacon->start();}, [&]{m_beacon->stop();}, m_beaconCtl);
    if (name == "ConnectionMonitor")
        return toggle(m_connMonitor, [&]{m_connMonitor->start();}, [&]{m_connMonitor->stop();}, m_connCtl);
    if (name == "DNSFirewall")
        return toggle(m_dns, [&]{m_dns->start();}, [&]{m_dns->stop();}, m_dnsEnabled);
    if (name == "UEBAEngine")
        return toggle(m_ueba, [&]{m_ueba->start();}, [&]{m_ueba->stop();}, m_uebaEnabled);
    if (name == "SSLInspector")
        return toggle(m_ssl, [&]{m_ssl->setEnabled(true);}, [&]{m_ssl->setEnabled(false);}, m_sslEnabled);
    if (name == "VulnerabilityFeed")
        return toggle(m_vulnFeed, [&]{m_vulnFeed->start();}, [&]{m_vulnFeed->stop();}, m_vulnEnabled);
    if (name == "DownloadInspector")
        return toggle(m_dlInspector, [&]{m_dlInspector->start();}, [&]{m_dlInspector->stop();}, m_dlEnabled);
    if (name == "DeceptionEngine")
        return toggle(m_deception, [&]{m_deception->start();}, [&]{m_deception->stop();}, m_deceptionEnabled);
    if (name == "HoneypotEngine")
        return toggle(m_honeypot, [&]{m_honeypot->start();}, [&]{m_honeypot->stop();}, m_honeypotEnabled);
    if (name == "AIOrchestrator")
        return toggle(m_ai, [&]{m_ai->start();}, [&]{m_ai->stop();}, m_aiEnabled);
    if (name == "PenTesterAgent")
        return toggle(m_pentester, [&]{m_pentester->start();}, [&]{m_pentester->stop();}, m_pentesterEnabled);
    if (name == "RedTeamHunter")
        return toggle(m_redTeam, [&]{m_redTeam->start();}, [&]{m_redTeam->stop();}, m_redTeamEnabled);
    return false;  // unknown / non-controllable engine
}

void FirewallEngine::setFleetApplyEnabled(bool on)
{
    { QMutexLocker lk(&m_mutex); if (m_fleetApplyEnabled == on) return; m_fleetApplyEnabled = on; }
    emit logMessage("WARN", QString("[Fleet] Remote-policy apply %1 by operator.")
                                .arg(on ? "ENABLED (tighten-only)" : "DISABLED (receive+log only)"));
}
bool        FirewallEngine::fleetApplyEnabled() const { QMutexLocker lk(&m_mutex); return m_fleetApplyEnabled; }
QVariantMap FirewallEngine::lastFleetPolicy()  const  { QMutexLocker lk(&m_mutex); return m_lastFleetPolicy; }

void FirewallEngine::applyFleetPolicy(const QString& policyId, const QVariantMap& policy)
{
    bool enabled;
    { QMutexLocker lk(&m_mutex); enabled = m_fleetApplyEnabled; }
    if (!enabled) {
        emit logMessage("WARN", QString("[Fleet] Policy %1 received but NOT applied — remote apply is OFF "
                                        "(operator opt-in required). Held for review.").arg(policyId));
        QMutexLocker lk(&m_mutex);
        m_lastFleetPolicy = QVariantMap{ {"policy_id", policyId}, {"applied", false},
            {"reason", "apply disabled (opt-in required)"},
            {"at", QDateTime::currentDateTime().toString(Qt::ISODate)} };
        return;
    }

    QStringList applied, rejected, deferred;

    // (1) engines_enable — ENABLE protections only (one-way ratchet).
    for (const QVariant& v : policy.value("engines_enable").toList()) {
        const QString name = v.toString();
        if (setEngineEnabled(name, true)) applied  << "engine_enable:" + name;
        else                              rejected << "engine_enable:" + name + " (unknown engine)";
    }

    // (2) siem_targets — add telemetry export (validated by SIEMConnector). Tighten = more visibility.
    if (m_siem) {
        for (const QVariant& v : policy.value("siem_targets").toList()) {
            QString err;
            if (m_siem->addTargetFromMap(v.toMap(), &err))
                applied  << "siem_target:" + v.toMap().value("name").toString();
            else
                rejected << "siem_target (" + err + ")";
        }
    }

    // (3) Anything that would LOOSEN security is refused outright — the ratchet.
    for (const QString& k : { QStringLiteral("engines_disable"), QStringLiteral("allow_rules"),
                              QStringLiteral("firewall_allow"),  QStringLiteral("whitelist_ip"),
                              QStringLiteral("bypass"),          QStringLiteral("disable_stealth") }) {
        if (policy.contains(k)) rejected << k + " (refused: remote policy may only tighten security)";
    }

    // (4) Block-rule push is higher-risk (a too-broad block = self-DoS) → deferred to a
    //     stricter-validation slice, never applied blindly.
    if (policy.contains("block_rules"))
        deferred << "block_rules (needs anti-lockout/breadth validation — not applied this version)";

    // (5) Unknown keys are ignored + noted.
    static const QStringList known = { "engines_enable", "engines_disable", "siem_targets",
        "allow_rules", "firewall_allow", "whitelist_ip", "bypass", "disable_stealth", "block_rules" };
    for (auto it = policy.constBegin(); it != policy.constEnd(); ++it)
        if (!known.contains(it.key())) deferred << "unknown:" + it.key();

    emit logMessage("INFO", QString("[Fleet] Policy %1 applied — %2 applied, %3 rejected, %4 deferred.")
        .arg(policyId).arg(applied.size()).arg(rejected.size()).arg(deferred.size()));
    if (!rejected.isEmpty())
        emit logMessage("WARN", "[Fleet] Policy rejected items: " + rejected.join("; ").left(400));

    QMutexLocker lk(&m_mutex);
    m_lastFleetPolicy = QVariantMap{ {"policy_id", policyId}, {"applied", true},
        {"applied_items", applied}, {"rejected_items", rejected}, {"deferred_items", deferred},
        {"at", QDateTime::currentDateTime().toString(Qt::ISODate)} };
}

void FirewallEngine::loadConfig(const QString& path)
{
    QFile f(path);
    if (!f.open(QFile::ReadOnly)) return;
    QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) return;
    QJsonObject cfg = doc.object();
    m_interface   = cfg["interface"].toString("eth0");
    m_homeNetwork = cfg["home_network"].toString("192.168.0.0/16");
    emit logMessage("INFO", "[Engine] Config loaded from " + path);
}

void FirewallEngine::saveConfig(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::WriteOnly)) return;
    QJsonObject cfg{
        {"interface",   m_interface},
        {"home_network",m_homeNetwork},
    };
    f.write(QJsonDocument(cfg).toJson(QJsonDocument::Indented));
}
