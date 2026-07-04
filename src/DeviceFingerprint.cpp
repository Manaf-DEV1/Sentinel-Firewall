// ============================================================================
//  SentinelFirewall v9.7
//  Created by: Manaf AL-Dulaimi
//  © 2026 Manaf AL-Dulaimi. All rights reserved.
// ============================================================================
#include "DeviceFingerprint.h"
#include "FirewallEngine.h"
#include "DeviceScanner.h"
#include "ForensicTimeline.h"
#include "XDREngine.h"
#include "JA4Fingerprinter.h"
#include "PostExploitLogger.h"

#include <QMutexLocker>
#include <QRegularExpression>
#include <QFile>
#include <QTextStream>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>


DeviceFingerprint::DeviceFingerprint(QObject* parent) : QObject(parent)
{
    m_recomputeTimer = new QTimer(this);
    m_recomputeTimer->setInterval(300 * 1000);
    connect(m_recomputeTimer, &QTimer::timeout, this, &DeviceFingerprint::onRecomputeTimer);
}

DeviceFingerprint::~DeviceFingerprint() { stop(); }

void DeviceFingerprint::setFirewallEngine(FirewallEngine* fw)        { m_fw = fw; }
void DeviceFingerprint::setDeviceScanner(DeviceScanner* d)            { m_scanner = d; }
void DeviceFingerprint::setForensicTimeline(ForensicTimeline* t)      { m_timeline = t; }
void DeviceFingerprint::setXDREngine(XDREngine* x)                    { m_xdr = x; }
void DeviceFingerprint::setJA4Fingerprinter(JA4Fingerprinter* j)      { m_ja4Engine = j; }
void DeviceFingerprint::setPostExploitLogger(PostExploitLogger* p)    { m_postExploit = p; }

bool DeviceFingerprint::isRunning() const { return m_running; }


void DeviceFingerprint::initOUIDatabase()
{
    auto add = [this](const QString& prefix, const QString& vendor) {
        m_macVendorCache[prefix.toUpper()] = vendor;
    };

    add("00:1A:79", "Cisco");
    add("00:1B:54", "Cisco");
    add("00:1F:9D", "Cisco");
    add("00:24:F7", "Cisco");
    add("00:23:5D", "Cisco");
    add("F0:7F:06", "Cisco Meraki");
    add("EC:1A:59", "Cisco Meraki");

    add("00:14:22", "Dell");
    add("00:1E:C9", "Dell");
    add("00:24:E8", "Dell");
    add("F8:DB:88", "Dell");
    add("18:03:73", "Dell");
    add("F8:BC:12", "Dell");

    add("00:1B:78", "Hewlett-Packard");
    add("3C:D9:2B", "HPE");
    add("9C:8E:99", "HPE");
    add("00:25:B3", "Hewlett-Packard");
    add("00:1F:29", "HP Printer");
    add("3C:52:82", "HP Printer");

    add("A4:5E:60", "Apple");
    add("3C:15:C2", "Apple");
    add("B8:E8:56", "Apple");
    add("8C:85:90", "Apple");
    add("F0:18:98", "Apple");
    add("D0:81:7A", "Apple");
    add("88:1F:A1", "Apple");
    add("38:F9:D3", "Apple");

    add("FC:01:7C", "Samsung");
    add("E8:50:8B", "Samsung");
    add("00:23:39", "Samsung");
    add("84:38:38", "Samsung");

    add("00:24:81", "Intel");
    add("D4:5D:64", "Intel");
    add("E0:DB:55", "Intel");
    add("AC:DE:48", "Intel");

    add("BC:5F:F4", "ASRock");
    add("00:E0:4C", "Realtek");
    add("52:54:00", "Realtek (QEMU/KVM)");
    add("00:0F:73", "Realtek");

    add("00:11:32", "Synology");
    add("00:08:9B", "Synology");
    add("24:5E:BE", "QNAP");

    add("B8:27:EB", "Raspberry Pi");
    add("DC:A6:32", "Raspberry Pi");
    add("E4:5F:01", "Raspberry Pi");

    add("28:6D:CD", "Apple TV");
    add("3C:5A:B4", "Google Nest");
    add("18:B4:30", "Nest Labs");
    add("54:60:09", "Google");
    add("44:07:0B", "Google");
    add("F4:F5:D8", "Google");

    add("EC:FA:BC", "Amazon Echo");
    add("FC:65:DE", "Amazon");
    add("44:65:0D", "Amazon Echo");
    add("84:D6:D0", "Amazon");

    add("EC:1A:59", "Belkin");
    add("EC:71:DB", "TP-Link");
    add("50:C7:BF", "TP-Link");
    add("AC:84:C6", "TP-Link");
    add("18:D6:C7", "TP-Link");

    add("D8:50:E6", "ASUS");
    add("00:E0:18", "ASUS");
    add("38:2C:4A", "ASUS");

    add("00:0F:CC", "Netgear");
    add("28:C6:8E", "Netgear");
    add("28:80:88", "Netgear");

    add("00:18:71", "Ubiquiti");
    add("78:8A:20", "Ubiquiti");
    add("FC:EC:DA", "Ubiquiti");

    add("64:D1:54", "MikroTik");
    add("4C:5E:0C", "MikroTik");
    add("E4:8D:8C", "MikroTik");

    add("AC:A3:1E", "Aruba (HPE)");
    add("00:0B:86", "Aruba");

    add("00:50:56", "VMware");
    add("00:0C:29", "VMware");
    add("00:1C:14", "VMware");
    add("00:05:69", "VMware");
    add("08:00:27", "VirtualBox");
    add("00:15:5D", "Microsoft Hyper-V");

    add("00:00:0C", "Cisco IOS");
    add("00:90:0B", "Lanner Electronics");
    add("00:08:54", "Netronix");

    add("00:1C:06", "Siemens (PLC)");
    add("00:0F:73", "Siemens (PLC)");
    add("28:63:36", "Siemens");
    add("00:1B:1B", "Siemens");
    add("00:1E:EF", "Siemens");

    add("00:80:F4", "Telemecanique (Schneider PLC)");
    add("00:00:BC", "Allen-Bradley (Rockwell)");
    add("00:0F:73", "Rockwell Automation");
    add("00:50:56", "Rockwell");

    add("00:0C:AC", "Honeywell");
    add("00:40:9D", "DigiBoard");

    add("00:08:9B", "ICS Triplex (PLC)");
    add("00:60:8C", "3Com (Industrial)");
    add("00:00:C0", "Western Digital");

    add("28:57:BE", "Hikvision");
    add("44:19:B6", "Hikvision");
    add("BC:AD:28", "Hikvision");
    add("4C:BD:8F", "Hikvision");

    add("3C:EF:8C", "Dahua");
    add("90:02:A9", "Dahua");
    add("4C:11:BF", "Dahua");

    add("00:40:8C", "Axis Communications");
    add("AC:CC:8E", "Axis Communications");

    add("00:23:24", "Polycom");
    add("00:90:33", "Yokogawa");
    add("00:80:F0", "Mitsubishi Electric");
    add("00:60:6E", "ABB");
    add("00:0D:8D", "Emerson");
    add("00:1E:7B", "GE Industrial");

    add("00:50:C2", "Tesla Motors");
    add("3C:A1:0D", "Sony Mobile");
    add("00:23:7F", "Nintendo");
    add("00:1F:32", "Nintendo");
    add("00:50:E0", "Microsoft Xbox");

    add("00:E0:91", "LG Electronics");
    add("3C:CD:93", "LG Electronics");
}


void DeviceFingerprint::initTCPSignatureDB() { /* p0f-style logic in classifyByTCPSig */ }


void DeviceFingerprint::initJA4DB()
{
    auto add = [this](const QString& prefix, const QString& client) {
        m_ja4UserAgentMap[prefix] = client;
    };

    add("t13d1516h2_8daaf6152771", "Chrome");
    add("t13d1715h2_5b57614c22b0", "Firefox");
    add("t13d1517h2_8daaf6152771", "Chrome Android");
    add("t13d1714h2_5b57614c22b0", "Firefox Android");
    add("t13d2114h2", "Safari (macOS)");
    add("t13d2113h2", "Safari (iOS)");
    add("t13d1516h2_acb858a92679", "Edge");
    add("t13d0309h2", "curl");
    add("t13d020Ph2", "python-requests");
    add("t13d031Ah2", "Go-http-client");
    add("t12d040701", "Tor Browser");
    add("t12d010800_e4fe140e8c43_2d0c4d3df3d6", "Cobalt Strike default profile");
    add("t13d301600_4dc40c2a2bf8", "Mythic Apollo");
    add("t13d301700_2a0d4f24c0f2", "Sliver implant");
    add("t13d310500", "Empire stager");
    add("t12d211500", "Metasploit Meterpreter");
}


void DeviceFingerprint::initMDNSServiceMap()
{
    auto add = [this](const QString& service, const QString& vendor) {
        m_mdnsServiceMap[service.toLower()] = vendor;
    };

    add("_airplay._tcp", "Apple (AirPlay)");
    add("_raop._tcp", "Apple AirTunes");
    add("_companion-link._tcp", "Apple");
    add("_homekit._tcp", "Apple HomeKit");
    add("_apple-mobdev2._tcp", "Apple iOS device");
    add("_googlecast._tcp", "Chromecast");
    add("_googlerpc._tcp", "Google");
    add("_googlezone._tcp", "Google Cast Group");
    add("_ipp._tcp", "Network Printer (IPP)");
    add("_pdl-datastream._tcp", "Network Printer (JetDirect 9100)");
    add("_printer._tcp", "Network Printer (LPR)");
    add("_print-caps._tcp", "Print Capabilities");
    add("_hap._tcp", "HomeKit Accessory");
    add("_esphomelib._tcp", "ESPHome IoT");
    add("_hue._tcp", "Philips Hue");
    add("_spotify-connect._tcp", "Spotify Connect");
    add("_sonos._tcp", "Sonos Speaker");
    add("_amzn-wplay._tcp", "Amazon FireTV");
    add("_workstation._tcp", "Linux/macOS workstation");
    add("_smb._tcp", "SMB share host");
    add("_afpovertcp._tcp", "AFP file server");
    add("_nfs._tcp", "NFS host");
    add("_ssh._tcp", "SSH host");
    add("_rfb._tcp", "VNC host");
    add("_http._tcp", "HTTP server");
    add("_https._tcp", "HTTPS server");
    add("_device-info._tcp", "device info advertised");
}


QString DeviceFingerprint::lookupMACVendor(const QString& mac) const
{
    QString normalized = QString(mac).replace('-', ':').replace('.', ':').toUpper();
    QString prefix = normalized.left(8);
    return m_macVendorCache.value(prefix);
}


void DeviceFingerprint::classifyByVendor(DeviceProfile& p)
{
    QString v = p.vendor.toLower();
    if (v.isEmpty()) return;
    p.signals_collected.append("mac_vendor:" + p.vendor);

    if (v.contains("siemens") || v.contains("schneider") || v.contains("rockwell") ||
        v.contains("triplex") || v.contains("honeywell") || v.contains("telemecanique") ||
        v.contains("yokogawa") || v.contains("mitsubishi") || v.contains("emerson") ||
        v.contains("abb") || v.contains("ge industrial") || v.contains("allen-bradley")) {
        p.deviceClass = DeviceClass::PLC_SCADA;
        p.isOT = true; p.isSCADA = true;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.85);
        return;
    }
    if (v.contains("hikvision") || v.contains("dahua") || v.contains("axis communications")) {
        p.deviceClass = DeviceClass::CAMERA;
        p.isCamera = true; p.isIoT = true;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.92);
        return;
    }
    if (v.contains("hp printer") || (v.contains("hewlett") && p.openPorts.contains("9100"))) {
        p.deviceClass = DeviceClass::PRINTER;
        p.isPrinter = true;
        p.manufacturer = "HP";
        p.confidence = qMax(p.confidence, 0.90);
        return;
    }
    if (v.contains("raspberry pi")) {
        p.deviceClass = DeviceClass::IOT_GENERIC;
        p.isIoT = true;
        p.manufacturer = "Raspberry Pi Foundation";
        p.osFamily = OSFamily::LINUX;
        p.confidence = qMax(p.confidence, 0.75);
        return;
    }
    if (v.contains("nest") || v.contains("google") || v.contains("amazon echo") ||
        v.contains("amazon ") || v.contains("philips hue") || v.contains("sonos") ||
        v.contains("belkin") || v.contains("tp-link") || v.contains("esphome")) {
        p.deviceClass = DeviceClass::SMART_HOME_HUB;
        p.isIoT = true;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.70);
        return;
    }
    if (v.contains("apple")) {
        p.osFamily = OSFamily::MACOS;
        p.manufacturer = "Apple";
        if (p.deviceClass == DeviceClass::UNKNOWN) {
            p.deviceClass = DeviceClass::WORKSTATION;
        }
        p.confidence = qMax(p.confidence, 0.6);
        return;
    }
    if (v.contains("samsung") || v.contains("lg electronics") ||
        v.contains("sony mobile") || v.contains("xiaomi")) {
        p.deviceClass = DeviceClass::MOBILE;
        p.isMobile = true;
        p.osFamily = OSFamily::ANDROID;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.55);
        return;
    }
    if (v.contains("vmware") || v.contains("virtualbox") || v.contains("hyper-v") ||
        v.contains("qemu") || v.contains("kvm")) {
        p.deviceClass = DeviceClass::VIRTUAL_MACHINE;
        p.isVM = true;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.95);
        return;
    }
    if (v.contains("cisco") || v.contains("meraki") || v.contains("aruba") ||
        v.contains("ubiquiti") || v.contains("mikrotik") || v.contains("netgear") ||
        v.contains("tp-link") || v.contains("asus") || v.contains("juniper") ||
        v.contains("fortinet") || v.contains("palo alto")) {
        p.deviceClass = DeviceClass::ROUTER_SWITCH;
        p.manufacturer = p.vendor;
        if (v.contains("cisco"))         p.osFamily = OSFamily::CISCO_IOS;
        else if (v.contains("juniper"))  p.osFamily = OSFamily::JUNOS;
        p.confidence = qMax(p.confidence, 0.70);
        return;
    }
    if (v.contains("synology") || v.contains("qnap")) {
        p.deviceClass = DeviceClass::NAS;
        p.manufacturer = p.vendor;
        p.osFamily = OSFamily::LINUX;
        p.confidence = qMax(p.confidence, 0.92);
        return;
    }
    if (v.contains("dell") || v.contains("intel")) {
        p.deviceClass = DeviceClass::WORKSTATION;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.5);
        return;
    }
    if (v.contains("apple tv") || v.contains("chromecast") || v.contains("firetv") ||
        v.contains("amazon firetv")) {
        p.deviceClass = DeviceClass::SMART_TV;
        p.isIoT = true;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.85);
        return;
    }
    if (v.contains("xbox") || v.contains("nintendo")) {
        p.deviceClass = DeviceClass::GAMING_CONSOLE;
        p.manufacturer = p.vendor;
        p.confidence = qMax(p.confidence, 0.90);
        return;
    }
}


void DeviceFingerprint::classifyByBanner(DeviceProfile& p, const QString& banner)
{
    p.signals_collected.append("banner");
    QString b = banner;
    if (b.contains("HP LaserJet") || b.contains("HP-IPP") ||
        b.contains("Hewlett-Packard") || b.contains("HP/")) {
        p.deviceClass = DeviceClass::PRINTER; p.isPrinter = true;
        p.manufacturer = "HP";
        p.confidence = qMax(p.confidence, 0.95);
    }
    if (b.contains("Brother") || b.contains("Canon iR") || b.contains("Xerox") ||
        b.contains("EPSON") || b.contains("Kyocera") || b.contains("Lexmark")) {
        p.deviceClass = DeviceClass::PRINTER; p.isPrinter = true;
        p.confidence = qMax(p.confidence, 0.92);
    }
    if (b.contains("Hikvision") || b.contains("Dahua") ||
        b.contains("Axis Communications") || b.contains("Webcam Server")) {
        p.deviceClass = DeviceClass::CAMERA; p.isCamera = true; p.isIoT = true;
        p.confidence = qMax(p.confidence, 0.95);
    }

    if (b.contains("OpenSSH")) {
        p.osFamily = OSFamily::LINUX;
        QRegularExpression re("OpenSSH_([\\d.]+)");
        auto m = re.match(b);
        if (m.hasMatch()) p.osVersion = "OpenSSH " + m.captured(1);
    }
    if (b.contains("Apache")) {
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::SERVER;
        if (p.osFamily == OSFamily::UNKNOWN_OS) p.osFamily = OSFamily::LINUX;
    }
    if (b.contains("nginx")) {
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::SERVER;
    }
    if (b.contains("Microsoft-IIS") || b.contains("Microsoft Windows")) {
        p.osFamily = OSFamily::WINDOWS;
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::SERVER;
    }
    if (b.contains("MySQL") || b.contains("MariaDB") || b.contains("PostgreSQL") ||
        b.contains("MSSQL")) {
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::SERVER;
    }

    if (b.contains("Modicon") || b.contains("ControlLogix") || b.contains("FactoryTalk") ||
        b.contains("WinCC") || b.contains("iFIX") ||
        b.contains("S7-200") || b.contains("S7-300") || b.contains("S7-400") ||
        b.contains("S7-1200") || b.contains("S7-1500") || b.contains("Modbus") ||
        b.contains("DNP3") || b.contains("BACnet")) {
        p.deviceClass = DeviceClass::PLC_SCADA;
        p.isOT = true; p.isSCADA = true;
        p.confidence = qMax(p.confidence, 0.95);
    }
    if (b.contains("HMI") || b.contains("Wonderware") || b.contains("InTouch")) {
        p.deviceClass = DeviceClass::HMI;
        p.isOT = true;
        p.confidence = qMax(p.confidence, 0.85);
    }
    if (b.contains("Historian") || b.contains("PI Server") || b.contains("Pi-Vision")) {
        p.deviceClass = DeviceClass::HISTORIAN;
        p.isOT = true;
        p.confidence = qMax(p.confidence, 0.85);
    }
}


void DeviceFingerprint::classifyByTCPSig(DeviceProfile& p, const TCPSignature& s)
{
    p.signals_collected.append(QString("tcp:ttl=%1,win=%2,mss=%3").arg(s.initialTTL).arg(s.windowSize).arg(s.mss));
    if (s.initialTTL >= 250) {
        p.osFamily = OSFamily::CISCO_IOS;
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::ROUTER_SWITCH;
        p.confidence = qMax(p.confidence, 0.65);
        return;
    }
    if (s.initialTTL == 128 || s.initialTTL >= 100) {
        p.osFamily = OSFamily::WINDOWS;
        if (s.windowSize == 64240) {
            p.osVersion = "Windows 10/11/Server 2019+";
            p.confidence = qMax(p.confidence, 0.75);
        } else if (s.windowSize == 8192) {
            p.osVersion = "Windows 7/8";
            p.confidence = qMax(p.confidence, 0.7);
        } else {
            p.confidence = qMax(p.confidence, 0.55);
        }
        return;
    }
    if (s.initialTTL == 64) {
        if (s.windowSize == 65535 && s.mss == 1460) {
            p.osFamily = OSFamily::MACOS;
            p.confidence = qMax(p.confidence, 0.6);
        } else if (s.windowSize == 65535) {
            p.osFamily = OSFamily::LINUX;
            p.osVersion = "Linux 4.x+";
            p.confidence = qMax(p.confidence, 0.65);
        } else if (s.windowSize >= 14600 && s.windowSize <= 29200) {
            p.osFamily = OSFamily::LINUX;
            p.confidence = qMax(p.confidence, 0.6);
        } else if (s.windowSize <= 5840) {
            p.osFamily = OSFamily::EMBEDDED_RTOS;
            if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::IOT_GENERIC;
            p.isIoT = true;
            p.confidence = qMax(p.confidence, 0.5);
        }
        return;
    }
    if (s.initialTTL == 32) {
        p.osFamily = OSFamily::EMBEDDED_RTOS;
        if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::IOT_GENERIC;
        p.isIoT = true;
        p.confidence = qMax(p.confidence, 0.55);
    }
}


void DeviceFingerprint::classifyByUserAgent(DeviceProfile& p, const QString& ua)
{
    if (ua.isEmpty()) return;
    p.signals_collected.append("ua");
    if (!p.userAgents.contains(ua)) p.userAgents.append(ua);

    QString u = ua;
    if (u.contains("Windows NT 10.0"))      { p.osFamily = OSFamily::WINDOWS; p.osVersion = "Windows 10/11"; }
    else if (u.contains("Windows NT 6.3"))  { p.osFamily = OSFamily::WINDOWS; p.osVersion = "Windows 8.1"; }
    else if (u.contains("Windows NT 6.1"))  { p.osFamily = OSFamily::WINDOWS; p.osVersion = "Windows 7"; }
    else if (u.contains("Mac OS X")) {
        p.osFamily = OSFamily::MACOS;
        QRegularExpression re("Mac OS X (\\d+[._]\\d+)");
        auto m = re.match(u);
        if (m.hasMatch()) p.osVersion = "macOS " + m.captured(1).replace('_', '.');
    }
    else if (u.contains("iPhone OS"))       { p.osFamily = OSFamily::IOS; p.isMobile = true; p.deviceClass = DeviceClass::MOBILE; }
    else if (u.contains("Android")) {
        p.osFamily = OSFamily::ANDROID; p.isMobile = true; p.deviceClass = DeviceClass::MOBILE;
        QRegularExpression re("Android (\\d+(?:\\.\\d+)?)");
        auto m = re.match(u);
        if (m.hasMatch()) p.osVersion = "Android " + m.captured(1);
    }
    else if (u.contains("Linux"))           { p.osFamily = OSFamily::LINUX; }
    else if (u.contains("FreeBSD") || u.contains("OpenBSD") || u.contains("NetBSD")) {
        p.osFamily = OSFamily::BSD;
    }

    if (u.contains("iPad"))            { p.deviceClass = DeviceClass::MOBILE; p.model = "iPad"; }
    if (u.contains("iPhone"))          { p.deviceClass = DeviceClass::MOBILE; p.model = "iPhone"; }
    if (u.contains("Macintosh"))       { p.deviceClass = DeviceClass::WORKSTATION; }
    if (u.contains("Tablet"))          { p.deviceClass = DeviceClass::MOBILE; }
    if (u.contains("SmartTV"))         { p.deviceClass = DeviceClass::SMART_TV; p.isIoT = true; }
    if (u.contains("PlayStation"))     { p.deviceClass = DeviceClass::GAMING_CONSOLE; }
    if (u.contains("Xbox"))            { p.deviceClass = DeviceClass::GAMING_CONSOLE; }

    if (u.startsWith("curl/") || u.startsWith("Wget/")) {
        p.signals_collected.append("automated-client:" + u.split(' ').first());
    }
    if (u.contains("python-requests") || u.contains("python-urllib")) {
        p.signals_collected.append("automated-client:python");
    }
    if (u.contains("Go-http-client")) {
        p.signals_collected.append("automated-client:go");
    }
    if (u.contains("sqlmap") || u.contains("Nikto") || u.contains("nmap") ||
        u.contains("masscan") || u.contains("zgrab")) {
        p.signals_collected.append("scanner-client");
        p.isAnomalous = true;
        p.anomalyReason = "user-agent indicates security scanner";
    }
    p.confidence = qMax(p.confidence, 0.5);
}


void DeviceFingerprint::classifyByMDNS(DeviceProfile& p, const QString& serviceType)
{
    QString s = serviceType.toLower();
    if (!p.mdnsServices.contains(s)) p.mdnsServices.append(s);
    p.signals_collected.append("mdns:" + s);
    QString hit = m_mdnsServiceMap.value(s);
    if (hit.isEmpty()) return;
    if (s.startsWith("_ipp") || s.startsWith("_pdl") || s.startsWith("_printer")) {
        p.deviceClass = DeviceClass::PRINTER; p.isPrinter = true;
        p.confidence = qMax(p.confidence, 0.92);
    } else if (s.startsWith("_airplay") || s.startsWith("_raop") || s.contains("apple-mobdev")) {
        p.manufacturer = "Apple";
        p.osFamily = OSFamily::MACOS;
        p.confidence = qMax(p.confidence, 0.7);
    } else if (s.contains("googlecast")) {
        p.deviceClass = DeviceClass::SMART_TV;
        p.isIoT = true;
        p.manufacturer = "Google";
        p.confidence = qMax(p.confidence, 0.9);
    } else if (s.contains("hap") || s.contains("homekit") || s.contains("esphome") ||
               s.contains("hue") || s.contains("sonos") || s.contains("amzn")) {
        p.deviceClass = DeviceClass::SMART_HOME_HUB;
        p.isIoT = true;
        p.confidence = qMax(p.confidence, 0.85);
    }
}


void DeviceFingerprint::classifyByJA4(DeviceProfile& p, const QString& ja4)
{
    if (ja4.isEmpty()) return;
    if (!p.ja4Fingerprints.contains(ja4)) p.ja4Fingerprints.append(ja4);
    p.signals_collected.append("ja4:" + ja4);
    // JA4 = a_b_c (a = TLS version/SNI/cipher+ext counts; b = sorted-cipher hash;
    // c = sorted-extension hash). Exact full-hash startsWith misses malleable C2
    // (Cobalt Strike profiles, Sliver/Mythic/Havoc) that rotate ciphers OR
    // extensions. Also match FUZZILY: same structural 'a' part AND at least one of
    // the b/c hashes — catches single-component rotation without the false-positive
    // storm of an 'a'-only match.
    for (auto it = m_ja4UserAgentMap.constBegin(); it != m_ja4UserAgentMap.constEnd(); ++it) {
        const QString& known = it.key();
        const bool exact = ja4.startsWith(known);
        bool fuzzy = false;
        if (!exact && known.count('_') >= 2 && ja4.count('_') >= 2) {
            const QString ka = known.section('_',0,0), kb = known.section('_',1,1), kc = known.section('_',2,2);
            const QString ja = ja4.section('_',0,0),   jb = ja4.section('_',1,1),   jc = ja4.section('_',2,2);
            fuzzy = (!ka.isEmpty() && ka == ja) && (kb == jb || kc == jc);
        }
        if (exact || fuzzy) {
            QString client = it.value();
            p.signals_collected.append((fuzzy ? "ja4-client~:" : "ja4-client:") + client);
            if (client.contains("Cobalt Strike") || client.contains("Mythic") ||
                client.contains("Sliver") || client.contains("Empire") ||
                client.contains("Meterpreter")) {
                p.isAnomalous = true;
                p.anomalyReason = QString("TLS fingerprint %1 C2 framework: %2")
                    .arg(fuzzy ? "structurally matches (rotated ciphers/exts)" : "matches", client);
            }
            if (client == "Tor Browser") p.signals_collected.append("tor-client");
            if (exact) return;   // exact is definitive; on fuzzy keep scanning for a better hit
        }
    }
}


void DeviceFingerprint::classifyBySNMP(DeviceProfile& p, const QString& sysDescr)
{
    if (sysDescr.isEmpty()) return;
    p.snmpSysDescr = sysDescr;
    p.signals_collected.append("snmp");
    if (sysDescr.contains("Cisco IOS")) {
        p.deviceClass = DeviceClass::ROUTER_SWITCH;
        p.osFamily = OSFamily::CISCO_IOS;
        p.manufacturer = "Cisco";
        QRegularExpression re("Version ([\\d.]+)");
        auto m = re.match(sysDescr);
        if (m.hasMatch()) p.osVersion = "IOS " + m.captured(1);
        p.confidence = qMax(p.confidence, 0.95);
    } else if (sysDescr.contains("JUNOS")) {
        p.deviceClass = DeviceClass::ROUTER_SWITCH;
        p.osFamily = OSFamily::JUNOS;
        p.manufacturer = "Juniper";
        p.confidence = qMax(p.confidence, 0.95);
    } else if (sysDescr.contains("Linux") && sysDescr.contains("kernel")) {
        p.osFamily = OSFamily::LINUX;
        p.confidence = qMax(p.confidence, 0.85);
    } else if (sysDescr.contains("HP ETHERNET") || sysDescr.contains("LaserJet")) {
        p.deviceClass = DeviceClass::PRINTER;
        p.isPrinter = true;
        p.manufacturer = "HP";
        p.confidence = qMax(p.confidence, 0.95);
    } else if (sysDescr.contains("Siemens") || sysDescr.contains("SIMATIC")) {
        p.deviceClass = DeviceClass::PLC_SCADA;
        p.isOT = true; p.isSCADA = true;
        p.manufacturer = "Siemens";
        p.confidence = qMax(p.confidence, 0.95);
    }
}


void DeviceFingerprint::classifyByPorts(DeviceProfile& p)
{
    if (p.openPorts.isEmpty()) return;
    p.signals_collected.append("ports:" + p.openPorts.join(","));
    for (const QString& port : p.openPorts) {
        if (port == "9100") {
            p.deviceClass = DeviceClass::PRINTER; p.isPrinter = true;
            p.confidence = qMax(p.confidence, 0.85);
        }
        if (port == "554" || port == "8554" || port == "8000") {
            if (p.deviceClass == DeviceClass::UNKNOWN) {
                p.deviceClass = DeviceClass::CAMERA;
                p.isCamera = true; p.isIoT = true;
                p.confidence = qMax(p.confidence, 0.55);
            }
        }
        if (port == "502") {
            p.deviceClass = DeviceClass::PLC_SCADA;
            p.isOT = true; p.isSCADA = true;
            p.confidence = qMax(p.confidence, 0.95);
        }
        if (port == "102") {
            p.deviceClass = DeviceClass::PLC_SCADA;
            p.isOT = true; p.isSCADA = true;
            p.manufacturer = "Siemens (likely)";
            p.confidence = qMax(p.confidence, 0.95);
        }
        if (port == "44818") {
            p.deviceClass = DeviceClass::PLC_SCADA;
            p.isOT = true; p.isSCADA = true;
            p.manufacturer = "Rockwell/Allen-Bradley (likely)";
            p.confidence = qMax(p.confidence, 0.95);
        }
        if (port == "47808") {
            p.deviceClass = DeviceClass::PLC_SCADA;
            p.isOT = true; p.isSCADA = true;
            p.signals_collected.append("bacnet");
            p.confidence = qMax(p.confidence, 0.90);
        }
        if (port == "1883" || port == "8883") {
            if (p.deviceClass == DeviceClass::UNKNOWN) {
                p.deviceClass = DeviceClass::IOT_GENERIC;
                p.isIoT = true;
                p.confidence = qMax(p.confidence, 0.50);
            }
        }
        if (port == "5060" || port == "5061") {
            if (p.deviceClass == DeviceClass::UNKNOWN) {
                p.deviceClass = DeviceClass::IOT_GENERIC;
                p.confidence = qMax(p.confidence, 0.40);
            }
        }
        if (port == "3389") {
            p.osFamily = OSFamily::WINDOWS;
            if (p.deviceClass == DeviceClass::UNKNOWN) p.deviceClass = DeviceClass::WORKSTATION;
        }
        if (port == "445") {
            if (p.osFamily == OSFamily::UNKNOWN_OS) p.osFamily = OSFamily::WINDOWS;
        }
    }
}


void DeviceFingerprint::classifyByHostname(DeviceProfile& p, const QString& hostname)
{
    if (hostname.isEmpty()) return;
    p.hostname = hostname;
    p.signals_collected.append("hostname:" + hostname);
    QString h = hostname.toLower();
    if (h.contains("printer") || h.contains("hpprinter") || h.contains("npi")) {
        p.deviceClass = DeviceClass::PRINTER; p.isPrinter = true;
        p.confidence = qMax(p.confidence, 0.80);
    }
    if (h.contains("camera") || h.contains("cam") || h.contains("ipcam")) {
        if (p.deviceClass == DeviceClass::UNKNOWN) {
            p.deviceClass = DeviceClass::CAMERA;
            p.isCamera = true; p.isIoT = true;
            p.confidence = qMax(p.confidence, 0.65);
        }
    }
    if (h.contains("plc") || h.contains("scada")) {
        p.deviceClass = DeviceClass::PLC_SCADA;
        p.isOT = true; p.isSCADA = true;
        p.confidence = qMax(p.confidence, 0.85);
    }
    if (h.contains("hmi")) {
        p.deviceClass = DeviceClass::HMI;
        p.isOT = true;
        p.confidence = qMax(p.confidence, 0.85);
    }
    if (h.contains("nas") || h.contains("synology") || h.contains("qnap")) {
        p.deviceClass = DeviceClass::NAS;
        p.confidence = qMax(p.confidence, 0.85);
    }
    if (h.contains("ap-") || h.contains("ap_") || h.contains("router") ||
        h.contains("switch") || h.contains("gw-") || h.contains("firewall")) {
        p.deviceClass = DeviceClass::ROUTER_SWITCH;
        p.confidence = qMax(p.confidence, 0.70);
    }
    if (h.endsWith(".local")) {
        p.signals_collected.append("mdns-advertised");
    }
}


void DeviceFingerprint::computeRiskScore(DeviceProfile& p)
{
    int score = 0;
    QStringList factors;

    if (p.deviceClass == DeviceClass::UNKNOWN) {
        score += 15;
        factors.append("unidentified");
    }
    if (!p.isManaged && (p.deviceClass == DeviceClass::WORKSTATION ||
                          p.deviceClass == DeviceClass::LAPTOP ||
                          p.deviceClass == DeviceClass::MOBILE)) {
        score += 10;
        factors.append("unmanaged_endpoint");
    }
    if (p.isOT || p.isSCADA) {
        score += 20;
        factors.append("OT/SCADA_device");
        if (p.openPorts.contains("80") || p.openPorts.contains("443") ||
            p.openPorts.contains("23")) {
            score += 15;
            factors.append("OT_with_external_protocols");
        }
    }
    if (p.isIoT) {
        score += 10;
        factors.append("IoT_device");
        if (p.openPorts.size() > 4) {
            score += 10;
            factors.append("IoT_with_many_open_ports");
        }
    }
    if (p.isPrinter) {
        if (p.openPorts.contains("22") || p.openPorts.contains("3389") ||
            p.openPorts.contains("445")) {
            score += 30;
            factors.append("printer_with_admin_ports");
            p.isAnomalous = true;
            p.anomalyReason = "printer exposing admin services (SSH/RDP/SMB)";
        }
    }
    if (p.isCamera && p.openPorts.contains("22")) {
        score += 25;
        factors.append("camera_with_SSH");
    }
    if (p.osFamily == OSFamily::WINDOWS && !p.osVersion.isEmpty()) {
        if (p.osVersion.contains("7") || p.osVersion.contains("8") ||
            p.osVersion.contains("XP") || p.osVersion.contains("Vista")) {
            score += 25;
            factors.append("end_of_life_windows");
        }
    }
    if (p.confidence < 0.4 && !p.signals_collected.isEmpty()) {
        score += 5;
        factors.append("low_identification_confidence");
    }
    if (p.signals_collected.contains("scanner-client") ||
        p.signals_collected.contains("tor-client")) {
        score += 30;
        factors.append("automated_scanner_or_tor");
    }
    for (const QString& s : p.signals_collected) {
        if (s.startsWith("ja4-client:") &&
            (s.contains("Cobalt") || s.contains("Sliver") || s.contains("Empire") ||
             s.contains("Meterpreter") || s.contains("Mythic"))) {
            score += 60;
            factors.append("C2_framework_TLS_fingerprint");
            p.isAnomalous = true;
            p.anomalyReason = "C2 framework detected via JA4";
            break;
        }
    }
    p.riskScore = qMin(100, score);
    p.riskFactors = factors;
}


void DeviceFingerprint::detectAnomalies(DeviceProfile& p)
{
    if (p.isAnomalous) return;
    QString v = p.vendor.toLower();
    if (!v.isEmpty()) {
        if (v.contains("apple") && p.osFamily == OSFamily::WINDOWS) {
            p.isAnomalous = true;
            p.anomalyReason = "vendor=Apple but OS detected as Windows (MAC spoof?)";
        }
        if (v.contains("cisco") && p.osFamily == OSFamily::WINDOWS) {
            p.isAnomalous = true;
            p.anomalyReason = "vendor=Cisco network gear but OS=Windows (compromised? spoof?)";
        }
        if ((v.contains("siemens") || v.contains("schneider") || v.contains("rockwell")) &&
            !p.openPorts.contains("502") && !p.openPorts.contains("102") &&
            !p.openPorts.contains("44818") && !p.openPorts.isEmpty()) {
            QStringList opp = p.openPorts;
            opp.removeAll("80"); opp.removeAll("443"); opp.removeAll("23"); opp.removeAll("22");
            if (!opp.isEmpty()) {
                p.isAnomalous = true;
                p.anomalyReason = QString("OT vendor (%1) without OT protocol ports").arg(p.vendor);
            }
        }
    }
}


QString DeviceFingerprint::deviceClassToString(DeviceClass c) const
{
    switch (c) {
        case DeviceClass::WORKSTATION:        return "Workstation";
        case DeviceClass::SERVER:             return "Server";
        case DeviceClass::LAPTOP:             return "Laptop";
        case DeviceClass::MOBILE:             return "Mobile";
        case DeviceClass::PRINTER:            return "Printer";
        case DeviceClass::CAMERA:             return "Camera";
        case DeviceClass::NAS:                return "NAS";
        case DeviceClass::ROUTER_SWITCH:      return "Router/Switch";
        case DeviceClass::FIREWALL_APPLIANCE: return "Firewall";
        case DeviceClass::IOT_GENERIC:        return "IoT";
        case DeviceClass::SMART_HOME_HUB:     return "Smart Home Hub";
        case DeviceClass::PLC_SCADA:          return "PLC/SCADA";
        case DeviceClass::HMI:                return "HMI";
        case DeviceClass::HISTORIAN:          return "Historian";
        case DeviceClass::VIRTUAL_MACHINE:    return "Virtual Machine";
        case DeviceClass::CONTAINER:          return "Container";
        case DeviceClass::MEDICAL_DEVICE:     return "Medical Device";
        case DeviceClass::POS_TERMINAL:       return "POS Terminal";
        case DeviceClass::SMART_TV:           return "Smart TV";
        case DeviceClass::GAMING_CONSOLE:     return "Gaming Console";
        default:                               return "Unknown";
    }
}

QString DeviceFingerprint::osFamilyToString(OSFamily o) const
{
    switch (o) {
        case OSFamily::WINDOWS:        return "Windows";
        case OSFamily::LINUX:          return "Linux";
        case OSFamily::MACOS:          return "macOS";
        case OSFamily::IOS:            return "iOS";
        case OSFamily::ANDROID:        return "Android";
        case OSFamily::BSD:            return "BSD";
        case OSFamily::EMBEDDED_RTOS:  return "Embedded RTOS";
        case OSFamily::CISCO_IOS:      return "Cisco IOS";
        case OSFamily::JUNOS:          return "JunOS";
        case OSFamily::VXWORKS:        return "VxWorks";
        case OSFamily::QNX:            return "QNX";
        default:                        return "Unknown";
    }
}


void DeviceFingerprint::start()
{
    if (m_running) return;
    m_running = true;
    initOUIDatabase();
    initTCPSignatureDB();
    initJA4DB();
    initMDNSServiceMap();
    m_recomputeTimer->start();
    emit logMessage("INFO",
        QString("[Fingerprint] Started - OUI=%1 JA4=%2 mDNS=%3 recompute=%4s")
            .arg(m_macVendorCache.size())
            .arg(m_ja4UserAgentMap.size())
            .arg(m_mdnsServiceMap.size())
            .arg(m_recomputeTimer->interval() / 1000));
}

void DeviceFingerprint::stop()
{
    m_running = false;
    if (m_recomputeTimer) m_recomputeTimer->stop();
}


DeviceProfile& DeviceFingerprint::profileRefLocked(const QString& ip)
{
    // Caller MUST hold m_mutex. DoS GUARD: `ip` is attacker-spoofable; without a
    // cap a spoofed-source flood (IPv6 gives 2^64 addrs/subnet) mints unbounded
    // DeviceProfile objects (each heavy with QStringLists) and OOM-kills the whole
    // firewall process. When full, evict the stalest profile before inserting.
    auto it = m_profiles.find(ip);
    if (it != m_profiles.end()) {
        // Bound per-profile lists: repeated telemetry from ONE source (slightly
        // varying banners/services) otherwise grows these without limit (single-
        // source DoS, no spoofing needed). Cap to the most-recent N entries.
        DeviceProfile& pr = it.value();
        auto cap = [](QStringList& l, int n){ if (l.size() > n) l = l.mid(l.size() - n); };
        cap(pr.signals_collected, 96); cap(pr.services, 96); cap(pr.openPorts, 128);
        cap(pr.ja4Fingerprints, 32);   cap(pr.userAgents, 32); cap(pr.mdnsServices, 64);
        cap(pr.riskFactors, 64);
        return pr;
    }
    static const int kMaxProfiles = 50000;
    if (m_profiles.size() >= kMaxProfiles) {
        QString stalest; QDateTime oldest;
        for (auto i = m_profiles.constBegin(); i != m_profiles.constEnd(); ++i) {
            if (oldest.isNull() || i.value().lastSeen < oldest) {
                oldest = i.value().lastSeen; stalest = i.key();
            }
        }
        if (!stalest.isEmpty()) m_profiles.remove(stalest);
    }
    return m_profiles[ip];
}

void DeviceFingerprint::identifyByMAC(const QString& ip, const QString& mac)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    bool isNew = p.firstSeen.isNull();
    if (isNew) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    p.mac = mac;
    QString v = lookupMACVendor(mac);
    if (!v.isEmpty()) p.vendor = v;
    classifyByVendor(p);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
    if (p.confidence > 0.5) m_devicesIdentified++;
    DeviceProfile snap = p;
    lk.unlock();
    if (isNew && snap.confidence > 0.5) {
        emit newDeviceIdentified(snap);
        emit logMessage("INFO", QString("[Fingerprint] %1 (%2) -> %3 / %4 (conf=%5)")
            .arg(ip, mac, snap.deviceClassStr, snap.vendor)
            .arg(snap.confidence, 0, 'f', 2));
        recordToTimeline(snap, "discovered");
    } else if (!isNew) {
        emit deviceProfileUpdated(snap);
    }
}


void DeviceFingerprint::identifyByBanner(const QString& ip, const QString& port, const QString& banner)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    QString svc = QString("%1: %2").arg(port, banner.left(120));
    if (!p.services.contains(svc)) p.services.append(svc);
    if (!p.openPorts.contains(port)) p.openPorts.append(port);
    classifyByBanner(p, banner);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
    bool wasOt = p.isOT, wasSCADA = p.isSCADA;
    DeviceProfile snap = p;
    lk.unlock();
    if (wasOt || wasSCADA) {
        emit otScadaDeviceDetected(snap);
        emit logMessage("CRIT", QString("[Fingerprint] %1 -> OT/SCADA via banner: %2")
            .arg(ip, banner.left(80)));
        forwardToXDR(snap, "OT/SCADA device detected via banner");
        recordToTimeline(snap, "ot_scada_detected");
        {
            QMutexLocker lk2(&m_mutex);
            m_otDevicesDetected++;
        }
    }
    emit deviceProfileUpdated(snap);
}


void DeviceFingerprint::identifyByDHCP(const QString& ip, const QString& mac,
                                          const QString& vendorClass, const QString& hostName)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip; p.mac = mac;
    p.dhcpVendorClass = vendorClass;
    p.dhcpHostName = hostName;
    if (!hostName.isEmpty()) classifyByHostname(p, hostName);
    if (vendorClass.contains("MSFT", Qt::CaseInsensitive))             p.osFamily = OSFamily::WINDOWS;
    else if (vendorClass.contains("dhcpcd", Qt::CaseInsensitive))      p.osFamily = OSFamily::LINUX;
    else if (vendorClass.contains("Apple", Qt::CaseInsensitive))       p.osFamily = OSFamily::MACOS;
    else if (vendorClass.contains("android", Qt::CaseInsensitive))     p.osFamily = OSFamily::ANDROID;
    p.signals_collected.append("dhcp:" + vendorClass.left(40));
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
}


void DeviceFingerprint::identifyByJA4T(const QString& ip, const QString& ja4t)
{
    identifyByJA4(ip, ja4t);
}


void DeviceFingerprint::identifyByJA4(const QString& ip, const QString& ja4)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    classifyByJA4(p, ja4);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    bool anom = p.isAnomalous;
    DeviceProfile snap = p;
    lk.unlock();
    if (anom) {
        emit anomalousDeviceDetected(snap);
        emit logMessage("CRIT", QString("[Fingerprint] %1 anomalous JA4: %2 (%3)")
            .arg(ip, ja4, snap.anomalyReason));
        forwardToXDR(snap, snap.anomalyReason);
        {
            QMutexLocker lk2(&m_mutex);
            m_anomaliesDetected++;
        }
    }
}


void DeviceFingerprint::identifyByHTTPUserAgent(const QString& ip, const QString& userAgent)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    classifyByUserAgent(p, userAgent);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
    bool anom = p.isAnomalous;
    DeviceProfile snap = p;
    lk.unlock();
    if (anom) {
        emit anomalousDeviceDetected(snap);
        forwardToXDR(snap, snap.anomalyReason);
    }
}


void DeviceFingerprint::identifyByTCPSignature(const QString& ip, const TCPSignature& sig)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    classifyByTCPSig(p, sig);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
}


void DeviceFingerprint::identifyBySNMP(const QString& ip, const QString& sysDescr,
                                         const QString& sysObjectID)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    if (!sysObjectID.isEmpty()) p.snmpSysObjectID = sysObjectID;
    classifyBySNMP(p, sysDescr);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
}


void DeviceFingerprint::identifyByMDNS(const QString& ip, const QString& serviceType,
                                         const QString& txtRecord)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    classifyByMDNS(p, serviceType);
    if (!txtRecord.isEmpty()) p.signals_collected.append("mdns-txt:" + txtRecord.left(80));
    p.deviceClassStr = deviceClassToString(p.deviceClass);
}


void DeviceFingerprint::identifyByHostname(const QString& ip, const QString& hostname)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    classifyByHostname(p, hostname);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
}


void DeviceFingerprint::identifyByOpenPorts(const QString& ip, const QStringList& openPorts)
{
    QMutexLocker lk(&m_mutex);
    DeviceProfile& p = profileRefLocked(ip);
    if (p.firstSeen.isNull()) p.firstSeen = QDateTime::currentDateTimeUtc();
    p.lastSeen = QDateTime::currentDateTimeUtc();
    p.ip = ip;
    for (const QString& port : openPorts) {
        if (!p.openPorts.contains(port)) p.openPorts.append(port);
    }
    classifyByPorts(p);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
}


void DeviceFingerprint::recomputeProfile(const QString& ip)
{
    QMutexLocker lk(&m_mutex);
    if (!m_profiles.contains(ip)) return;
    DeviceProfile& p = profileRefLocked(ip);
    computeRiskScore(p);
    detectAnomalies(p);
    p.deviceClassStr = deviceClassToString(p.deviceClass);
    p.osFamilyStr = osFamilyToString(p.osFamily);
    bool anom = p.isAnomalous;
    DeviceProfile snap = p;
    lk.unlock();
    if (anom) emit anomalousDeviceDetected(snap);
    emit deviceProfileUpdated(snap);
}


void DeviceFingerprint::onRecomputeTimer()
{
    if (!m_running) return;
    QStringList ips;
    {
        QMutexLocker lk(&m_mutex);
        ips = m_profiles.keys();
        m_recomputesDone++;
    }
    for (const QString& ip : ips) recomputeProfile(ip);
}


DeviceProfile DeviceFingerprint::profile(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_profiles.value(ip);
}

QList<DeviceProfile> DeviceFingerprint::allProfiles() const
{
    QMutexLocker lk(&m_mutex);
    return m_profiles.values();
}

QList<DeviceProfile> DeviceFingerprint::profilesByClass(DeviceClass cls) const
{
    QMutexLocker lk(&m_mutex);
    QList<DeviceProfile> out;
    for (const auto& p : m_profiles) if (p.deviceClass == cls) out.append(p);
    return out;
}

QList<DeviceProfile> DeviceFingerprint::profilesByClass(const QString& deviceClassStr) const
{
    QMutexLocker lk(&m_mutex);
    QList<DeviceProfile> out;
    for (const auto& p : m_profiles) {
        if (p.deviceClassStr == deviceClassStr) out.append(p);
    }
    return out;
}

QList<DeviceProfile> DeviceFingerprint::anomalousDevices() const
{
    QMutexLocker lk(&m_mutex);
    QList<DeviceProfile> out;
    for (const auto& p : m_profiles) if (p.isAnomalous) out.append(p);
    return out;
}

int DeviceFingerprint::riskScoreForDevice(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    return m_profiles.value(ip).riskScore;
}


bool DeviceFingerprint::exportAsJSON(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    QJsonArray arr;
    {
        QMutexLocker lk(&m_mutex);
        for (const auto& p : m_profiles) {
            QJsonObject o;
            o["ip"] = p.ip;
            o["mac"] = p.mac;
            o["vendor"] = p.vendor;
            o["hostname"] = p.hostname;
            o["device_class"] = p.deviceClassStr;
            o["os_family"] = p.osFamilyStr;
            o["os_version"] = p.osVersion;
            o["model"] = p.model;
            o["manufacturer"] = p.manufacturer;
            o["firmware"] = p.firmware;
            o["confidence"] = p.confidence;
            o["risk_score"] = p.riskScore;
            o["risk_factors"] = QJsonArray::fromStringList(p.riskFactors);
            o["is_iot"] = p.isIoT;
            o["is_ot"] = p.isOT;
            o["is_scada"] = p.isSCADA;
            o["is_printer"] = p.isPrinter;
            o["is_camera"] = p.isCamera;
            o["is_vm"] = p.isVM;
            o["is_mobile"] = p.isMobile;
            o["is_anomalous"] = p.isAnomalous;
            o["anomaly_reason"] = p.anomalyReason;
            o["open_ports"] = QJsonArray::fromStringList(p.openPorts);
            o["services"] = QJsonArray::fromStringList(p.services);
            o["ja4"] = QJsonArray::fromStringList(p.ja4Fingerprints);
            o["mdns"] = QJsonArray::fromStringList(p.mdnsServices);
            o["user_agents"] = QJsonArray::fromStringList(p.userAgents);
            o["signals"] = QJsonArray::fromStringList(p.signals_collected);
            o["first_seen"] = p.firstSeen.toString(Qt::ISODate);
            o["last_seen"] = p.lastSeen.toString(Qt::ISODate);
            arr.append(o);
        }
    }
    f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
    f.close();
    return true;
}

bool DeviceFingerprint::exportAsCSV(const QString& path) const
{
    QFile f(path);
    if (!f.open(QFile::WriteOnly | QFile::Truncate)) return false;
    QTextStream s(&f);
    s << "ip,mac,vendor,hostname,device_class,os_family,os_version,manufacturer,"
         "confidence,risk_score,is_iot,is_ot,is_scada,is_anomalous,anomaly_reason,"
         "open_ports,first_seen,last_seen\n";
    {
        QMutexLocker lk(&m_mutex);
        for (const auto& p : m_profiles) {
            s << p.ip << "," << p.mac << ","
              << "\"" << p.vendor << "\","
              << "\"" << p.hostname << "\","
              << p.deviceClassStr << "," << p.osFamilyStr << ","
              << "\"" << p.osVersion << "\","
              << "\"" << p.manufacturer << "\","
              << QString::number(p.confidence, 'f', 2) << ","
              << p.riskScore << ","
              << (p.isIoT ? "1" : "0") << ","
              << (p.isOT ? "1" : "0") << ","
              << (p.isSCADA ? "1" : "0") << ","
              << (p.isAnomalous ? "1" : "0") << ","
              << "\"" << p.anomalyReason << "\","
              << "\"" << p.openPorts.join(";") << "\","
              << p.firstSeen.toString(Qt::ISODate) << ","
              << p.lastSeen.toString(Qt::ISODate) << "\n";
        }
    }
    f.close();
    return true;
}


void DeviceFingerprint::forwardToXDR(const DeviceProfile& p, const QString& reason)
{
    if (!m_xdr) return;
    XDREvent e;
    e.id = QString("devfp-%1-%2").arg(p.ip).arg(QDateTime::currentMSecsSinceEpoch());
    e.sourceEngine = "DeviceFingerprint";
    e.eventType    = "device_anomaly";
    e.severity     = (p.isAnomalous || p.riskScore > 70) ? "HIGH" :
                     p.riskScore > 40 ? "MEDIUM" : "LOW";
    e.srcIp        = p.ip;
    e.hostname     = p.hostname;
    e.mitreTactics    = QStringList() << "Discovery";
    e.mitreTechniques = QStringList() << "T1018" << "T1046";
    e.phase = KillChainPhase::DISCOVERY;
    e.description = QString("Device %1 (%2) - %3 [risk=%4]")
        .arg(p.ip, p.deviceClassStr, reason).arg(p.riskScore);
    e.ts = QDateTime::currentDateTimeUtc();
    m_xdr->ingestStructuredEvent(e);
}


void DeviceFingerprint::recordToTimeline(const DeviceProfile& p, const QString& kind)
{
    if (!m_timeline) return;
    QHash<QString, QString> meta;
    meta["mac"]          = p.mac;
    meta["vendor"]       = p.vendor;
    meta["device_class"] = p.deviceClassStr;
    meta["os_family"]    = p.osFamilyStr;
    meta["confidence"]   = QString::number(p.confidence, 'f', 2);
    meta["risk_score"]   = QString::number(p.riskScore);
    if (p.isAnomalous) meta["anomaly"] = p.anomalyReason;
    QString sev = p.isAnomalous ? "HIGH" : (p.riskScore > 60 ? "MEDIUM" : "LOW");
    m_timeline->recordEvent("DeviceFingerprint", kind, sev, p.ip,
        p.deviceClassStr,
        QString("%1 vendor=%2 class=%3 os=%4")
            .arg(kind, p.vendor, p.deviceClassStr, p.osFamilyStr),
        meta);
}


QVariantMap DeviceFingerprint::stats() const
{
    QMutexLocker lk(&m_mutex);
    QVariantMap m;
    int iot = 0, ot = 0, printer = 0, camera = 0, scada = 0;
    int vm = 0, mobile = 0, anomalous = 0;
    int avgRisk = 0, maxRisk = 0;
    QHash<QString, int> classCount;
    QHash<QString, int> osCount;
    for (const auto& p : m_profiles) {
        if (p.isIoT)      iot++;
        if (p.isOT)       ot++;
        if (p.isPrinter)  printer++;
        if (p.isCamera)   camera++;
        if (p.isSCADA)    scada++;
        if (p.isVM)       vm++;
        if (p.isMobile)   mobile++;
        if (p.isAnomalous) anomalous++;
        avgRisk += p.riskScore;
        maxRisk = qMax(maxRisk, p.riskScore);
        classCount[p.deviceClassStr]++;
        osCount[p.osFamilyStr]++;
    }
    if (!m_profiles.isEmpty()) avgRisk /= m_profiles.size();
    m["total_devices"]       = m_profiles.size();
    m["devices_identified"]  = (qulonglong)m_devicesIdentified;
    m["anomalies_detected"]  = (qulonglong)m_anomaliesDetected;
    m["ot_devices_detected"] = (qulonglong)m_otDevicesDetected;
    m["recomputes_done"]     = (qulonglong)m_recomputesDone;
    m["iot_count"]           = iot;
    m["ot_count"]            = ot;
    m["printer_count"]       = printer;
    m["camera_count"]        = camera;
    m["scada_count"]         = scada;
    m["vm_count"]            = vm;
    m["mobile_count"]        = mobile;
    m["anomalous_count"]     = anomalous;
    m["avg_risk_score"]      = avgRisk;
    m["max_risk_score"]      = maxRisk;
    m["oui_entries"]         = m_macVendorCache.size();
    m["ja4_entries"]         = m_ja4UserAgentMap.size();
    m["mdns_entries"]        = m_mdnsServiceMap.size();
    QVariantMap classDist; for (auto it = classCount.constBegin(); it != classCount.constEnd(); ++it) classDist[it.key()] = it.value();
    QVariantMap osDist;    for (auto it = osCount.constBegin(); it != osCount.constEnd(); ++it) osDist[it.key()] = it.value();
    m["device_class_distribution"] = classDist;
    m["os_distribution"]           = osDist;
    return m;
}
