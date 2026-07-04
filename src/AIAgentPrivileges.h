#pragma once

#include <QString>
#include <QStringList>


enum class Privilege {
    OBSERVE   = 0,   // read/analyze only — no state change
    ADVISE    = 1,   // may emit recommendations/directives (text), still no enforcement
    ENFORCE   = 2,   // may request enforcement (block IP, add rule) — needs manager sign-off
    ADMIN     = 3,   // may change firewall configuration — manager only
};

// The agent roles (mirror AIOrchestrator's AIAgent enum, kept separate so this
// header has no dependency cycle).
enum class AgentRole {
    MANAGER,     // CLAUDE_MANAGER — the big boss (:  authorizes escalations
    VULN,        // vulnerability research
    ANOMALY,     // network anomaly detection
    MALWARE,     // malware behavioral analysis
    TRIAGE,      // real-time log triage
    MONITOR,     // lightweight monitor (Haiku)
    UNKNOWN,
};

struct AgentGrant {
    AgentRole   role;
    Privilege   maxLevel;        // highest privilege this role holds on its own
    bool        canAuthorize;    // may this role approve OTHER agents' escalations?
    QString     title;           // human label, e.g. "Manager (authorizing)"
};

namespace AgentPrivileges {

    // The FIXED grant table. This is the "org chart". It is const; there is no
    // function anywhere that mutates an agent's grant at runtime.
    inline AgentGrant grantFor(AgentRole r) {
        switch (r) {
        case AgentRole::MANAGER:
            return { r, Privilege::ADMIN,   true,  "Manager (authorizing officer)" };
        case AgentRole::MALWARE:
            // Malware analyst may REQUEST enforcement (e.g. block a C2 IP) but
            // the manager must sign off; cannot change config.
            return { r, Privilege::ENFORCE, false, "Malware analyst" };
        case AgentRole::ANOMALY:
            return { r, Privilege::ENFORCE, false, "Anomaly detector" };
        case AgentRole::TRIAGE:
            // Triage may advise (raise alerts) but not request enforcement itself.
            return { r, Privilege::ADVISE,  false, "Log triage" };
        case AgentRole::VULN:
            return { r, Privilege::ADVISE,  false, "Vulnerability researcher" };
        case AgentRole::MONITOR:
            return { r, Privilege::OBSERVE, false, "Lightweight monitor" };
        default:
            return { AgentRole::UNKNOWN, Privilege::OBSERVE, false, "Unknown" };
        }
    }

    // What privilege level does a given action require?
    inline Privilege requiredFor(const QString& actionType) {
        if (actionType == "patch_config")                      return Privilege::ADMIN;
        if (actionType == "block_ip"     ||
            actionType == "isolate_device" ||
            actionType == "add_rule"     ||
            actionType == "trigger_playbook")                  return Privilege::ENFORCE;
        if (actionType == "directive"    || actionType == "alert")
                                                               return Privilege::ADVISE;
        return Privilege::OBSERVE;
    }

    inline QString roleName(AgentRole r) {
        switch (r) {
        case AgentRole::MANAGER: return "MANAGER";
        case AgentRole::VULN:    return "VULN";
        case AgentRole::ANOMALY: return "ANOMALY";
        case AgentRole::MALWARE: return "MALWARE";
        case AgentRole::TRIAGE:  return "TRIAGE";
        case AgentRole::MONITOR: return "MONITOR";
        default:                 return "UNKNOWN";
        }
    }

    inline QString privName(Privilege p) {
        switch (p) {
        case Privilege::OBSERVE: return "OBSERVE";
        case Privilege::ADVISE:  return "ADVISE";
        case Privilege::ENFORCE: return "ENFORCE";
        case Privilege::ADMIN:   return "ADMIN";
        }
        return "?";
    }

    
    inline bool actorMayPerform(AgentRole actor, const QString& actionType) {
        const Privilege need = requiredFor(actionType);
        const AgentGrant g   = grantFor(actor);
        return static_cast<int>(g.maxLevel) >= static_cast<int>(need);
    }

} 
