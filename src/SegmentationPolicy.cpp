#include "SegmentationPolicy.h"
#include <QHostAddress>

SegmentationPolicy::SegmentationPolicy(QObject* parent) : QObject(parent) {}

bool SegmentationPolicy::ipInCidr(const QString& ip, const QString& cidr)
{
    QHostAddress addr(ip);
    if (addr.isNull()) return false;
    // QHostAddress::parseSubnet handles "10.0.0.0/8" style CIDRs (v4 and v6).
    QPair<QHostAddress, int> subnet = QHostAddress::parseSubnet(cidr);
    if (subnet.second < 0) return false;   // not a valid subnet spec
    return addr.isInSubnet(subnet);
}

void SegmentationPolicy::upsertSegment(const NetworkSegment& seg)
{
    QMutexLocker lk(&m_mutex);
    for (NetworkSegment& s : m_segments) {
        if (s.name == seg.name) { s = seg; return; }
    }
    m_segments.append(seg);
}

bool SegmentationPolicy::removeSegment(const QString& name)
{
    QMutexLocker lk(&m_mutex);
    for (int i = 0; i < m_segments.size(); ++i) {
        if (m_segments[i].name == name) {
            m_segments.removeAt(i);
            m_allow.remove(name);
            for (auto it = m_allow.begin(); it != m_allow.end(); ++it)
                it.value().remove(name);
            return true;
        }
    }
    return false;
}

void SegmentationPolicy::setAllowed(const QString& src, const QString& dst, bool allowed)
{
    QMutexLocker lk(&m_mutex);
    m_allow[src][dst] = allowed;
}

QString SegmentationPolicy::segmentForIp(const QString& ip) const
{
    QMutexLocker lk(&m_mutex);
    for (const NetworkSegment& s : m_segments) {
        for (const QString& c : s.cidrs) {
            if (ipInCidr(ip, c)) return s.name;
        }
    }
    return QString();
}

SegmentEvalResult SegmentationPolicy::evaluate(const QString& srcIp, const QString& dstIp) const
{
    SegmentEvalResult r;
    r.srcSegment = segmentForIp(srcIp);
    r.dstSegment = segmentForIp(dstIp);

    // Policy only governs traffic between DEFINED segments. If neither endpoint
    // belongs to a defined segment, segmentation doesn't apply → allow (some
    // other layer may still decide). This avoids the policy silently blocking
    // traffic it was never meant to govern.
    if (r.srcSegment.isEmpty() && r.dstSegment.isEmpty()) {
        r.decision = SegmentDecision::ALLOW;
        r.reason   = "neither endpoint is in a defined segment — segmentation policy does not apply";
        return r;
    }

    // Same segment → always allowed (intra-segment traffic is not restricted here).
    if (!r.srcSegment.isEmpty() && r.srcSegment == r.dstSegment) {
        r.decision = SegmentDecision::ALLOW;
        r.reason   = "same segment (" + r.srcSegment + ")";
        return r;
    }

    QMutexLocker lk(&m_mutex);

    // Look up the destination segment's isolation default.
    bool dstIsolated = true;
    for (const NetworkSegment& s : m_segments) {
        if (s.name == r.dstSegment) { dstIsolated = s.isolateByDefault; break; }
    }

    // Consult the allow matrix: is src->dst explicitly allowed?
    bool allowed = false;
    if (m_allow.contains(r.srcSegment) && m_allow[r.srcSegment].contains(r.dstSegment))
        allowed = m_allow[r.srcSegment][r.dstSegment];

    if (allowed) {
        r.decision = SegmentDecision::ALLOW;
        r.reason   = QString("matrix allows %1 -> %2")
                        .arg(r.srcSegment.isEmpty() ? "external" : r.srcSegment,
                             r.dstSegment.isEmpty() ? "external" : r.dstSegment);
    } else if (!dstIsolated) {
        r.decision = SegmentDecision::ALLOW;
        r.reason   = QString("destination segment %1 is not isolated").arg(r.dstSegment);
    } else {
        r.decision = SegmentDecision::DENY;
        r.reason   = QString("default-deny: %1 -> %2 not permitted by segmentation matrix")
                        .arg(r.srcSegment.isEmpty() ? "external" : r.srcSegment,
                             r.dstSegment.isEmpty() ? "external" : r.dstSegment);
    }
    return r;
}

QVariantList SegmentationPolicy::segmentsAsVariant() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (const NetworkSegment& s : m_segments) {
        QVariantMap m;
        m["name"]        = s.name;
        m["cidrs"]       = s.cidrs;
        m["description"] = s.description;
        m["isolate_by_default"] = s.isolateByDefault;
        out.append(m);
    }
    return out;
}

QVariantList SegmentationPolicy::matrixAsVariant() const
{
    QMutexLocker lk(&m_mutex);
    QVariantList out;
    for (auto it = m_allow.constBegin(); it != m_allow.constEnd(); ++it) {
        for (auto jt = it.value().constBegin(); jt != it.value().constEnd(); ++jt) {
            QVariantMap m;
            m["src"]     = it.key();
            m["dst"]     = jt.key();
            m["allowed"] = jt.value();
            out.append(m);
        }
    }
    return out;
}

void SegmentationPolicy::seedDefaultEnterpriseLayout()
{
    // A representative enterprise layout. CIDRs are examples — operators set
    // their real ranges. Default-deny between segments; only the explicitly
    // sensible flows are opened (everyone -> Servers for shared services).
    upsertSegment({ "Finance",     { "10.10.0.0/24" }, "Financial team — most restricted", true });
    upsertSegment({ "Engineering", { "10.20.0.0/24" }, "Engineering / dev",                true });
    upsertSegment({ "Users",       { "10.30.0.0/24" }, "General staff",                    true });
    upsertSegment({ "Servers",     { "10.40.0.0/24" }, "Shared internal services",         false });

    // Default-deny is implicit (isolateByDefault=true + no matrix entry). Open
    // only deliberate flows:
    setAllowed("Finance",     "Servers", true);   // finance reaches shared services
    setAllowed("Engineering", "Servers", true);
    setAllowed("Users",       "Servers", true);
    // Finance <-> Users, Finance <-> Engineering, Users <-> Finance, etc. remain
    // DENIED by default — exactly the requested isolation.
}
