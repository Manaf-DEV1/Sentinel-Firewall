#pragma once
//
// SegmentationPolicy — micro-segmentation between network sections.
//
// THE REQUIREMENT (East-West / lateral-movement control):
//   "The financial team's devices can't reach other sections; normal users
//   can't reach finance." This is micro-segmentation: the network is divided
//   into SEGMENTS (Finance, Engineering, Users, Servers, ...) defined by IP
//   range, and an ALLOW-MATRIX states which segment may initiate connections
//   to which. A connection from segment A to segment B is permitted only if the
//   matrix has A->B allowed. Default-deny between segments (zero-trust posture).
//
// WHAT'S REAL HERE:
//   The policy model and the evaluate() decision are real, deterministic logic:
//   given a source IP and destination IP, it resolves each to a segment and
//   returns ALLOW / DENY with the reason. The matrix is operator-defined.
//
// THE HONEST BOUNDARY (documented, not hidden):
//   This DECIDES; it does not, by itself, ENFORCE across a physical LAN.
//   Enforcement requires the firewall to be the INLINE GATEWAY between segments
//   (the inline/NFQUEUE/bridge deployment in ARCHITECTURE.md) so that
//   inter-segment packets actually traverse it. Until then this evaluates
//   connections it can see (the host's own) and serves as the policy brain that
//   the inline data-path will call once deployed. The logic is correct now; the
//   placement is the deployment step.
//
#include <QString>
#include <QStringList>
#include <QList>
#include <QHash>
#include <QVariantMap>
#include <QMutex>
#include <QObject>

enum class SegmentDecision { ALLOW, DENY };

struct NetworkSegment {
    QString name;                 // "Finance", "Users", ...
    QStringList cidrs;            // IP ranges that belong to this segment
    QString description;
    bool    isolateByDefault = true;   // deny to other segments unless matrix allows
};

struct SegmentEvalResult {
    SegmentDecision decision = SegmentDecision::DENY;
    QString srcSegment;
    QString dstSegment;
    QString reason;
    QVariantMap toVariantMap() const {
        QVariantMap m;
        m["decision"]    = (decision == SegmentDecision::ALLOW) ? "ALLOW" : "DENY";
        m["src_segment"] = srcSegment;
        m["dst_segment"] = dstSegment;
        m["reason"]      = reason;
        return m;
    }
};

class SegmentationPolicy : public QObject {
    Q_OBJECT
public:
    explicit SegmentationPolicy(QObject* parent = nullptr);

    // Define / update a segment (by name). Adding a segment that exists updates
    // its CIDRs/description.
    void upsertSegment(const NetworkSegment& seg);
    bool removeSegment(const QString& name);

    // Set whether srcSegment may INITIATE connections to dstSegment.
    void setAllowed(const QString& srcSegment, const QString& dstSegment, bool allowed);

    // The core decision: may a connection from srcIp to dstIp proceed under the
    // segmentation policy? Resolves each IP to a segment, then consults the
    // matrix. Same-segment traffic is always allowed. Unknown segments are
    // treated per the conservative default (deny if either side is an isolated
    // segment; allow if neither IP maps to any defined segment, i.e. policy
    // doesn't apply).
    SegmentEvalResult evaluate(const QString& srcIp, const QString& dstIp) const;

    // Resolve an IP to its segment name ("" if none).
    QString segmentForIp(const QString& ip) const;

    // For the API/GUI: the segment list and the allow-matrix.
    QVariantList segmentsAsVariant() const;
    QVariantList matrixAsVariant() const;

    // Seed a sensible default enterprise layout (Finance/Eng/Users/Servers,
    // default-deny between them) so the feature is demonstrable out of the box.
    void seedDefaultEnterpriseLayout();

private:
    // Does `ip` fall within `cidr` (IPv4 or IPv6)?
    static bool ipInCidr(const QString& ip, const QString& cidr);

    mutable QMutex m_mutex;
    QList<NetworkSegment> m_segments;
    // allow[src][dst] = true if src may initiate to dst.
    QHash<QString, QHash<QString, bool>> m_allow;
};
