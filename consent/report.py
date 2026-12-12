"""Plain-text and JSON OAuth app consent audit report rendering."""
import json


def to_text(stats, scored, remediation, publisher=None, consent=None,
            permissions=None):
    """Render the audit stats, high-risk grants and remediation list.

    The day-2 breakdowns (publisher, consent, per-permission) are
    appended when supplied.
    """
    lines = ["# OAuth app consent audit report", ""]
    lines.append(f"Apps analyzed        : {stats['total']}")
    lines.append(f"High-risk grants     : {stats['high_risk']} "
                 "(critical + high)")
    lines.append(
        f"Unverified publishers: {stats['unverified_publishers']}")
    lines.append(f"Admin consent        : {stats['admin_consent']} "
                 f"({stats['broad_admin_consent']} broad)")
    lines.append(f"User consent         : {stats['user_consent']}")
    lines.append("")
    lines.append("## Risk tiers")
    for tier in ("critical", "high", "medium", "low", "ok"):
        lines.append(f"- {tier}: {stats['tier_counts'][tier]}")
    lines.append("")
    lines.append(f"## High-risk grants — {stats['high_risk']}")
    for item in scored:
        if item["tier"] not in ("critical", "high"):
            continue
        lines.append(f"- {item['app_name']} [{item['tier']}] "
                     f"score={item['score']} — "
                     f"{'; '.join(item['reasons'])}")
    if publisher is not None:
        lines.append("")
        lines.append("## Publisher verification")
        lines.append(f"- Verified publishers  : {publisher['verified']}")
        lines.append(f"- Unverified publishers: {publisher['unverified']}")
        lines.append("- Unverified apps: "
                     + (", ".join(publisher["unverified_apps"]) or "none"))
        lines.append("- Unverified high-risk apps: "
                     + (", ".join(publisher["unverified_high_risk"])
                        or "none"))
    if consent is not None:
        lines.append("")
        lines.append("## Consent-type breakdown")
        for kind in ("admin", "user"):
            entry = consent[kind]
            lines.append(
                f"- {kind}: {entry['total']} grants, "
                f"{entry['high_risk']} high-risk")
            if kind == "admin":
                lines.append(
                    f"  broad admin-consent grants: "
                    f"{entry['broad_admin_consent']}")
            tiers = ", ".join(
                f"{tier}: {entry['tier_counts'][tier]}"
                for tier in ("critical", "high", "medium", "low", "ok"))
            lines.append(f"  tiers — {tiers}")
    if permissions is not None:
        lines.append("")
        lines.append("## Per-permission analysis")
        for entry in permissions:
            unknown = " (unknown — review manually)" \
                if not entry["known"] else ""
            lines.append(
                f"- {entry['permission']}: {entry['grants']} grant(s), "
                f"{entry['application']} Application / "
                f"{entry['delegated']} Delegated, "
                f"weight {entry['weight']}{unknown}")
    lines.append("")
    lines.append(f"## Prioritized remediation list — {len(remediation)}")
    for rank, (app_name, reason) in enumerate(remediation, start=1):
        lines.append(f"{rank}. {app_name} — {reason}")
    return "\n".join(lines) + "\n"


def to_json(stats, scored, remediation, publisher=None, consent=None,
            permissions=None):
    """Render the full audit (stats, scores, breakdowns) as JSON."""
    payload = {
        "summary": stats,
        "risk_scores": scored,
        "remediation": [
            {"app_name": app_name, "reason": reason}
            for app_name, reason in remediation
        ],
    }
    if publisher is not None:
        payload["publisher_verification"] = publisher
    if consent is not None:
        payload["consent_breakdown"] = consent
    if permissions is not None:
        payload["permission_analysis"] = permissions
    return json.dumps(payload, indent=2) + "\n"
