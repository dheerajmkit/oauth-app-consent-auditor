"""Plain-text OAuth app consent audit report rendering."""


def to_text(stats, scored, remediation):
    """Render the audit stats, high-risk grants and remediation list."""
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
    lines.append("")
    lines.append(f"## Prioritized remediation list — {len(remediation)}")
    for rank, (app_name, reason) in enumerate(remediation, start=1):
        lines.append(f"{rank}. {app_name} — {reason}")
    return "\n".join(lines) + "\n"
