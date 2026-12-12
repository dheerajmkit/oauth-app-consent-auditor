"""Publisher, consent-type and per-permission analysis.

Day-2 breakdowns built on top of the day-1 scoring: which publishers
are unverified (and how many of those grants are high risk), how admin
and user consent differ, and which individual permissions show up most
often across the tenant.
"""
from .scoring import PERMISSION_WEIGHTS, UNKNOWN_PERMISSION_WEIGHT


def publisher_breakdown(grants, scored):
    """Verified vs unverified publishers, with high-risk unverified apps."""
    tier_by_app = {item["app_name"]: item["tier"] for item in scored}
    unverified = [g for g in grants if not g["publisher_verified"]]
    return {
        "verified": len(grants) - len(unverified),
        "unverified": len(unverified),
        "unverified_apps": sorted(g["app_name"] for g in unverified),
        "unverified_high_risk": sorted(
            g["app_name"] for g in unverified
            if tier_by_app[g["app_name"]] in ("critical", "high")),
    }


def consent_breakdown(grants, scored):
    """Per-consent-type totals, high-risk counts and broad admin grants."""
    tier_by_app = {item["app_name"]: item["tier"] for item in scored}
    breakdown = {}
    for consent in ("admin", "user"):
        subset = [g for g in grants if g["consent_type"] == consent]
        entry = {
            "total": len(subset),
            "high_risk": sum(
                1 for g in subset
                if tier_by_app[g["app_name"]] in ("critical", "high")),
            "tier_counts": {tier: sum(
                1 for g in subset
                if tier_by_app[g["app_name"]] == tier)
                for tier in ("critical", "high", "medium", "low", "ok")},
        }
        if consent == "admin":
            from .scoring import is_broad_admin_consent
            entry["broad_admin_consent"] = sum(
                1 for g in subset if is_broad_admin_consent(g))
        breakdown[consent] = entry
    return breakdown


def permission_analysis(grants):
    """Per-permission usage across all grants.

    Returns a list of dicts sorted by permission weight (highest
    first), then by number of grants, then by name. Unknown
    permissions are flagged so they can be reviewed manually.
    """
    analysis = {}
    for grant in grants:
        for perm in grant["permissions"]:
            entry = analysis.setdefault(perm["name"], {
                "permission": perm["name"],
                "grants": 0,
                "application": 0,
                "delegated": 0,
                "weight": PERMISSION_WEIGHTS.get(
                    perm["name"], UNKNOWN_PERMISSION_WEIGHT),
                "known": perm["name"] in PERMISSION_WEIGHTS,
            })
            entry["grants"] += 1
            entry[perm["type"].lower()] += 1
    return sorted(analysis.values(),
                  key=lambda item: (-item["weight"], -item["grants"],
                                    item["permission"]))
