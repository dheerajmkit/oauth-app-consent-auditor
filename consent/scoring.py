"""Risk scoring for OAuth app consent grants.

Each permission carries a weight reflecting how much access it grants;
Application permissions count at full weight, Delegated permissions at
half (rounded up), because a delegated permission can only act as the
signed-in user while an application permission acts on its own. Extra
points are added for an unverified publisher, admin consent, Application
permissions granted through user consent, and risky permission
combinations. The total is capped at 100 and mapped to a risk tier.

Weights are a documented heuristic for the sample dataset, not a
Microsoft-published scale. A real deployment would tune them to the
tenant's own risk appetite.
"""

PERMISSION_WEIGHTS = {
    # Tenant-wide write: can reconfigure the directory or other apps.
    "Application.ReadWrite.All": 25,
    "Directory.ReadWrite.All": 25,
    "RoleManagement.ReadWrite.Directory": 25,
    "AppRoleAssignment.ReadWrite.All": 25,
    # Broad data write.
    "Mail.ReadWrite": 15,
    "Files.ReadWrite.All": 15,
    "Sites.FullControl.All": 15,
    "User.ReadWrite.All": 15,
    "Group.ReadWrite.All": 15,
    # Broad data read / single-service write.
    "Mail.Read": 8,
    "Mail.Send": 8,
    "Files.Read.All": 8,
    "Sites.Read.All": 8,
    "User.Read.All": 8,
    "Group.Read.All": 8,
    "Directory.Read.All": 8,
    "Calendars.ReadWrite": 8,
    "Calendars.Read": 8,
    # Least-privilege sign-in scopes.
    "User.Read": 3,
    "openid": 3,
    "profile": 3,
    "email": 3,
    "offline_access": 3,
}

UNKNOWN_PERMISSION_WEIGHT = 5

UNVERIFIED_PUBLISHER_POINTS = 15
ADMIN_CONSENT_POINTS = 10
USER_CONSENT_APP_PERMISSION_POINTS = 10
RISKY_COMBO_POINTS = 15

MAX_SCORE = 100

# (permission names, label) — each combination present adds
# RISKY_COMBO_POINTS.
RISKY_COMBOS = [
    (("Directory.ReadWrite.All", "Application.ReadWrite.All"),
     "directory write + application write (full tenant takeover)"),
    (("Mail.ReadWrite", "Mail.Send"),
     "mailbox read/write + send (mail exfiltration and spoofing)"),
    (("Mail.ReadWrite", "Files.ReadWrite.All"),
     "mailbox + file write (broad data exfiltration)"),
    (("User.ReadWrite.All", "Group.ReadWrite.All"),
     "user + group write (membership and privilege manipulation)"),
    (("RoleManagement.ReadWrite.Directory",
      "AppRoleAssignment.ReadWrite.All"),
     "role management + app role assignment (privilege escalation)"),
]

TIERS = ("critical", "high", "medium", "low", "ok")


def tier_for_score(score):
    """Map a 0–100 score to a risk tier."""
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 10:
        return "low"
    return "ok"


def is_broad_admin_consent(grant):
    """True for admin-consented grants with app-level reach.

    An admin grant is broad when it carries any Application permission
    or three or more permissions of any type.
    """
    if grant["consent_type"] != "admin":
        return False
    return (any(p["type"] == "Application" for p in grant["permissions"])
            or len(grant["permissions"]) >= 3)


def score_grant(grant):
    """Return a score dict (score, tier, reasons) for one grant."""
    reasons = []
    score = 0
    names = {p["name"] for p in grant["permissions"]}
    for perm in grant["permissions"]:
        base = PERMISSION_WEIGHTS.get(perm["name"],
                                      UNKNOWN_PERMISSION_WEIGHT)
        if perm["type"] == "Application":
            weight = base
        else:
            weight = (base + 1) // 2
        score += weight
        if perm["name"] not in PERMISSION_WEIGHTS:
            reasons.append(f"unknown permission {perm['name']} "
                           f"(weight {weight}, review manually)")
        elif base >= 15:
            reasons.append(f"{perm['type']} permission {perm['name']} "
                           f"(weight {weight})")
    if not grant["publisher_verified"]:
        score += UNVERIFIED_PUBLISHER_POINTS
        reasons.append("unverified publisher "
                       f"(+{UNVERIFIED_PUBLISHER_POINTS})")
    if grant["consent_type"] == "admin":
        score += ADMIN_CONSENT_POINTS
        reasons.append(f"admin consent (+{ADMIN_CONSENT_POINTS})")
    if is_broad_admin_consent(grant):
        reasons.append("broad admin-consent grant")
    app_perms_via_user = [p["name"] for p in grant["permissions"]
                          if p["type"] == "Application"]
    if grant["consent_type"] == "user" and app_perms_via_user:
        score += USER_CONSENT_APP_PERMISSION_POINTS
        reasons.append("Application permission(s) via user consent "
                       f"({', '.join(app_perms_via_user)}) "
                       f"(+{USER_CONSENT_APP_PERMISSION_POINTS})")
    for combo, label in RISKY_COMBOS:
        if all(name in names for name in combo):
            score += RISKY_COMBO_POINTS
            reasons.append(f"risky combination: {label} "
                           f"(+{RISKY_COMBO_POINTS})")
    score = min(score, MAX_SCORE)
    if not reasons:
        reasons.append("least-privilege sign-in scopes only")
    return {
        "app_name": grant["app_name"],
        "publisher": grant["publisher"],
        "publisher_verified": grant["publisher_verified"],
        "consent_type": grant["consent_type"],
        "score": score,
        "tier": tier_for_score(score),
        "reasons": reasons,
    }


def score_grants(grants):
    """Score every grant; returns a list of dicts sorted by score, then name."""
    scored = [score_grant(grant) for grant in grants]
    scored.sort(key=lambda item: (-item["score"], item["app_name"]))
    return scored


def tier_counts(scored):
    """Count scored grants per risk tier."""
    counts = {tier: 0 for tier in TIERS}
    for item in scored:
        counts[item["tier"]] += 1
    return counts


def summarize(grants, scored):
    """Return headline stats for a scored grant set."""
    counts = tier_counts(scored)
    return {
        "total": len(grants),
        "high_risk": counts["critical"] + counts["high"],
        "tier_counts": counts,
        "unverified_publishers": sum(
            1 for g in grants if not g["publisher_verified"]),
        "admin_consent": sum(
            1 for g in grants if g["consent_type"] == "admin"),
        "user_consent": sum(
            1 for g in grants if g["consent_type"] == "user"),
        "broad_admin_consent": sum(
            1 for g in grants if is_broad_admin_consent(g)),
    }


def remediation_list(scored):
    """Prioritized (app_name, reason) remediation list, highest risk first."""
    ranked = []
    for item in scored:
        if item["tier"] == "ok":
            continue
        ranked.append((item["app_name"],
                       f"{item['tier']} (score {item['score']}): "
                       f"{item['reasons'][0]}"))
    return ranked
