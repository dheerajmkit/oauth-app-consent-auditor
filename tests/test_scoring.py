"""Unit tests for the OAuth app consent auditor.

Run with:  python3 -m pytest tests/ -v   (from the repo root)
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from consent.loader import load_grants
from consent.scoring import (score_grant, score_grants, tier_counts,
                             summarize, remediation_list,
                             is_broad_admin_consent, tier_for_score)
from consent.analysis import (publisher_breakdown, consent_breakdown,
                              permission_analysis)
from consent.report import to_text, to_json

SAMPLE = os.path.join(os.path.dirname(__file__), "..",
                      "samples", "grants-sample.json")


def _grant(**overrides):
    base = {"app_name": "TestApp", "app_id": "",
            "publisher": "Test Labs", "publisher_verified": True,
            "consent_type": "user", "granted_on": "2026-12-01",
            "permissions": [{"name": "User.Read", "type": "Delegated"}]}
    base.update(overrides)
    return base


def _perm(name, ptype="Application"):
    return {"name": name, "type": ptype}


def test_loader_reads_sample_json():
    grants = load_grants(SAMPLE)
    assert len(grants) == 15
    assert grants[0]["app_name"] == "InvoiceFlow"
    assert grants[0]["permissions"] == [
        {"name": "User.Read", "type": "Delegated"},
        {"name": "Mail.Read", "type": "Delegated"},
    ]


def test_loader_accepts_bare_list(tmp_path):
    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps([_grant()]))
    grants = load_grants(str(bare))
    assert len(grants) == 1
    assert grants[0]["app_name"] == "TestApp"


def test_loader_rejects_missing_grants_key(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"tenant": "No Grants Here"}))
    try:
        load_grants(str(bad))
    except ValueError as exc:
        assert "grants" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_loader_rejects_bad_consent_type(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(
        {"grants": [_grant(consent_type="tenant-wide")]}))
    try:
        load_grants(str(bad))
    except ValueError as exc:
        assert "consent_type" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_loader_rejects_missing_app_name(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"grants": [_grant(app_name="")]}))
    try:
        load_grants(str(bad))
    except ValueError as exc:
        assert "app_name" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_loader_missing_publisher_verified_defaults_unverified(tmp_path):
    raw = _grant()
    del raw["publisher_verified"]
    path = tmp_path / "grant.json"
    path.write_text(json.dumps({"grants": [raw]}))
    assert load_grants(str(path))[0]["publisher_verified"] is False


def test_application_permission_full_weight():
    scored = score_grant(_grant(
        consent_type="admin",
        permissions=[_perm("Mail.ReadWrite")]))
    # 15 (permission) + 10 (admin consent) = 25
    assert scored["score"] == 25


def test_delegated_permission_half_weight():
    scored = score_grant(_grant(
        consent_type="admin",
        permissions=[_perm("Mail.ReadWrite", "Delegated")]))
    # ceil(15 / 2) = 8, + 10 (admin consent) = 18
    assert scored["score"] == 18


def test_unverified_publisher_adds_points():
    verified = score_grant(_grant(publisher_verified=True))
    unverified = score_grant(_grant(publisher_verified=False))
    assert unverified["score"] - verified["score"] == 15
    assert any("unverified publisher" in r
               for r in unverified["reasons"])


def test_admin_consent_adds_points():
    admin = score_grant(_grant(consent_type="admin"))
    user = score_grant(_grant(consent_type="user"))
    assert admin["score"] - user["score"] == 10


def test_user_consent_application_permission_flagged():
    scored = score_grant(_grant(
        consent_type="user",
        permissions=[_perm("Mail.Read", "Application")]))
    assert scored["score"] == 8 + 10
    assert any("user consent" in r for r in scored["reasons"])


def test_risky_combo_adds_points():
    scored = score_grant(_grant(
        consent_type="admin",
        permissions=[_perm("Directory.ReadWrite.All"),
                     _perm("Application.ReadWrite.All")]))
    # 25 + 25 + 10 (admin) + 15 (combo) = 75
    assert scored["score"] == 75
    assert any("risky combination" in r for r in scored["reasons"])


def test_unknown_permission_flagged():
    scored = score_grant(_grant(
        consent_type="user",
        permissions=[_perm("Custom.Scope", "Delegated")]))
    # ceil(5 / 2) = 3
    assert scored["score"] == 3
    assert any("unknown permission Custom.Scope" in r
               for r in scored["reasons"])


def test_tier_thresholds():
    assert tier_for_score(100) == "critical"
    assert tier_for_score(80) == "critical"
    assert tier_for_score(79) == "high"
    assert tier_for_score(55) == "high"
    assert tier_for_score(54) == "medium"
    assert tier_for_score(30) == "medium"
    assert tier_for_score(29) == "low"
    assert tier_for_score(10) == "low"
    assert tier_for_score(9) == "ok"


def test_sample_tier_counts():
    grants = load_grants(SAMPLE)
    counts = tier_counts(score_grants(grants))
    assert counts == {"critical": 2, "high": 4, "medium": 2,
                      "low": 3, "ok": 4}


def test_sample_summary():
    grants = load_grants(SAMPLE)
    stats = summarize(grants, score_grants(grants))
    assert stats["total"] == 15
    assert stats["high_risk"] == 6
    assert stats["unverified_publishers"] == 4
    assert stats["admin_consent"] == 10
    assert stats["user_consent"] == 5
    assert stats["broad_admin_consent"] == 8


def test_sample_top_scores():
    grants = load_grants(SAMPLE)
    scored = score_grants(grants)
    assert scored[0]["app_name"] == "ShadowSync"
    assert scored[0]["score"] == 95
    assert scored[0]["tier"] == "critical"
    assert scored[1]["app_name"] == "DirectoryPilot"
    assert scored[1]["score"] == 90
    scores = [s["score"] for s in scored]
    assert scores == sorted(scores, reverse=True)


def test_remediation_lists_critical_first():
    grants = load_grants(SAMPLE)
    remediation = remediation_list(score_grants(grants))
    assert len(remediation) == 11
    assert remediation[0][0] == "ShadowSync"
    assert remediation[0][1].startswith("critical (score 95)")
    assert all("SignIn Helper" != name for name, _ in remediation)


def test_broad_admin_consent():
    assert is_broad_admin_consent(_grant(
        consent_type="admin", permissions=[_perm("Mail.ReadWrite")]))
    assert is_broad_admin_consent(_grant(
        consent_type="admin",
        permissions=[_perm("User.Read", "Delegated"),
                     _perm("Mail.Read", "Delegated"),
                     _perm("Calendars.Read", "Delegated")]))
    assert not is_broad_admin_consent(_grant(
        consent_type="admin",
        permissions=[_perm("User.Read", "Delegated"),
                     _perm("Mail.Read", "Delegated")]))
    assert not is_broad_admin_consent(_grant(
        consent_type="user", permissions=[_perm("Mail.ReadWrite")]))


def test_publisher_breakdown():
    grants = load_grants(SAMPLE)
    breakdown = publisher_breakdown(grants, score_grants(grants))
    assert breakdown["verified"] == 11
    assert breakdown["unverified"] == 4
    assert breakdown["unverified_apps"] == [
        "ChatBridge", "DirectoryPilot", "MailSweep Pro", "ShadowSync"]
    assert breakdown["unverified_high_risk"] == [
        "DirectoryPilot", "MailSweep Pro", "ShadowSync"]


def test_consent_breakdown():
    grants = load_grants(SAMPLE)
    breakdown = consent_breakdown(grants, score_grants(grants))
    assert breakdown["admin"]["total"] == 10
    assert breakdown["admin"]["high_risk"] == 6
    assert breakdown["admin"]["broad_admin_consent"] == 8
    assert breakdown["user"]["total"] == 5
    assert breakdown["user"]["high_risk"] == 0
    assert breakdown["user"]["tier_counts"]["ok"] == 4


def test_permission_analysis():
    grants = load_grants(SAMPLE)
    analysis = permission_analysis(grants)
    by_name = {entry["permission"]: entry for entry in analysis}
    assert by_name["Mail.ReadWrite"]["grants"] == 3
    assert by_name["Mail.ReadWrite"]["application"] == 3
    assert by_name["Files.ReadWrite.All"]["grants"] == 4
    assert by_name["User.Read"]["grants"] == 4
    assert by_name["User.Read"]["delegated"] == 4
    assert analysis[0]["weight"] == 25
    weights = [entry["weight"] for entry in analysis]
    assert weights == sorted(weights, reverse=True)


def test_text_report_sections():
    grants = load_grants(SAMPLE)
    scored = score_grants(grants)
    text = to_text(summarize(grants, scored), scored,
                   remediation_list(scored),
                   publisher_breakdown(grants, scored),
                   consent_breakdown(grants, scored),
                   permission_analysis(grants))
    assert "# OAuth app consent audit report" in text
    assert "## Publisher verification" in text
    assert "## Consent-type breakdown" in text
    assert "## Per-permission analysis" in text
    assert "## Prioritized remediation list" in text


def test_json_report_parses():
    grants = load_grants(SAMPLE)
    scored = score_grants(grants)
    payload = to_json(summarize(grants, scored), scored,
                      remediation_list(scored),
                      publisher_breakdown(grants, scored),
                      consent_breakdown(grants, scored),
                      permission_analysis(grants))
    data = json.loads(payload)
    assert data["summary"]["total"] == 15
    assert len(data["risk_scores"]) == 15
    assert len(data["remediation"]) == 11
    assert data["publisher_verification"]["unverified"] == 4
    assert data["consent_breakdown"]["admin"]["total"] == 10
    assert len(data["permission_analysis"]) == 20
