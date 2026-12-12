#!/usr/bin/env python3
"""CLI entry point: audit Entra ID OAuth app consent grants from JSON.

Usage:
    python3 run.py [--json] samples/grants-sample.json

Exits 1 when high-risk (critical or high tier) grants are found,
0 otherwise.
"""
import sys

from consent.loader import load_grants
from consent.scoring import (score_grants, summarize, remediation_list,
                             tier_counts)
from consent.report import to_text, to_json
from consent.analysis import (publisher_breakdown, consent_breakdown,
                              permission_analysis)


def main(argv):
    flags = [a for a in argv[1:] if a.startswith("-")]
    args = [a for a in argv[1:] if not a.startswith("-")]
    if len(args) != 1 or any(f != "--json" for f in flags):
        print("usage: python3 run.py [--json] <grants.json>",
              file=sys.stderr)
        return 2
    grants = load_grants(args[0])
    scored = score_grants(grants)
    stats = summarize(grants, scored)
    remediation = remediation_list(scored)
    publisher = publisher_breakdown(grants, scored)
    consent = consent_breakdown(grants, scored)
    permissions = permission_analysis(grants)
    if "--json" in flags:
        print(to_json(stats, scored, remediation, publisher, consent,
                      permissions), end="")
    else:
        print(to_text(stats, scored, remediation, publisher, consent,
                      permissions), end="")
        print("## Risk scores")
        for item in scored:
            if item["tier"] == "ok":
                continue
            reasons = "; ".join(item["reasons"])
            print(f"- {item['app_name']} [{item['tier']}] "
                  f"score={item['score']} — {reasons}")
        counts = tier_counts(scored)
        summary = ", ".join(f"{tier}: {counts[tier]}"
                            for tier in counts)
        print(f"\nTier counts — {summary}")
    return 1 if stats["high_risk"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
