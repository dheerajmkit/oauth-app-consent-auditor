#!/usr/bin/env python3
"""CLI entry point: audit Entra ID OAuth app consent grants from JSON.

Usage:
    python3 run.py samples/grants-sample.json

Exits 1 when high-risk (critical or high tier) grants are found,
0 otherwise.
"""
import sys

from consent.loader import load_grants
from consent.scoring import score_grants, summarize, remediation_list
from consent.report import to_text


def main(argv):
    if len(argv) != 2:
        print("usage: python3 run.py <grants.json>", file=sys.stderr)
        return 2
    grants = load_grants(argv[1])
    scored = score_grants(grants)
    stats = summarize(grants, scored)
    remediation = remediation_list(scored)
    print(to_text(stats, scored, remediation), end="")
    return 1 if stats["high_risk"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
