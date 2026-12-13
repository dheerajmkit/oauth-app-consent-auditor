# oauth-app-consent-auditor

Reads a JSON export of Entra ID / Microsoft 365 OAuth app consent grants
and produces a prioritized audit report: over-privileged apps (e.g.
`Mail.ReadWrite`, `Directory.ReadWrite.All`,
`Application.ReadWrite.All`), unverified publishers, broad admin-consent
grants, and risky permission combinations — each grant scored 0–100 and
placed in a risk tier.

This is a **personal portfolio project** exploring identity-hygiene
reporting and security automation. It is a learning exercise, not a
production tool, and it has never been deployed at any employer.

## Quickstart

No dependencies to install — the standard library is all you need:

```bash
python3 run.py samples/grants-sample.json
```

Input JSON shape:

```json
{
  "tenant": "Fictional Demo Tenant",
  "exported": "2026-12-10",
  "grants": [
    {
      "app_name": "InvoiceFlow",
      "app_id": "11111111-1111-4111-8111-111111111111",
      "publisher": "InvoiceFlow Labs",
      "publisher_verified": true,
      "consent_type": "admin",
      "granted_on": "2026-11-02",
      "permissions": [
        {"name": "User.Read", "type": "Delegated"},
        {"name": "Mail.Read", "type": "Delegated"}
      ]
    }
  ]
}
```

- `consent_type`: `admin` or `user`
- `publisher_verified`: `true`/`false` (missing counts as unverified)
- `permissions`: each entry has a `name` and a `type`
  (`Application` or `Delegated`); a bare permission-name string is read
  as Delegated
- A bare JSON list of grants is also accepted (no wrapper object needed)

The exit code is `1` when high-risk (critical or high tier) grants are
found and `0` otherwise, so the report can gate a review workflow.

Machine-readable output is available with `--json`:

```bash
python3 run.py --json samples/grants-sample.json > report.json
```

## Features

- **Risk scoring** — every grant gets a 0–100 score and a tier:
  critical ≥ 80, high ≥ 55, medium ≥ 30, low ≥ 10, otherwise ok.
- **Permission-risk weights** — Application permissions count at full
  weight, Delegated at half (rounded up); tenant-wide write
  permissions such as `Directory.ReadWrite.All` weigh 25, broad
  data-write permissions such as `Mail.ReadWrite` weigh 15, broad
  reads weigh 8, and sign-in scopes such as `User.Read` weigh 3.
  Unknown permissions weigh 5 and are flagged for manual review.
- **Publisher verification** — verified vs unverified publisher
  breakdown, with unverified high-risk apps called out separately.
- **Consent-type breakdown** — admin vs user consent totals, tier
  counts, and broad admin-consent grants per type.
- **Per-permission analysis** — how often each permission appears,
  split by Application vs Delegated, sorted by weight.
- **Risky combinations** — e.g. directory write + application write,
  or mailbox read/write + send, each add 15 points.
- **JSON output** (`--json`) with the full summary, risk scores,
  remediation list, and all three breakdowns for piping into other
  tools.

## What it reports

- Headline counts: apps analyzed, high-risk grants, unverified
  publishers, admin vs user consent, broad admin-consent grants
- Risk-tier counts (critical / high / medium / low / ok)
- High-risk grants with score and the reasons behind it
- Publisher verification: verified/unverified counts, unverified apps,
  unverified high-risk apps
- Consent-type breakdown with per-type tier counts
- Per-permission analysis across the tenant
- A prioritized remediation list (highest score first)

"Broad admin consent" here means an admin-consented grant carrying any
Application permission or three or more permissions. A real deployment
would tune the weights and thresholds to the tenant's own risk
appetite.

## Try it

```bash
python3 run.py samples/grants-sample.json        # text report + risk scores
python3 run.py --json samples/grants-sample.json # JSON report
python3 -m pytest tests/ -v                      # unit tests
```

See [docs/USAGE.md](docs/USAGE.md) for the input format, risk-scoring
ladder, and permission-weight table, and
[examples/remediation-playbook.md](examples/remediation-playbook.md) for
a sample remediation workflow.

## Layout

```
run.py                  # CLI: python3 run.py [--json] <grants.json>
consent/
  __init__.py
  loader.py             # JSON loading into stable grant dicts
  scoring.py            # permission-risk weights, tiers, remediation ordering
  analysis.py           # publisher, consent-type, per-permission breakdowns
  report.py             # plain-text and JSON report rendering
samples/
  grants-sample.json    # 15 fictional apps, 2 critical / 4 high risk
tests/                  # pytest unit tests
docs/USAGE.md           # full usage guide
examples/               # sample remediation playbook
```
