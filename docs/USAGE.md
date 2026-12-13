# Usage guide

oauth-app-consent-auditor is a personal portfolio project: an OAuth app
consent auditor in pure Python 3 (standard library only). It has never
been deployed at any employer — it exists to demonstrate identity
hygiene reporting and security-automation skills.

## Install

Nothing to install beyond Python 3. Clone the repo and run from its root:

```bash
git clone https://github.com/dheerajmkit/oauth-app-consent-auditor.git
cd oauth-app-consent-auditor
```

## Input format

A JSON export with a `grants` list (a bare JSON list of grants is also
accepted):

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
- `publisher_verified`: `true`/`false` — missing counts as unverified
  (fail closed)
- `permissions`: each entry has a `name` and a `type`
  (`Application` or `Delegated`); a bare permission-name string is read
  as Delegated

## Basic report

```bash
python3 run.py samples/grants-sample.json
```

Exit code `1` means high-risk (critical or high tier) grants were found;
`0` means none. The report shows headline counts, risk-tier counts,
high-risk grants with their reasons, publisher verification, the
consent-type breakdown, per-permission analysis, and a prioritized
remediation list, followed by per-grant risk scores.

## JSON mode

For piping into other tools:

```bash
python3 run.py --json samples/grants-sample.json > report.json
```

The JSON payload contains `summary`, `risk_scores`, `remediation`,
`publisher_verification`, `consent_breakdown`, and
`permission_analysis`.

## Risk scoring

| Permission weight | Examples |
| ----------------- | -------- |
| 25 | `Application.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All` |
| 15 | `Mail.ReadWrite`, `Files.ReadWrite.All`, `Sites.FullControl.All`, `User.ReadWrite.All`, `Group.ReadWrite.All` |
| 8 | `Mail.Read`, `Mail.Send`, `Files.Read.All`, `Sites.Read.All`, `User.Read.All`, `Group.Read.All`, `Directory.Read.All`, `Calendars.ReadWrite`, `Calendars.Read` |
| 3 | `User.Read`, `openid`, `profile`, `email`, `offline_access` |
| 5 | any unknown permission (flagged for manual review) |

Application permissions count at full weight; Delegated permissions
count at half, rounded up. On top of the permission weights:

| Modifier | Points |
| -------- | ------ |
| Unverified publisher | +15 |
| Admin consent | +10 |
| Application permission via user consent | +10 |
| Each risky permission combination | +15 |

Scores are capped at 100 and mapped to tiers:

| Tier | Score |
| ---- | ----- |
| critical | 80–100 |
| high | 55–79 |
| medium | 30–54 |
| low | 10–29 |
| ok | 0–9 |

Risky combinations (each +15):

- `Directory.ReadWrite.All` + `Application.ReadWrite.All` — full
  tenant takeover
- `Mail.ReadWrite` + `Mail.Send` — mail exfiltration and spoofing
- `Mail.ReadWrite` + `Files.ReadWrite.All` — broad data exfiltration
- `User.ReadWrite.All` + `Group.ReadWrite.All` — membership and
  privilege manipulation
- `RoleManagement.ReadWrite.Directory` +
  `AppRoleAssignment.ReadWrite.All` — privilege escalation

"Broad admin consent" means an admin-consented grant carrying any
Application permission or three or more permissions. Edit
`PERMISSION_WEIGHTS`, `RISKY_COMBOS`, and the tier thresholds in
`consent/scoring.py` to match your policy.

## Publisher verification

Unverified publishers are not automatically malicious, but an
unverified publisher holding broad Application permissions is the
combination to chase first — see the `unverified_high_risk` list in
the report (or the JSON `publisher_verification` section). In Entra ID,
publisher verification is the "Microsoft 365 Certification" /
verified-publisher badge on the app's consent screen.

## Remediation playbook

See `examples/remediation-playbook.md` for a sample step-by-step
workflow built on the report output.

## Tests

```bash
python3 -m pytest tests/ -v
```
