# Sample OAuth consent remediation playbook

A worked example of turning the auditor's output into an action plan.
All app names, publishers, and IDs are fictional.

## 1. Generate the report

```bash
python3 run.py --json consent-export.json > consent-report.json
```

## 2. Triage the criticals first

Critical grants (score 80+) combine tenant-wide write permissions with
an unverified publisher or a risky combination — an attacker who
compromises one of these apps can reconfigure the tenant or read and
send mail as any user. For each app in the remediation list's critical
tier:

1. Confirm with the app owner (or their manager) whether the app is
   still needed and who approved the consent.
2. If not needed: revoke the consent grant in Entra ID and remove the
   enterprise application.
3. If needed: narrow the permissions to the least-privilege set the app
   actually uses (check sign-in and audit logs for which permissions
   are exercised), and require publisher verification before
   re-consenting.

In the sample data, `ShadowSync` (score 95) and `DirectoryPilot`
(score 90) are the criticals: both are unverified publishers holding
`Directory.ReadWrite.All`.

## 3. Chase unverified publishers holding broad permissions

Work the `unverified_high_risk` list next, even for apps below the
critical tier: `MailSweep Pro` (score 63) is unverified and holds
`Mail.ReadWrite` plus `Mail.Send`. Ask the vendor to complete
publisher verification; until then, treat the grant as untrusted and
restrict it to a pilot group if the business needs it.

## 4. Review every broad admin-consent grant

Admin consent is the tenant's front door. For each of the broad
admin-consent grants (8 in the sample), confirm the approval is on
record, the permissions match the app's documented need, and the
granting admin is still in role. Revoke anything approved for a
one-off demo or a departed owner.

## 5. Drive the long tail

`medium` and `low` findings are permission-hygiene work: `SiteBuilder`
and `VaultBackup` hold broad file/site write that may exceed what they
use, and `ChatBridge` is unverified with only delegated read — verify
the publisher and re-check after the next review cycle. Send the
per-permission analysis to the app owners: the most-granted heavy
permissions (`Files.ReadWrite.All` in 4 grants, `Mail.ReadWrite` in 3)
are the best candidates for tenant-wide scoping.

## 6. Re-run and diff

```bash
python3 run.py --json consent-export.json > consent-report-new.json
diff <(python3 -c "import json;print(json.load(open('consent-report.json'))['summary'])") \
     <(python3 -c "import json;print(json.load(open('consent-report-new.json'))['summary'])")
```

High-risk grants should only move in one direction: down.
