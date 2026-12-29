# 01 — Microsoft Sentinel detection engineering (KQL)

Three starter analytics queries for Entra ID interactive sign-in telemetry. The thresholds are lab defaults, not production recommendations.

| Rule | Logic | Investigation |
|---|---|---|
| [Repeated invalid-password attempts](repeated-failures.kql) | 5+ invalid passwords from one IP against one user within a fixed 15-minute bucket | Validate known sign-in sources, client type and account history |
| [Password spray candidate](password-spray.kql) | 5+ unique users with invalid passwords from one IP within a fixed 15-minute bucket | Check shared NAT/proxies, then confirm evidence across accounts |
| [Success after failures](success-after-failures.kql) | 5+ earlier invalid passwords on the same user/IP in the preceding 15 minutes | Correlate successful sign-in, MFA/device logs, approved session and account risk |

MITRE ATT&CK: T1110 (Brute Force), with T1110.003 (Password Spraying) for the spray candidate. A rule match is an investigation lead, not proof of compromise.

## Native validation

Use Microsoft Sentinel Logs with an authorized workspace and actual SigninLogs ingestion. For historical testing, substitute a fixed UTC range for the relative ago() filter or paste a synthetic datatable with identical column names and replace SigninLogs with the datatable variable. Do not deploy before validating false positives, duplicate correlation IDs, time windows, ingestion delay, entity mappings, and customer approval. The 50126 filter represents invalid username/password; it does not treat all nonzero statuses as bad passwords. Review code-specific behavior in your tenant.

Offline: run the parent folder's auth_detections.py with fixtures/signins.csv and compare against tests. Fixed buckets can miss boundary-crossing patterns; repeated failures should be tuned for real users and shared addresses.

References: [SigninLogs examples](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/signinlogs) · [Entra activity log interpretation](https://learn.microsoft.com/en-us/azure/active-directory/reports-monitoring/howto-analyze-activity-logs-log-analytics).
