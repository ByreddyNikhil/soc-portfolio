# 04 — Phishing investigation and incident response

Use the sample EML and offline parser to collect sender, reply-to, subject, authentication header, attachment filenames and defanged links from plain-text parts. It never fetches URLs, opens attachments or renders HTML.

```bash
python phishing-ir/inspect_eml.py fixtures/phishing.eml
```

## Lab incident report — PHISH-001 (synthetic)
- **Initial severity:** Medium; investigate before assigning a final classification.
- **Evidence:** Sender and reply-to domains differ, the illustrative authentication header reports DMARC fail, and the email requests sign-in through an unrelated reserved domain.
- **Scope:** One supplied message. No evidence of external delivery, link clicks, credential submission or compromise.
- **Recommended response in an authorized environment:** Verify sender independently, review message trace, search authorized telemetry for matching messages, preserve headers and timestamps, and quarantine confirmed malicious messages using approved procedures.
- **Escalate:** If identity logs show suspicious sign-ins or the recipient reports submitting credentials, follow the account-compromise playbook and authorization process.
- **Lessons:** Treat displayed sender and authentication headers as untrusted until validated at a trusted mail gateway. Normal domain mismatches can occur. Do not use the parser as a verdict engine.

Future: HTML URL extraction with safe parsing, message-trace correlation and a documented redacted case report.
