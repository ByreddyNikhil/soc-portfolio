# 05 — AWS CloudTrail security monitoring

Local detector for two investigation leads: successful root ConsoleLogin without reported MFA and successful CloudTrail StopLogging. The fixture contains simplified, entirely synthetic CloudTrail records.

```bash
python aws-monitoring/detect.py fixtures/cloudtrail.json
```

Triage: confirm account and event timeline; review trusted CloudTrail records, MFA context, change tickets and principal authorization. A logging change can be legitimate. An incident owner should coordinate approved corrective action; never run containment commands against an account without explicit authorization.

The detector is not a full CloudTrail ingestion pipeline, GuardDuty integration or replacement for continuous logging. Future: authorized AWS sandbox, read-only log ingestion, native alert validation and documented screenshots. Monitor failed as well as successful calls in real policy.

Reference: [AWS CloudTrail console sign-in events](https://docs.aws.amazon.com/en_en/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html).
