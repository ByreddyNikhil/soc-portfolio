# SOC Analyst Portfolio

Six defensive cybersecurity projects with reproducible synthetic data. No employer data, live credentials, real targets or external lookups are used.

| Project | Status | Evidence |
|---|---|---|
| [01 — Microsoft Sentinel](sentinel/) | Offline MVP | KQL rules, fixture tests and triage guidance |
| [02 — Splunk](splunk/) | Offline MVP | SPL searches using the same authentication dataset |
| [03 — IOC enrichment](ioc-enrichment/) | Offline MVP | Python CLI, normalized indicators and mock intelligence |
| [04 — Phishing investigation](phishing-ir/) | Offline MVP | Safe EML parsing, sample case and report |
| [05 — AWS monitoring](aws-monitoring/) | Offline MVP | CloudTrail JSON detector and response playbook |
| [06 — GarudSec Cyber Range](garudsec/) | Defensive tabletop MVP | Synthetic endpoint timeline and analyst challenge |

## Run locally (Python 3.10+)

From the standalone repository root (on the ASUS ZenBook Pro Duo, recommended checkout: `D:\SOC-Lab\Projects\soc-portfolio`):

```bash
python -m unittest discover -s tests -v
python auth_detections.py fixtures/signins.csv
python ioc-enrichment/enrich.py fixtures/indicators.txt fixtures/mock-intel.json
python phishing-ir/inspect_eml.py fixtures/phishing.eml
python aws-monitoring/detect.py fixtures/cloudtrail.json
```

All programs use the Python standard library. They perform no network requests and do not modify the host.

## Validation boundaries

The Python reference detector tests the intended authentication logic. It does **not** execute KQL or SPL; both query sets must be tested in their native SIEM before deployment. The phishing parser extracts evidence without opening links or attachments. IOC intelligence is fictional, not a reputation verdict. The CloudTrail fixture is intentionally simplified. The GarudSec exercise is a non-executing tabletop rather than an actual compromise.

Next milestones: test queries in a personal Sentinel/Splunk lab, capture redacted screenshots and tuning results, then document a complete synthetic incident investigation. Use only your own systems or explicitly authorized environments.
