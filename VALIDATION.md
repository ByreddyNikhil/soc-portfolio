# Offline validation record

Executed during initial portfolio build using Python 3 standard library and synthetic fixtures.

| Check | Expected and observed |
|---|---|
| Authentication repeated failures | 1 alert, 5 failures |
| Password spray candidate | 1 alert, 5 distinct users |
| Success after repeated failures | 1 alert, 5 preceding failures; later success excluded |
| IOC normalization and enrichment | 4 unique valid indicators; 2 unclassified |
| Phishing EML parsing | 1 defanged URL; no URL or attachment fetched |
| CloudTrail rules | 2 alerts; MFA-enabled login and denied logging change excluded |

Unit tests: **10 passed**. Run `python -m unittest discover -s tests -v` from this directory to reproduce.

These tests only establish the local Python behavior on the supplied synthetic examples. Native KQL/SPL execution, real cloud ingestion, performance, operational accuracy and real incident outcomes remain unverified.
