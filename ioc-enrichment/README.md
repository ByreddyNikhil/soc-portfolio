# 03 — Offline IOC enrichment

Normalize IPs, domains and SHA-256 hashes; deduplicate; look up **fictional** intelligence from a local JSON file. No API keys or external services are required.

From the portfolio directory:

```bash
python ioc-enrichment/enrich.py fixtures/indicators.txt fixtures/mock-intel.json
```

Real integrations with VirusTotal or AbuseIPDB are a future milestone. Use approved accounts and data-handling rules; never upload confidential files or internal indicators to public services without authorization. Unknown does not mean benign. Preserve source and timestamp for actual intelligence.
