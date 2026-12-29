"""Local-only indicator normalization and fixture lookup."""
import ipaddress
import json
import re
import sys
from pathlib import Path

def normalize(value):
    value = value.strip()
    if not value or value.startswith("#"):
        return None
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{64}", value):
        return "sha256", value.lower()
    domain = value.lower().rstrip(".")
    if len(domain) <= 253 and "." in domain and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in domain.split(".")
    ) and not domain.split(".")[-1].isdigit():
        return "domain", domain
    return None

def enrich(values, intel):
    seen, results = set(), []
    for raw in values:
        item = normalize(raw)
        if not item or item in seen:
            continue
        seen.add(item)
        kind, indicator = item
        record = intel.get(indicator, {})
        results.append({
            "type": kind, "indicator": indicator,
            "verdict": record.get("verdict", "unknown"),
            "source": record.get("source", "no fixture match"),
            "synthetic": True,
        })
    return results

if __name__ == "__main__":
    values = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
    intel = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    print(json.dumps(enrich(values, intel), indent=2))
