"""Run two read-only CloudTrail checks against a local JSON fixture."""
import json
import sys
from pathlib import Path

def detect(document):
    alerts = []
    for event in document.get("Records", []):
        if event.get("errorCode"):
            continue
        name = event.get("eventName")
        identity = event.get("userIdentity") or {}
        details = event.get("additionalEventData") or {}
        response = event.get("responseElements") or {}
        rule = None
        if (name == "ConsoleLogin" and event.get("eventSource") == "signin.amazonaws.com"
                and identity.get("type") == "Root" and response.get("ConsoleLogin") == "Success"
                and details.get("MFAUsed") == "No"):
            rule = "root_console_login_without_mfa"
        elif name == "StopLogging" and event.get("eventSource") == "cloudtrail.amazonaws.com":
            rule = "cloudtrail_stop_logging"
        if rule:
            alerts.append({"rule": rule, "event_id": event.get("eventID"), "time": event.get("eventTime"),
                           "principal": identity.get("arn") or identity.get("type"), "source_ip": event.get("sourceIPAddress")})
    return alerts

if __name__ == "__main__":
    print(json.dumps(detect(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))), indent=2))
