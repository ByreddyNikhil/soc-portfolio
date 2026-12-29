"""Offline reference logic for fixed UTC buckets and rolling success correlation."""
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

WINDOW = timedelta(minutes=15)
THRESHOLD = 5

def load_events(path):
    with Path(path).open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["time"] = datetime.fromisoformat(row["TimeGenerated"].replace("Z", "+00:00")).astimezone(timezone.utc)
    return rows

def bucket(t):
    return t.replace(minute=(t.minute // 15) * 15, second=0, microsecond=0)

def detect(rows):
    failures = defaultdict(list)
    spray = defaultdict(list)
    by_identity = defaultdict(list)
    for row in rows:
        user, ip, t = row["UserPrincipalName"], row["IPAddress"], row["time"]
        if row["ResultType"] == "50126" and user and ip:
            failures[(user, ip, bucket(t))].append(t)
            spray[(ip, bucket(t))].append(user)
            by_identity[(user, ip)].append(t)
    repeated = [
        {"user": u, "ip": ip, "window": t.isoformat(), "failures": len(times)}
        for (u, ip, t), times in sorted(failures.items()) if len(times) >= THRESHOLD
    ]
    sprays = [
        {"ip": ip, "window": t.isoformat(), "targeted_users": len(set(users)), "failures": len(users)}
        for (ip, t), users in sorted(spray.items()) if len(set(users)) >= THRESHOLD
    ]
    successes = []
    for row in sorted(rows, key=lambda r: r["time"]):
        u, ip, t = row["UserPrincipalName"], row["IPAddress"], row["time"]
        if row["ResultType"] != "0" or not u or not ip:
            continue
        n = sum(t - WINDOW <= f < t for f in by_identity[(u, ip)])
        if n >= THRESHOLD:
            successes.append({"user": u, "ip": ip, "success_time": t.isoformat(), "failures": n})
    return {"repeated_failures": repeated, "password_spray": sprays, "success_after_failures": successes}

if __name__ == "__main__":
    print(json.dumps(detect(load_events(sys.argv[1])), indent=2))
