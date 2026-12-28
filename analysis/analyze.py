import json
import glob
from collections import Counter
import sys

if len(sys.argv) != 2:
    sys.exit("Usage: python3 analyze.py [Log Directory]")
log_dir = sys.argv[1]
files = glob.glob(f"{log_dir}/cowrie.json*")
if len(files) == 0:
    sys.exit(f"Error: no cowrie.json* files found in {log_dir}")


counts = Counter()
bad = 0
earliest_timestamp = "9999-12-31T23:59"
latest_timestamp = "0000-01-01T00:00"
ip_connects = Counter()
ip_sets = set()
session_sets = set()
for filename in files:
    with open(filename) as f:
        for line in f:
            try:
                event = json.loads(line)
                timestamp = event["timestamp"]
                eventid = event["eventid"]
                ip = event["src_ip"]
                session = event["session"]
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue

            counts[eventid] += 1
            if eventid == "cowrie.session.connect":
                ip_connects[ip] += 1
            if earliest_timestamp > timestamp:
                earliest_timestamp = timestamp
            if latest_timestamp < timestamp:
                latest_timestamp = timestamp
            session_sets.add(session)
            ip_sets.add(ip)

print("\nEvent counts:")
for eid, n in counts.most_common():
    print(n, eid)

print("\nTop 10 IPs by connection attempts:")
for ip, n in ip_connects.most_common(10):
    print(n, ip)

print(f"\nSessions: {len(session_sets)}")
print(f"Unique IPs: {len(ip_sets)}")
print(f"Earliest: {earliest_timestamp}")
print(f"Latest: {latest_timestamp}")
print(f"Bad lines: {bad}")

