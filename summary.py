#!/usr/bin/env python3
# Cowrie honeypot summary: one row per source IP
import glob, json, sys
from collections import defaultdict

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/srv/cowrie/var/log/cowrie"
files = sorted(glob.glob(f"{LOG_DIR}/cowrie.json*"))

ips = defaultdict(lambda: {"events": 0, "proto": set(), "logins": 0,
                           "clients": set(), "first": None, "last": None})
for path in files:
    with open(path, errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            ip = e.get("src_ip")
            if not ip:
                continue
            d = ips[ip]
            d["events"] += 1
            if e.get("protocol"):
                d["proto"].add(e["protocol"])
            if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success"):
                d["logins"] += 1
            if e.get("version"):
                v = e["version"]
                d["clients"].add(v if v.isprintable() and v.isascii() else "(binary junk)")
            t = e.get("timestamp", "")[:16].replace("T", " ")
            if t:
                d["first"] = min(d["first"] or t, t)
                d["last"] = max(d["last"] or t, t)

def short(s, n):
    return s if len(s) <= n else s[:n - 1] + "…"

rows = sorted(ips.items(), key=lambda kv: -kv[1]["events"])
print(f"{len(files)} log file(s), {len(rows)} unique IPs\n")
print(f"{'IP':<16} {'EVENTS':>6} {'LOGINS':>6}  {'PROTO':<11} {'FIRST SEEN (UTC)':<17} {'LAST SEEN':<17} {'CLIENT'}")
print("-" * 90)
for ip, d in rows:
    client = ", ".join(sorted(d["clients"])) or "-"
    print(f"{ip:<16} {d['events']:>6} {d['logins']:>6}  {','.join(sorted(d['proto'])) or '-':<11} "
          f"{d['first'] or '-':<17} {d['last'] or '-':<17} {short(client, 30)}")
