import json
import glob
import sys
from collections import Counter, defaultdict

if len(sys.argv) != 2:
    sys.exit("Usage: python3 analyze.py [Log Directory]")
log_dir = sys.argv[1]
files = glob.glob(f"{log_dir}/cowrie.json*")
if len(files) == 0:
    sys.exit(f"Error: no cowrie.json* files found in {log_dir}")


counts = Counter()
ip_connects = Counter()
username_tries = Counter()
password_tries = Counter()
session_login  = Counter()
day_connects = Counter()
day_logins = Counter()
bad = 0
earliest_timestamp = "9999-12-31T23:59"
latest_timestamp = "0000-01-01T00:00"
ip_sets = set()
session_sets = set()
password_ips = defaultdict(set)
username_ips = defaultdict(set)
session_hassh = {}
session_day = {}

for filename in files:
    with open(filename) as f:
        for line in f:
            try:
                event = json.loads(line)
                timestamp = event["timestamp"]
                eventid = event["eventid"]
                ip = event["src_ip"]
                session = event["session"]
                username = event.get("username")
                password = event.get("password")
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue

            counts[eventid] += 1
            if eventid == "cowrie.session.connect":
                ip_connects[ip] += 1
                day_connects[timestamp.split("T")[0]] += 1
                session_day[session] = timestamp.split("T")[0]
            if eventid == "cowrie.client.kex":
                session_hassh[session] = event.get("hassh")
            if eventid == "cowrie.login.success" or eventid == "cowrie.login.failed":
                username_tries[username] += 1
                password_tries[password] += 1
                password_ips[password].add(ip)
                username_ips[username].add(ip)
                session_login[session] += 1
                day_logins[timestamp.split("T")[0]] += 1

            if earliest_timestamp > timestamp:
                earliest_timestamp = timestamp
            if latest_timestamp < timestamp:
                latest_timestamp = timestamp
            session_sets.add(session)
            ip_sets.add(ip)

password_ip_counts = {password: len(ips) for password, ips in password_ips.items()}
username_ip_counts = {username: len(ips) for username, ips in username_ips.items()}
login_distribution = Counter(session_login.values())

print("\nEvent counts:")
for eid, n in counts.most_common():
    print(n, eid)

print("\nTop 10 usernames by login attempts:")
for username, n in username_tries.most_common(10):
    print(n, username)

print("\nTop 10 passwords by login attempts:")
for password, n in password_tries.most_common(10):
    print(n, repr(password))

print("\nTop 10 passwords by unique IPs:")
for password, n in sorted(password_ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
    print(n, repr(password))

print("\nLogin distribution:")
print(f"0 logins: {len(session_sets) - len(session_login)} sessions")
for n, count in sorted(login_distribution.items()):
    print(f"{n} logins: {count} sessions")

print("\nTop 10 IPs by connection attempts:")
for ip, n in ip_connects.most_common(10):
    print(n, ip)

print("\nConnections and logins per day:")
for day, n in sorted(day_connects.items()):
    logins = day_logins.get(day, 0)
    print(f"{day}: {n} connections, {logins} logins, ratio: {logins/n:.2f}" if n > 0 else f"{day}: {n} connections, {logins} logins, ratio: N/A")

print("\nTop 10 HASSH values:")
for hassh, count in Counter(session_hassh.values()).most_common(10):
    print(f"{count} sessions: {hassh}")

target = "f02b0c4629050efa53687c1acd216b58"
target_sessions = Counter()
target_logins = Counter()
for session, hassh in session_hassh.items():
    if hassh == target:
        day = session_day.get(session)
        target_sessions[day] += 1
        target_logins[day] += session_login.get(session, 0)
print(f"\nTarget HASSH {target} sessions and logins per day:")
for day, n in sorted(target_sessions.items()):
    logins = target_logins.get(day, 0)
    print(f"{day}: {n} sessions, {logins} logins, ratio: {logins/n:.2f}" if n > 0 else f"{day}: {n} sessions, {logins} logins, ratio: N/A")

print(f"\nSessions: {len(session_sets)}")
print(f"Unique IPs: {len(ip_sets)}")
print(f"Earliest: {earliest_timestamp}")
print(f"Latest: {latest_timestamp}")
print(f"Bad lines: {bad}")

stats = {
    "event_counts": dict(counts),
    "unique_ips": len(ip_sets),
    "sessions": len(session_sets),
    "earliest": earliest_timestamp,
    "latest": latest_timestamp,
    "usernames": dict(username_tries),
    "passwords": dict(password_tries),
    "password_ip_counts": password_ip_counts,
    "login_distribution": dict(login_distribution),
    "hassh_counts": dict(Counter(session_hassh.values())),
    "username_ip_counts": username_ip_counts,
}

with open("stats.json", "w") as f:
    json.dump(stats, f)
