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
username_tries = Counter()
password_tries = Counter()
bad = 0
earliest_timestamp = "9999-12-31T23:59"
latest_timestamp = "0000-01-01T00:00"
ip_sets = set()
session_sets = set()
password_ips = defaultdict(set)
username_ips = defaultdict(set)
session_hassh = {}
ip_events = Counter()
ip_logins = Counter()
pair_tries = Counter()
hour_connects = Counter()
hash_ips = defaultdict(set)
version_counts = Counter()
version_ips = defaultdict(set)
protocol_counts = Counter()
protocol_ips = defaultdict(set)
tunnel_counts = Counter()
tunnel_ips = defaultdict(set)
command_counts = Counter()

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
            if eventid == "cowrie.client.kex":
                session_hassh[session] = event.get("hassh")
                hash_ips[event.get("hassh")].add(ip)

            if eventid == "cowrie.login.success" or eventid == "cowrie.login.failed":
                username_tries[username] += 1
                password_tries[password] += 1
                password_ips[password].add(ip)
                username_ips[username].add(ip)
                ip_logins[ip] += 1
                pair_tries[f"{username}/{password}"] += 1

            if eventid == "cowrie.session.connect":
                hour_connects[timestamp[:13]] += 1
                protocol_counts[event.get("protocol")] += 1
                protocol_ips[event.get("protocol")].add(ip)

            if eventid == "cowrie.client.version":
                version_counts[event.get("version")] += 1
                version_ips[event.get("version")].add(ip)

            if eventid == "cowrie.direct-tcpip.request":
                target = f"{event.get('dst_ip')}:{event.get('dst_port')}"
                tunnel_counts[target] += 1
                tunnel_ips[target].add(ip)

            if eventid == "cowrie.command.input":
                command_counts[event.get("input")] += 1
            if earliest_timestamp > timestamp:
                earliest_timestamp = timestamp
            if latest_timestamp < timestamp:
                latest_timestamp = timestamp
            session_sets.add(session)
            ip_sets.add(ip)
            ip_events[ip] += 1
                
password_ip_counts = {password: len(ips) for password, ips in password_ips.items()}
username_ip_counts = {username: len(ips) for username, ips in username_ips.items()}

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
    "hassh_counts": dict(Counter(session_hassh.values())),
    "username_ip_counts": username_ip_counts,
    "ip_events": dict(ip_events),
    "ip_logins": dict(ip_logins),
    "pair_tries": dict(pair_tries),
    "hour_connects": dict(hour_connects),
    "version_counts": dict(version_counts),
    "version_ips": {version: len(ips) for version, ips in version_ips.items()},
    "protocol_counts": dict(protocol_counts),
    "protocol_ips": {protocol: len(ips) for protocol, ips in protocol_ips.items()},
    "hash_ips": {hassh: len(ips) for hassh, ips in hash_ips.items()},
    "tunnel_counts": dict(tunnel_counts),
    "tunnel_ips": {tunnel: len(ips) for tunnel, ips in tunnel_ips.items()},
    "command_counts": dict(command_counts),
}

with open("stats.json", "w") as f:
    json.dump(stats, f)
