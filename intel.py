import glob, json, sys, os, socket, ipaddress, urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone, timedelta

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/srv/cowrie/var/log/cowrie"
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(LOG_DIR)), "intel.json")
TOR_URL = "https://check.torproject.org/torbulkexitlist"
TOR_REFRESH = timedelta(hours=12)
RDNS_RETRY = timedelta(days=7)
LOOKUP_TIMEOUT = 20

now = datetime.now(timezone.utc)
stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
day = now.strftime("%Y-%m-%d")

def parse(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

try:
    with open(OUT) as f:
        intel = json.load(f)
except (OSError, ValueError):
    intel = {}
intel.setdefault("rdns", {})
intel.setdefault("tor", {})
intel.setdefault("tor_fetched", None)

ips = set()
for path in glob.glob(f"{LOG_DIR}/cowrie.json*"):
    with open(path, errors="replace") as f:
        for line in f:
            try:
                ip = json.loads(line).get("src_ip")
                ipaddress.ip_address(str(ip))
            except (ValueError, TypeError, AttributeError):
                continue
            ips.add(ip)

if not intel["tor_fetched"] or now - parse(intel["tor_fetched"]) > TOR_REFRESH:
    try:
        req = urllib.request.Request(TOR_URL, headers={"User-Agent": "honeypot-pipeline/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode("ascii", "replace")
        exits = set()
        for line in body.splitlines():
            line = line.strip()
            try:
                exits.add(str(ipaddress.ip_address(line)))
            except ValueError:
                pass
        if len(exits) < 100:
            raise ValueError(f"only {len(exits)} addresses in Tor list, ignoring")
        for ip in exits:
            seen = intel["tor"].setdefault(ip, [])
            if day not in seen:
                seen.append(day)
        intel["tor_fetched"] = stamp
        print(f"Tor exit list: {len(exits):,} exits, {len(intel['tor']):,} known in total")
    except Exception as ex:
        print(f"warning: could not refresh Tor exit list: {ex}")

def lookup(ip):
    try:
        name = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
    except (socket.herror, socket.gaierror, OSError):
        return {"name": None, "verified": False}
    try:
        infos = socket.getaddrinfo(name, None)
        forward = {i[4][0] for i in infos}
    except (socket.gaierror, OSError):
        forward = set()
    norm = {str(ipaddress.ip_address(a.split("%")[0])) for a in forward}
    return {"name": name, "verified": str(ipaddress.ip_address(ip)) in norm}

todo = []
for ip in ips:
    rec = intel["rdns"].get(ip)
    if rec is None or (rec.get("name") is None and now - parse(rec["checked"]) > RDNS_RETRY):
        todo.append(ip)

if todo:
    pool = ThreadPoolExecutor(max_workers=32)
    futures = {pool.submit(lookup, ip): ip for ip in todo}
    done, pending = wait(futures, timeout=LOOKUP_TIMEOUT * 6)
    for fut in done:
        res = fut.result()
        res["checked"] = stamp
        intel["rdns"][futures[fut]] = res
    pool.shutdown(wait=False, cancel_futures=True)
    named = sum(1 for ip in todo if (intel["rdns"].get(ip) or {}).get("name"))
    print(f"Reverse DNS: looked up {len(todo):,} new IPs, {named:,} have a hostname")

tmp = OUT + ".tmp"
with open(tmp, "w") as f:
    json.dump(intel, f, indent=1, sort_keys=True)
os.replace(tmp, OUT)
print(f"Wrote {OUT}")
sys.stdout.flush()
os._exit(0)
