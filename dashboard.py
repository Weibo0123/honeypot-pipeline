import glob, json, sys, html, os, re, ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/srv/cowrie/var/log/cowrie"
OUT = sys.argv[2] if len(sys.argv) > 2 else "dashboard.html"
OUT_DIR = os.path.dirname(os.path.abspath(OUT))
IP_DIR = os.path.join(OUT_DIR, "ip")
FAM_DIR = os.path.join(OUT_DIR, "families")
INTEL = os.path.join(os.path.dirname(os.path.abspath(LOG_DIR)), "intel.json")
STATS = os.path.join(os.path.dirname(os.path.abspath(LOG_DIR)), "stats.json")

RESEARCH_RDNS = {
    "shodan.io": "Shodan", "censys-scanner.com": "Censys", "shadowserver.org": "Shadowserver",
    "binaryedge.ninja": "BinaryEdge", "stretchoid.com": "Stretchoid", "internet-measurement.com": "Driftnet",
    "onyphe.net": "Onyphe", "infrawat.ch": "Infrawatch", "mpi-inf.mpg.de": "Max Planck Institute",
}
RESEARCH_NETS = {
    "139.19.117.128/25": "Max Planck Institute",
    "198.235.24.0/24": "Palo Alto Networks",
    "205.210.31.0/24": "Palo Alto Networks",
    "147.185.132.0/22": "Palo Alto Networks",
    "147.185.136.0/22": "Palo Alto Networks",
    "64.62.197.0/24": "Shadowserver",
    "65.49.1.0/24": "Shadowserver",
}
RESEARCH_STRINGS = {
    "palo alto networks": "Palo Alto Networks", "censys": "Censys", "shadowserver": "Shadowserver",
}
MAX_SESSIONS_SHOWN = 100

def clean(s, n=60):
    s = "".join(c if c.isprintable() else "?" for c in str(s))
    if len(s) > n:
        s = s[:n - 1] + "…"
    return html.escape(s)

def is_junk(s):
    s = str(s)
    return (not s.isascii()) or ("\\x" in s) or not s.isprintable()

def defang(s):
    s = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", str(s))
    return re.sub(r"(?<=[A-Za-z0-9])\.(?=[A-Za-z0-9-]+(?:[/:]|\s|$))", "[.]", s)

def ip_slug(ip):
    try:
        return str(ipaddress.ip_address(str(ip))).replace(":", "_")
    except ValueError:
        return None

def write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)

ver = lambda e: "(binary junk)" if is_junk(e["version"]) else e["version"]
hhmm = lambda t: t[:16].replace("T", " ")
plural = lambda u, n: (u[:-3] + "y" if u.endswith("ies") else u[:-1]) if (n == 1 and u.endswith("s")) else u
tunnel_dst = lambda e: f'{e.get("dst_ip", "?")}:{e.get("dst_port", "?")}'

events = []
for path in sorted(glob.glob(f"{LOG_DIR}/cowrie.json*")):
    with open(path, errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("src_ip") and e.get("timestamp"):
                events.append(e)
if not events:
    sys.exit(f"No Cowrie events found in {LOG_DIR}")
events.sort(key=lambda e: e["timestamp"])

try:
    with open(STATS) as f:
        data = json.load(f)
except (OSError, ValueError) as ex:
    sys.exit(f"Cannot read {STATS}: {ex}. Run analyze.py first.")
if data["latest"] != events[-1]["timestamp"]:
    print(f"warning: {STATS} does not match the logs (stats end {data['latest']}, logs end {events[-1]['timestamp']})")

def regroup(counts, label):
    out = Counter()
    for k, v in counts.items():
        out[label(k)] += v
    return out

event_counts = Counter(data["event_counts"])
n_success = event_counts["cowrie.login.success"]
n_logins = n_success + event_counts["cowrie.login.failed"]
n_tunnels = event_counts["cowrie.direct-tcpip.request"]
ips = Counter(data["ip_events"])
login_ips = Counter(data["ip_logins"])
users, users_ip = Counter(data["usernames"]), Counter(data["username_ip_counts"])
pwds, pwds_ip = Counter(data["passwords"]), Counter(data["password_ip_counts"])
pairs = Counter(data["pair_tries"])
hassh_s, hassh = Counter(data["hassh_counts"]), Counter(data["hash_ips"])
protos_s, protos = Counter(data["protocol_counts"]), Counter(data["protocol_ips"])
tun_s, tun_ip = Counter(data["tunnel_counts"]), Counter(data["tunnel_ips"])
cmds = regroup(data["command_counts"], defang)
hours = Counter(data["hour_connects"])

JUNK = "(binary junk)"
version_label = lambda v: JUNK if is_junk(v) else v
clients_s = regroup(data["version_counts"], version_label)
clients = Counter({v: n for v, n in data["version_ips"].items() if not is_junk(v)})
junk_ips = {e["src_ip"] for e in events if e.get("version") and is_junk(e["version"])}
if junk_ips:
    clients[JUNK] = len(junk_ips)
first, last = hhmm(data["earliest"]), hhmm(data["latest"])
gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

STYLE = """
:root{--bg:#0f1218;--card:#171c25;--fg:#e6e9ef;--mut:#8a93a6;--acc:#4fb3a9;--grid:#262d3a;--ok:#e0a84f}
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
a{color:var(--acc);text-decoration:none} a:hover{text-decoration:underline}
header{padding:24px 28px 8px} h1{margin:0;font-size:22px} header p{margin:4px 0 0;color:var(--mut)}
.stats{display:flex;flex-wrap:wrap;gap:12px;padding:12px 28px}
.stat{background:var(--card);border-radius:10px;padding:12px 18px;min-width:150px}
.stat b{display:block;font-size:26px;font-variant-numeric:tabular-nums} .stat span{color:var(--mut);font-size:12px}
main{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px;padding:12px 28px 32px}
.card{background:var(--card);border-radius:10px;padding:16px 18px;min-width:0} .card.wide{grid-column:1/-1}
h2{margin:0 0 12px;font-size:14px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.row{display:grid;grid-template-columns:minmax(0,45%) 1fr 92px;gap:10px;align-items:center;margin:5px 0}
.lbl,.mono,td.m{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.lbl{display:flex;align-items:center;gap:2px;min-width:0} .lbl .t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0} .lbl .b{flex-shrink:0;display:flex} h1.mono{font-size:24px}
.bar{background:var(--grid);border-radius:3px;height:10px} .bar i{display:block;height:100%;background:var(--acc);border-radius:3px}
.num{text-align:right;font-variant-numeric:tabular-nums} .num small{display:block;font-size:11px;color:var(--mut)}
.note{color:var(--mut);font-size:12px;margin:-6px 0 10px} .empty{color:var(--mut)}
.tl rect{fill:var(--acc)} .tl text{fill:var(--mut);font-size:11px} .tl .glbl{fill:var(--acc);font-family:ui-monospace,Menlo,monospace;font-size:12px} .tl .grid{stroke:var(--grid);stroke-width:1}
.tl{display:block;width:100%;max-width:1100px}
a.tag{color:var(--acc)}
.badge{display:inline-block;border-radius:4px;padding:0 6px;margin-left:4px;font:600 11px/1.6 system-ui,sans-serif;vertical-align:middle;white-space:nowrap}
.badge.research{background:#24435a;color:#9fd3ff} .badge.tor{background:#43305a;color:#d4b3ff}
h1 .badge{font-size:13px}
table{width:100%;border-collapse:collapse} th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px} td.n{text-align:right;font-variant-numeric:tabular-nums}
.ok{color:var(--ok);font-weight:600} .tag{display:inline-block;background:var(--grid);border-radius:4px;padding:1px 6px;margin:1px 2px;font-size:12px}
.scroll{max-height:520px;overflow:auto}
"""

def page(title, header_html, body_html, refresh=False):
    meta = '<meta http-equiv="refresh" content="300">' if refresh else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
            f'<meta name="referrer" content="no-referrer"><title>{title}</title><style>{STYLE}</style></head>'
            f'<body>{header_html}{body_html}</body></html>')

def bars(counter, n=10, maxlen=40, unit="", sub=None, sub_unit="", link=None, after=None):
    items = counter.most_common(n)
    if not items:
        return '<p class="empty">No data yet</p>'
    top = items[0][1]
    rows = []
    for label, v in items:
        w = max(2, round(100 * v / top))
        text = clean(label, maxlen) or "(empty)"
        href = link(label) if link else None
        if href:
            text = f'<a href="{href}">{text}</a>'
        text = f'<span class="t">{text}</span>' + (f'<span class="b">{after(label)}</span>' if after else "")
        rows.append(f'<div class="row"><span class="lbl" title="{clean(label, 200)}">{text}</span>'
                    f'<span class="bar"><i style="width:{w}%"></i></span><span class="num">{v:,}{plural(unit, v)}'
                    + (f'<small>{sub[label]:,}{plural(sub_unit, sub[label])}</small>' if sub is not None else "")
                    + '</span></div>')
    return "\n".join(rows)

def timeline():
    end = datetime.now(timezone.utc).replace(tzinfo=None, minute=0, second=0, microsecond=0)
    keys = [(end - timedelta(hours=23 - i)).strftime("%Y-%m-%dT%H") for i in range(24)]
    top = max([hours.get(k, 0) for k in keys] + [1])
    W, H, pad = 900, 180, 34
    bw = (W - pad) / len(keys)
    out = [f'<svg viewBox="0 0 {W} {H + 30}" class="tl" role="img" aria-label="Connections per hour, last 24 hours">']
    for i, k in enumerate(keys):
        v = hours.get(k, 0)
        h = (H - 10) * v / top
        x = pad + i * bw
        out.append(f'<rect x="{x + 1:.1f}" y="{H - h:.1f}" width="{max(bw - 2, 1):.1f}" height="{h:.1f}">'
                   f'<title>{k}:00 UTC — {v} connections</title></rect>')
        if i % 3 == 0 or i == len(keys) - 1:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H + 16}" text-anchor="middle">{k[11:13]}h</text>')
    out.append(f'<text x="0" y="12">{top}</text><text x="0" y="{H}">0</text></svg>')
    quiet = sum(1 for k in keys[-6:] if not hours.get(k))
    warn = ('<p class="note" style="color:var(--ok)">No connections in the last ' + str(quiet) +
            ' hours — check that the honeypot is up and that logs are still being pulled.</p>') if quiet >= 3 else ""
    return warn + "\n".join(out)

card = lambda t, body, wide=False: f'<section class="card{" wide" if wide else ""}"><h2>{t}</h2>{body}</section>'
stat_row = lambda pairs_: '<div class="stats">' + "".join(
    f'<div class="stat"><b>{v:,}</b><span>{k}</span></div>' if isinstance(v, int)
    else f'<div class="stat"><b style="font-size:16px">{v}</b><span>{k}</span></div>' for k, v in pairs_) + "</div>"

def ip_href(prefix):
    def f(ip):
        s = ip_slug(ip)
        return f"{prefix}{s}.html" if s else None
    return f

by_src = defaultdict(list)
for e in events:
    by_src[e["src_ip"]].append(e)

def net_of(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))

net_slug = lambda n: "net-" + n.replace("/", "_").replace(":", "_").replace(".", "-")
HASSH_RE = re.compile(r"^[0-9a-f]{32}$")

try:
    with open(INTEL) as f:
        intel = json.load(f)
except (OSError, ValueError):
    intel = {}
rdns = intel.get("rdns", {})
tor = intel.get("tor", {})
research_nets = [(ipaddress.ip_network(n), who) for n, who in RESEARCH_NETS.items()]

def tags_for(ip, evs):
    out = []
    rec = rdns.get(ip) or {}
    name = (rec.get("name") or "").lower()
    if name and rec.get("verified"):
        for suffix, who in RESEARCH_RDNS.items():
            if name == suffix or name.endswith("." + suffix):
                out.append(("research", who, f"verified reverse DNS: {name}"))
                break
    if not out:
        a = ipaddress.ip_address(ip)
        for net, who in research_nets:
            if a.version == net.version and a in net:
                out.append(("research", who, f"address block {net}"))
                break
    if not out:
        for e in evs:
            blob = " ".join(str(e.get(k, "")) for k in ("username", "password", "input", "version")).lower()
            hit = next((who for s, who in RESEARCH_STRINGS.items() if s in blob), None)
            if hit:
                out.append(("research", hit, "identifies itself in its traffic"))
                break
    if ip in tor:
        seen = sorted(tor[ip])
        out.append(("tor", "Tor exit", f"on the Tor exit list {seen[0]}" + (f" → {seen[-1]}" if len(seen) > 1 else "")))
    return out

def badges(ip, prefix=""):
    t = ipinfo.get(ip, {}).get("tags", [])
    return "".join(f'<span class="badge {k}" title="{html.escape(why, quote=True)}">{html.escape(who)}</span>' for k, who, why in t)

ipinfo = {}
for ip, evs in by_src.items():
    if not ip_slug(ip):
        continue
    ipinfo[ip] = {
        "events": len(evs),
        "logins": sum(1 for e in evs if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")),
        "ok": sum(1 for e in evs if e.get("eventid") == "cowrie.login.success"),
        "tun": sum(1 for e in evs if e.get("eventid") == "cowrie.direct-tcpip.request"),
        "cmd": sum(1 for e in evs if e.get("eventid") == "cowrie.command.input"),
        "first": evs[0]["timestamp"], "last": evs[-1]["timestamp"],
        "hassh": {e["hassh"] for e in evs if e.get("hassh") and HASSH_RE.match(str(e["hassh"]))},
        "proto": {e.get("protocol") for e in evs if e.get("protocol")},
        "tags": tags_for(ip, evs),
    }

nets = defaultdict(list)
for ip in ipinfo:
    n = net_of(ip)
    if n:
        nets[n].append(ip)
nets = {n: m for n, m in nets.items() if len(m) >= 2}
ip_net = {ip: n for n, m in nets.items() for ip in m}

tools = defaultdict(list)
for ip, d in ipinfo.items():
    for h in d["hassh"]:
        tools[h].append(ip)
tools = {h: m for h, m in tools.items() if len(m) >= 2}

def ip_page(ip, evs):
    sessions = defaultdict(list)
    for e in evs:
        sessions[e.get("session", "?")].append(e)
    lg = [e for e in evs if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")]
    ok = [e for e in lg if e["eventid"] == "cowrie.login.success"]
    creds = Counter((str(e.get("username", "")), str(e.get("password", "")), e["eventid"].endswith("success")) for e in lg)
    tunnels = Counter(tunnel_dst(e) for e in evs if e.get("eventid") == "cowrie.direct-tcpip.request")
    tdata = Counter(tunnel_dst(e) for e in evs if e.get("eventid") == "cowrie.direct-tcpip.data")
    ccount = Counter(defang(e.get("input", "")) for e in evs if e.get("eventid") == "cowrie.command.input")
    kfp = Counter(str(e.get("fingerprint", "")) for e in evs if e.get("eventid") == "cowrie.client.fingerprint")
    vers = Counter(ver(e) for e in evs if e.get("version"))
    hs = Counter(e["hassh"] for e in evs if e.get("hassh"))
    prot = Counter(e.get("protocol", "?") for e in evs if e.get("eventid") == "cowrie.session.connect")
    safe_ip = html.escape(ip)

    def tags(counter, n=12, maxlen=60):
        if not counter:
            return '<span class="empty">—</span>'
        return "".join(f'<span class="tag mono">{clean(k, maxlen)} ×{v}</span>' for k, v in counter.most_common(n))

    fam = []
    if ip in ip_net:
        n = ip_net[ip]
        fam.append(f'<a class="tag mono" href="../families/{net_slug(n)}.html">network {html.escape(n)} · {len(nets[n])} IPs</a>')
    for h in sorted(ipinfo.get(ip, {}).get("hassh", ())):
        if h in tools:
            fam.append(f'<a class="tag mono" href="../families/hassh-{h}.html">tool {h[:12]}… · {len(tools[h])} IPs</a>')
    fam_html = "".join(fam) or '<span class="empty">none (works alone so far)</span>'
    ident = (f'<table><tr><th>Families</th><td>{fam_html}</td></tr><tr><th>Protocols</th><td>{tags(prot)}</td></tr>'
             f'<tr><th>Client versions</th><td>{tags(vers)}</td></tr>'
             f'<tr><th>hassh</th><td>{tags(hs)}</td></tr>'
             f'<tr><th>Public keys offered</th><td>{tags(kfp, n=20)}</td></tr></table>')

    if creds:
        rows = "".join(f'<tr><td class="m">{clean(u, 40)}</td><td class="m">{clean(p, 40)}</td>'
                       f'<td>{"<span class=ok>success</span>" if s else "failed"}</td><td class="n">{c}</td></tr>'
                       for (u, p, s), c in sorted(creds.items(), key=lambda kv: (-kv[0][2], -kv[1]))[:200])
        cred_html = (f'<p class="note">{len(creds):,} distinct username/password pairs; successes first.</p>'
                     f'<div class="scroll"><table><tr><th>Username</th><th>Password</th><th>Result</th><th class="n">Tries</th></tr>{rows}</table></div>')
    else:
        cred_html = '<p class="empty">No login attempts</p>'

    if tunnels:
        rows = "".join(f'<tr><td class="m">{clean(d, 70)}</td><td class="n">{c}</td><td>{"yes" if tdata[d] else "no"}</td></tr>'
                       for d, c in tunnels.most_common())
        tun_html = (f'<p class="note">Cowrie fakes these channels; nothing is actually forwarded.</p>'
                    f'<table><tr><th>Destination</th><th class="n">Requests</th><th>Sent data</th></tr>{rows}</table>')
    else:
        tun_html = '<p class="empty">No port-forward requests</p>'

    cmd_html = bars(ccount, n=50, maxlen=120) if ccount else '<p class="empty">No commands typed</p>'

    order = sorted(sessions.items(), key=lambda kv: kv[1][0]["timestamp"])
    shown = order[-MAX_SESSIONS_SHOWN:]
    rows = []
    for sid, ses in shown:
        start = hhmm(ses[0]["timestamp"]) + ses[0]["timestamp"][16:19]
        proto = next((e.get("protocol") for e in ses if e.get("protocol")), "?")
        dur = next((e.get("duration") for e in ses if e.get("eventid") == "cowrie.session.closed"), None)
        dur = f"{dur:.1f}s" if isinstance(dur, (int, float)) else "—"
        steps = []
        for e in ses:
            eid = e.get("eventid", "")
            if eid == "cowrie.login.failed":
                steps.append(f'<span class="tag mono">✗ {clean(e.get("username",""),24)}/{clean(e.get("password",""),24)}</span>')
            elif eid == "cowrie.login.success":
                steps.append(f'<span class="tag mono ok">✓ {clean(e.get("username",""),24)}/{clean(e.get("password",""),24)}</span>')
            elif eid == "cowrie.direct-tcpip.request":
                steps.append(f'<span class="tag mono">tunnel → {clean(tunnel_dst(e), 50)}</span>')
            elif eid == "cowrie.direct-tcpip.data":
                steps.append('<span class="tag">tunnel data (discarded)</span>')
            elif eid == "cowrie.command.input":
                steps.append(f'<span class="tag mono">$ {clean(defang(e.get("input","")), 80)}</span>')
            elif eid == "cowrie.client.fingerprint":
                steps.append('<span class="tag">pubkey offered</span>')
        rows.append(f'<tr><td class="m">{start}</td><td>{clean(proto, 10)}</td><td class="n">{dur}</td>'
                    f'<td>{"".join(steps) or "<span class=empty>connect only</span>"}</td></tr>')
    more = (f'<p class="note">Showing the latest {len(shown):,} of {len(order):,} sessions.</p>'
            if len(order) > len(shown) else "")
    ses_html = (more + '<div class="scroll"><table><tr><th>Start (UTC)</th><th>Proto</th><th class="n">Duration</th>'
                f'<th>What happened</th></tr>{"".join(rows)}</table></div>')

    q = html.escape(ip, quote=True)
    lookups = (f'<a href="https://isc.sans.edu/ipinfo/{q}" target="_blank" rel="noopener noreferrer">DShield</a> · '
               f'<a href="https://www.abuseipdb.com/check/{q}" target="_blank" rel="noopener noreferrer">AbuseIPDB</a> · '
               f'<a href="https://viz.greynoise.io/ip/{q}" target="_blank" rel="noopener noreferrer">GreyNoise</a>')
    rec = rdns.get(ip) or {}
    host = ""
    if rec.get("name"):
        host = (f' · reverse DNS <span class="mono">{clean(rec["name"], 80)}</span>'
                + ("" if rec.get("verified") else ' <span class="empty">(not forward-confirmed)</span>'))
    why = "".join(f'<p class="note">{html.escape(who)}: {html.escape(w)}</p>' for k, who, w in ipinfo.get(ip, {}).get("tags", []))
    head = (f'<header><p><a href="../{html.escape(os.path.basename(OUT))}">← Dashboard</a> · <a href="index.html">All IPs</a></p>'
            f'<h1 class="mono">{safe_ip} {badges(ip)}</h1>{why}<p>First seen {hhmm(evs[0]["timestamp"])} · last seen {hhmm(evs[-1]["timestamp"])} UTC · '
            f'look up: {lookups}{host}</p></header>')
    stats = stat_row([("Events", len(evs)), ("Sessions", len(sessions)), ("Login attempts", len(lg)),
                      ("Successful logins", len(ok)), ("Tunnel requests", sum(tunnels.values())),
                      ("Commands", sum(ccount.values()))])
    body = (stats + "<main>" + card("Identity", ident, wide=True) + card("Credentials tried", cred_html)
            + card("Port-forward / proxy requests", tun_html) + card("Commands typed (links defanged)", cmd_html, wide=True)
            + card("Session timeline", ses_html, wide=True) + "</main>")
    return page(f"{safe_ip} — honeypot", head, body)

os.makedirs(IP_DIR, exist_ok=True)
summary_rows = []
for ip, evs in by_src.items():
    slug = ip_slug(ip)
    if not slug:
        continue
    write(os.path.join(IP_DIR, f"{slug}.html"), ip_page(ip, evs))
    lg = sum(1 for e in evs if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success"))
    ok = sum(1 for e in evs if e.get("eventid") == "cowrie.login.success")
    tn = sum(1 for e in evs if e.get("eventid") == "cowrie.direct-tcpip.request")
    cm = sum(1 for e in evs if e.get("eventid") == "cowrie.command.input")
    pr = ",".join(sorted({e.get("protocol") for e in evs if e.get("protocol")})) or "—"
    summary_rows.append((len(evs), ip, slug, lg, ok, tn, cm, pr, evs[0]["timestamp"], evs[-1]["timestamp"]))

summary_rows.sort(reverse=True)
rows = "".join(
    f'<tr><td class="m"><a href="{slug}.html">{html.escape(ip)}</a> {badges(ip)}</td><td class="n">{n:,}</td><td class="n">{lg:,}</td>'
    f'<td class="n">{"<span class=ok>" + str(ok) + "</span>" if ok else 0}</td><td class="n">{tn}</td><td class="n">{cm}</td>'
    f'<td>{html.escape(pr)}</td><td class="m">{hhmm(a)}</td><td class="m">{hhmm(b)}</td></tr>'
    for n, ip, slug, lg, ok, tn, cm, pr, a, b in summary_rows)
idx_head = (f'<header><p><a href="../{html.escape(os.path.basename(OUT))}">← Dashboard</a></p>'
            f'<h1>All attacking IPs ({len(summary_rows):,})</h1><p>Data {first} → {last} UTC · generated {gen}</p></header>')
idx_body = ('<main>' + card("Every IP, busiest first",
            '<table><tr><th>IP</th><th class="n">Events</th><th class="n">Logins</th><th class="n">Success</th>'
            f'<th class="n">Tunnels</th><th class="n">Cmds</th><th>Proto</th><th>First seen</th><th>Last seen</th></tr>{rows}</table>',
            wide=True) + '</main>')
write(os.path.join(IP_DIR, "index.html"), page("All IPs — honeypot", idx_head, idx_body))

def parse_ts(t):
    return datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")

def gantt(members):
    rows = sorted(members, key=lambda ip: ipinfo[ip]["first"])
    t0 = min(parse_ts(ipinfo[ip]["first"]) for ip in rows).replace(minute=0, second=0)
    t1 = max(parse_ts(ipinfo[ip]["last"]) for ip in rows)
    span_h = max((t1 - t0).total_seconds() / 3600, 1)
    step = max(1, int(span_h // 150) + (1 if span_h % 150 else 0)) if span_h > 150 else 1
    nb = int(span_h // step) + 1
    W, L, R, RH = 1000, 140, 70, 18
    cw = (W - L - R) / nb
    buckets = {}
    peak = 1
    for ip in rows:
        c = Counter(int((parse_ts(e["timestamp"]) - t0).total_seconds() // (3600 * step)) for e in by_src[ip])
        buckets[ip] = c
        peak = max(peak, max(c.values()))
    H = RH * len(rows) + 34
    out = [f'<svg viewBox="0 0 {W} {H}" class="tl gantt" role="img" aria-label="When each IP was active">']
    for i, ip in enumerate(rows):
        d = ipinfo[ip]
        y = i * RH + 4
        out.append(f'<a href="../ip/{ip_slug(ip)}.html"><text x="0" y="{y + 11}" class="glbl">{html.escape(ip)}</text></a>'
                   f'<line x1="{L}" x2="{W - R}" y1="{y + 6}" y2="{y + 6}" class="grid"/>')
        for b, n in sorted(buckets[ip].items()):
            x = L + b * cw
            op = 0.25 + 0.75 * (n / peak) ** 0.5
            bt = t0 + timedelta(hours=b * step)
            out.append(f'<rect x="{x:.1f}" y="{y}" width="{max(cw - 1, 1.5):.1f}" height="{RH - 6}" rx="2" style="opacity:{op:.2f}">'
                       f'<title>{html.escape(ip)} · {bt.strftime("%Y-%m-%d %H:00")} UTC · {n:,} events</title></rect>')
        out.append(f'<text x="{W - R + 8}" y="{y + 11}">{d["logins"]:,}</text>')
    yb = RH * len(rows) + 24
    ticks = 6 if nb > 6 else nb
    for k in range(ticks + 1):
        b = round(k * (nb - 1) / max(ticks, 1))
        x = L + b * cw
        tt = t0 + timedelta(hours=b * step)
        anchor = "start" if k == 0 else ("end" if k == ticks else "middle")
        out.append(f'<text x="{x if k < ticks else x + cw:.1f}" y="{yb}" text-anchor="{anchor}">{tt.strftime("%m-%d %H:00")}</text>')
    out.append(f'<text x="{W - R + 8}" y="{yb}">logins</text></svg>')
    unit = "hour" if step == 1 else f"{step} hours"
    return (f'<p class="note">One row per IP; each block = 1 {unit} with activity (darker = more events). '
            'Hover a block for details; number on the right = login attempts.</p>' + "".join(out))

def member_table(members):
    rows = sorted(members, key=lambda ip: ipinfo[ip]["first"])
    body = "".join(
        f'<tr><td class="m"><a href="../ip/{ip_slug(ip)}.html">{html.escape(ip)}</a> {badges(ip)}</td><td class="n">{ipinfo[ip]["events"]:,}</td>'
        f'<td class="n">{ipinfo[ip]["logins"]:,}</td><td class="n">{"<span class=ok>" + str(ipinfo[ip]["ok"]) + "</span>" if ipinfo[ip]["ok"] else 0}</td>'
        f'<td class="n">{ipinfo[ip]["tun"]}</td><td>{html.escape(",".join(sorted(ipinfo[ip]["proto"])) or "—")}</td>'
        f'<td class="m">{hhmm(ipinfo[ip]["first"])}</td><td class="m">{hhmm(ipinfo[ip]["last"])}</td></tr>' for ip in rows)
    return ('<div class="scroll"><table><tr><th>IP</th><th class="n">Events</th><th class="n">Logins</th><th class="n">Success</th>'
            f'<th class="n">Tunnels</th><th>Proto</th><th>First seen</th><th>Last seen</th></tr>{body}</table></div>')

def fam_kind(members):
    tagged = [ipinfo[ip].get("tags", []) for ip in members]
    who = Counter(w for t in tagged for k, w, _ in t if k == "research")
    n_res = sum(1 for t in tagged if any(k == "research" for k, _, _ in t))
    n_tor = sum(1 for t in tagged if any(k == "tor" for k, _, _ in t))
    if n_res * 2 >= len(members):
        return "research", who.most_common(1)[0][0], f"{n_res} of {len(members)} IPs are known research scanners"
    if n_tor * 2 >= len(members):
        return "tor", "Tor exits", f"{n_tor} of {len(members)} IPs are Tor exit relays"
    return None

def fam_badge(members):
    k = fam_kind(members)
    return f' <span class="badge {k[0]}" title="{html.escape(k[2], quote=True)}">{html.escape(k[1])}</span>' if k else ""

def family_page(title, subtitle, members, extra_html):
    evs = [e for ip in members for e in by_src[ip]]
    lg = [e for e in evs if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")]
    fu = Counter(str(e.get("username", "")) for e in lg)
    fp = Counter(str(e.get("password", "")) for e in lg)
    fv = Counter(ver(e) for e in evs if e.get("version"))
    first_ = min(ipinfo[ip]["first"] for ip in members)
    last_ = max(ipinfo[ip]["last"] for ip in members)
    head = (f'<header><p><a href="../{html.escape(os.path.basename(OUT))}">← Dashboard</a> · <a href="index.html">All families</a> · '
            f'<a href="../ip/index.html">All IPs</a></p><h1 class="mono">{title}{fam_badge(members)}</h1><p>{subtitle} · active {hhmm(first_)} → {hhmm(last_)} UTC</p></header>')
    stats = stat_row([("IPs", len(members)), ("Events", len(evs)), ("Login attempts", len(lg)),
                      ("Successful logins", sum(ipinfo[ip]["ok"] for ip in members)),
                      ("Tunnel requests", sum(ipinfo[ip]["tun"] for ip in members))])
    body = (stats + "<main>" + card("Who was active when", gantt(members), wide=True)
            + card("Members (in order of first appearance)", member_table(members), wide=True)
            + extra_html
            + card("Top usernames (family total)", bars(fu, unit=" tries"))
            + card("Top passwords (family total)", bars(fp, unit=" tries"))
            + card("SSH client versions", bars(fv, maxlen=50, unit=" sessions"))
            + "</main>")
    return page(f"{title} — honeypot", head, body)

def tag_list(items):
    return "".join(items) or '<span class="empty">—</span>'

os.makedirs(FAM_DIR, exist_ok=True)
for n, members in nets.items():
    hs = Counter(h for ip in members for h in ipinfo[ip]["hassh"])
    tool_tags = tag_list(
        (f'<a class="tag mono" href="hassh-{h}.html">{h} · {c} IPs here</a>' if h in tools
         else f'<span class="tag mono">{h} · {c} IP</span>') for h, c in hs.most_common())
    extra = card("Tools (hassh) used by this network", tool_tags)
    write(os.path.join(FAM_DIR, f"{net_slug(n)}.html"),
          family_page(html.escape(n), "Network family: IPs in the same address block", members, extra))

for h, members in tools.items():
    spread = Counter(net_of(ip) for ip in members)
    net_tags = tag_list(
        (f'<a class="tag mono" href="{net_slug(nn)}.html">{html.escape(nn)} · {c} IPs</a>' if nn in nets
         else f'<span class="tag mono">{html.escape(str(nn))} · {c} IP</span>') for nn, c in spread.most_common())
    extra = card(f"Spread across {len(spread)} network(s)", net_tags)
    write(os.path.join(FAM_DIR, f"hassh-{h}.html"),
          family_page(h, "Tool family: IPs using the same SSH client fingerprint (hassh)", members, extra))

def fam_rows(items, href, label):
    return "".join(
        f'<tr><td class="m"><a href="{href(k)}">{label(k)}</a>{fam_badge(m)}</td><td class="n">{len(m)}</td>'
        f'<td class="n">{sum(ipinfo[ip]["events"] for ip in m):,}</td><td class="n">{sum(ipinfo[ip]["logins"] for ip in m):,}</td>'
        f'<td class="n">{sum(ipinfo[ip]["ok"] for ip in m)}</td><td class="n">{sum(ipinfo[ip]["tun"] for ip in m)}</td>'
        f'<td class="m">{hhmm(min(ipinfo[ip]["first"] for ip in m))}</td><td class="m">{hhmm(max(ipinfo[ip]["last"] for ip in m))}</td></tr>'
        for k, m in items)

FAM_HEAD = ('<tr><th>Family</th><th class="n">IPs</th><th class="n">Events</th><th class="n">Logins</th>'
            '<th class="n">Success</th><th class="n">Tunnels</th><th>First seen</th><th>Last seen</th></tr>')
by_size = lambda d: sorted(d.items(), key=lambda kv: (-len(kv[1]), -sum(ipinfo[ip]["events"] for ip in kv[1])))
is_research_fam = lambda m: (fam_kind(m) or ("",))[0] == "research"
benign = lambda d: {k: m for k, m in d.items() if is_research_fam(m)}
hostile = lambda d: {k: m for k, m in d.items() if not is_research_fam(m)}
net_href, net_lbl = (lambda n: net_slug(n) + ".html"), html.escape
tool_href, tool_lbl = (lambda h: "hassh-" + h + ".html"), (lambda h: h)

def fam_table(d, href, lbl):
    if not d:
        return '<p class="empty">None</p>'
    return f'<div class="scroll"><table>{FAM_HEAD}{fam_rows(by_size(d), href, lbl)}</table></div>'

fam_head = (f'<header><p><a href="../{html.escape(os.path.basename(OUT))}">← Dashboard</a> · <a href="../ip/index.html">All IPs</a></p>'
            f'<h1>Attacker families</h1><p>{len(hostile(nets))} attacking network families · {len(hostile(tools))} attacking tool families · '
            f'{len(benign(nets)) + len(benign(tools))} research-scanner families · generated {gen}</p></header>')
fam_body = ('<main>'
            + card("Network families (same /24, or /48 for IPv6)",
                   '<p class="note">Several IPs from one address block usually means one operator renting neighbouring servers.</p>'
                   + fam_table(hostile(nets), net_href, net_lbl), wide=True)
            + card("Tool families (same hassh)",
                   '<p class="note">The same SSH client fingerprint on many IPs means the same attack tool, possibly the same botnet.</p>'
                   + fam_table(hostile(tools), tool_href, tool_lbl), wide=True)
            + card("Research scanners",
                   '<p class="note">Families where at least half the IPs are known research scanners, kept separate so they '
                   'don’t crowd out real attackers. Tor families stay in the lists above with a badge: Tor hides who is behind it, '
                   'it doesn’t make the traffic harmless.</p>'
                   + '<h2 style="margin-top:4px">Networks</h2>' + fam_table(benign(nets), net_href, net_lbl)
                   + '<h2 style="margin-top:16px">Tools</h2>' + fam_table(benign(tools), tool_href, tool_lbl), wide=True)
            + '</main>')
write(os.path.join(FAM_DIR, "index.html"), page("Attacker families — honeypot", fam_head, fam_body))

NOTE_TRIES = '<p class="note">Ranked by total tries; small number = how many different IPs tried it.</p>'
NOTE = '<p class="note">Ranked by how many different IPs did it; small number = total.</p>'
link_ip = ip_href("ip/")
link_net = lambda n: f"families/{net_slug(n)}.html" if n in nets else None
link_tool = lambda h: f"families/hassh-{h}.html" if h in tools else None
net_size = Counter({n: len(m) for n, m in nets.items() if not is_research_fam(m)})
kind_of = lambda ip: {k for k, _, _ in ipinfo.get(ip, {}).get("tags", [])}
research_ips = {ip for ip in ipinfo if "research" in kind_of(ip)}
tor_ips = {ip for ip in ipinfo if "tor" in kind_of(ip)}
attack_ips = Counter({ip: c for ip, c in ips.items() if ip not in research_ips})
attack_login_ips = Counter({ip: c for ip, c in login_ips.items() if ip not in research_ips})
known = Counter({ip: ipinfo[ip]["events"] for ip in research_ips | tor_ips})
after_ip = lambda ip: " " + badges(ip)
net_events = Counter({n: sum(ipinfo[ip]["events"] for ip in m) for n, m in nets.items()})
stats = stat_row([("Unique IPs", data["unique_ips"]), ("Sessions", data["sessions"]), ("Login attempts", n_logins),
                  ("Successful logins", n_success), ("Tunnel requests", n_tunnels), ("Commands typed", sum(cmds.values()))])
head = (f'<header><h1>Honeypot dashboard</h1><p>Data {first} → {last} UTC · generated {gen} · '
        f'<a href="ip/index.html">Browse all {len(ips):,} IPs →</a> · <a href="families/index.html">Attacker families →</a></p></header>')
body = (stats + "<main>"
        + card("Connections per hour — last 24 hours (UTC)", timeline(), wide=True)
        + card("Top attacking IPs (all events)", '<p class="note">Known research scanners are left out; see “Known sources”.</p>'
               + bars(attack_ips, link=link_ip, after=after_ip))
        + card("Top IPs by login attempts", '<p class="note">Known research scanners are left out.</p>'
               + bars(attack_login_ips, link=link_ip, after=after_ip))
        + card("Top usernames", NOTE_TRIES + bars(users, unit=" tries", sub=users_ip, sub_unit=" IPs"))
        + card("Top passwords", NOTE_TRIES + bars(pwds, unit=" tries", sub=pwds_ip, sub_unit=" IPs"))
        + card("Top username/password pairs (tries)", bars(pairs))
        + card("Port-forward / proxy destinations", NOTE + bars(tun_ip, maxlen=40, unit=" IPs", sub=tun_s, sub_unit=" requests"))
        + card("Protocols", NOTE + bars(protos, unit=" IPs", sub=protos_s, sub_unit=" sessions"))
        + card("SSH client versions", NOTE + bars(clients, maxlen=50, unit=" IPs", sub=clients_s, sub_unit=" sessions"))
        + card("SSH client fingerprints (hassh)", NOTE + bars(hassh, maxlen=34, unit=" IPs", sub=hassh_s, sub_unit=" sessions", link=link_tool))
        + card("Largest attacking network families", '<p class="note">IPs from the same /24 block, research-scanner families left out; small number = events.</p>'
               + bars(net_size, maxlen=40, unit=" IPs", sub=net_events, sub_unit=" events", link=link_net))
        + card(f"Known sources ({len(research_ips)} research · {len(tor_ips)} Tor exit)",
               '<p class="note">Research scanners matched by verified reverse DNS, address block or self-identification; '
               'Tor exits from the official exit list.</p>' + bars(known, n=30, link=link_ip, after=after_ip, unit=" events"), wide=True)
        + card("Commands typed by attackers (links defanged)", bars(cmds, n=15, maxlen=90), wide=True)
        + "</main>")
write(OUT, page("Honeypot dashboard", head, body, refresh=True))
print(f"Wrote {OUT} + {len(summary_rows)} IP pages + {len(nets)} network / {len(tools)} tool families: {len(events):,} events from {len(ips)} IPs")