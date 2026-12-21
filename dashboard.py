import glob, json, sys, html, os, re, ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/srv/cowrie/var/log/cowrie"
OUT = sys.argv[2] if len(sys.argv) > 2 else "dashboard.html"
OUT_DIR = os.path.dirname(os.path.abspath(OUT))
IP_DIR = os.path.join(OUT_DIR, "ip")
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

def by_ip(pairs_iter):
    sets = defaultdict(set)
    for value, ip in pairs_iter:
        sets[value].add(ip)
    return Counter({v: len(s) for v, s in sets.items()})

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

ips = Counter(e["src_ip"] for e in events)
logins = [e for e in events if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")]
success = [e for e in logins if e["eventid"] == "cowrie.login.success"]
users = Counter(str(e.get("username", "")) for e in logins)
pwds = Counter(str(e.get("password", "")) for e in logins)
pairs = Counter(f'{e.get("username","")}/{e.get("password","")}' for e in logins)
login_ips = Counter(e["src_ip"] for e in logins)
cmds = Counter(defang(e.get("input", "")) for e in events if e.get("eventid") == "cowrie.command.input")
clients_s = Counter(ver(e) for e in events if e.get("version"))
clients = by_ip((ver(e), e["src_ip"]) for e in events if e.get("version"))
hassh_s = Counter(e["hassh"] for e in events if e.get("hassh"))
hassh = by_ip((e["hassh"], e["src_ip"]) for e in events if e.get("hassh"))
connects = [e for e in events if e.get("eventid") == "cowrie.session.connect"]
seen = {e.get("session") for e in connects}
protos_s = Counter(e.get("protocol", "?") for e in connects)
protos = by_ip((e.get("protocol", "?"), e["src_ip"]) for e in connects)
pwds_ip = by_ip((str(e.get("password", "")), e["src_ip"]) for e in logins)
users_ip = by_ip((str(e.get("username", "")), e["src_ip"]) for e in logins)
tun = [e for e in events if e.get("eventid") == "cowrie.direct-tcpip.request"]
tun_s = Counter(tunnel_dst(e) for e in tun)
tun_ip = by_ip((tunnel_dst(e), e["src_ip"]) for e in tun)
hours = Counter(e["timestamp"][:13] for e in connects)
first, last = hhmm(events[0]["timestamp"]), hhmm(events[-1]["timestamp"])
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
.row{display:grid;grid-template-columns:minmax(0,40%) 1fr 92px;gap:10px;align-items:center;margin:5px 0}
.lbl,.mono,td.m{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap} h1.mono{font-size:24px}
.bar{background:var(--grid);border-radius:3px;height:10px} .bar i{display:block;height:100%;background:var(--acc);border-radius:3px}
.num{text-align:right;font-variant-numeric:tabular-nums} .num small{display:block;font-size:11px;color:var(--mut)}
.note{color:var(--mut);font-size:12px;margin:-6px 0 10px} .empty{color:var(--mut)}
.tl rect{fill:var(--acc)} .tl text{fill:var(--mut);font-size:11px}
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

def bars(counter, n=10, maxlen=40, unit="", sub=None, sub_unit="", link=None):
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
        rows.append(f'<div class="row"><span class="lbl" title="{clean(label, 200)}">{text}</span>'
                    f'<span class="bar"><i style="width:{w}%"></i></span><span class="num">{v:,}{plural(unit, v)}'
                    + (f'<small>{sub[label]:,}{plural(sub_unit, sub[label])}</small>' if sub is not None else "")
                    + '</span></div>')
    return "\n".join(rows)

def timeline():
    if not hours:
        return '<p class="empty">No data yet</p>'
    a = datetime.strptime(min(hours), "%Y-%m-%dT%H")
    b = datetime.strptime(max(hours), "%Y-%m-%dT%H")
    keys = []
    while a <= b:
        keys.append(a.strftime("%Y-%m-%dT%H")); a += timedelta(hours=1)
    top = max(hours.values())
    W, H, pad = 900, 180, 24
    bw = (W - pad) / len(keys)
    out = [f'<svg viewBox="0 0 {W} {H + 30}" class="tl" role="img" aria-label="Connections per hour">']
    for i, k in enumerate(keys):
        h = (H - 10) * hours.get(k, 0) / top
        x = pad + i * bw
        out.append(f'<rect x="{x + 1:.1f}" y="{H - h:.1f}" width="{max(bw - 2, 1):.1f}" height="{h:.1f}">'
                   f'<title>{k}:00 UTC — {hours.get(k, 0)} connections</title></rect>')
        if len(keys) <= 24 or i % max(1, len(keys) // 12) == 0:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H + 16}" text-anchor="middle">{k[11:13]}h</text>')
    out.append(f'<text x="0" y="12">{top}</text><text x="0" y="{H}">0</text></svg>')
    return "\n".join(out)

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

    ident = (f'<table><tr><th>Protocols</th><td>{tags(prot)}</td></tr>'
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
    head = (f'<header><p><a href="../{html.escape(os.path.basename(OUT))}">← Dashboard</a> · <a href="index.html">All IPs</a></p>'
            f'<h1 class="mono">{safe_ip}</h1><p>First seen {hhmm(evs[0]["timestamp"])} · last seen {hhmm(evs[-1]["timestamp"])} UTC · '
            f'look up: {lookups}</p></header>')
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
    f'<tr><td class="m"><a href="{slug}.html">{html.escape(ip)}</a></td><td class="n">{n:,}</td><td class="n">{lg:,}</td>'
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

NOTE_TRIES = '<p class="note">Ranked by total tries; small number = how many different IPs tried it.</p>'
NOTE = '<p class="note">Ranked by how many different IPs did it; small number = total.</p>'
link_ip = ip_href("ip/")
stats = stat_row([("Unique IPs", len(ips)), ("Sessions", len(seen)), ("Login attempts", len(logins)),
                  ("Successful logins", len(success)), ("Tunnel requests", len(tun)), ("Commands typed", sum(cmds.values()))])
head = (f'<header><h1>Honeypot dashboard</h1><p>Data {first} → {last} UTC · generated {gen} · '
        f'<a href="ip/index.html">Browse all {len(ips):,} IPs →</a></p></header>')
body = (stats + "<main>"
        + card("Connections per hour (UTC)", timeline(), wide=True)
        + card("Top source IPs (all events)", bars(ips, link=link_ip))
        + card("Top IPs by login attempts", bars(login_ips, link=link_ip))
        + card("Top usernames", NOTE_TRIES + bars(users, unit=" tries", sub=users_ip, sub_unit=" IPs"))
        + card("Top passwords", NOTE_TRIES + bars(pwds, unit=" tries", sub=pwds_ip, sub_unit=" IPs"))
        + card("Top username/password pairs (tries)", bars(pairs))
        + card("Port-forward / proxy destinations", NOTE + bars(tun_ip, maxlen=40, unit=" IPs", sub=tun_s, sub_unit=" requests"))
        + card("Protocols", NOTE + bars(protos, unit=" IPs", sub=protos_s, sub_unit=" sessions"))
        + card("SSH client versions", NOTE + bars(clients, maxlen=50, unit=" IPs", sub=clients_s, sub_unit=" sessions"))
        + card("SSH client fingerprints (hassh)", NOTE + bars(hassh, maxlen=34, unit=" IPs", sub=hassh_s, sub_unit=" sessions"))
        + card("Commands typed by attackers (links defanged)", bars(cmds, n=15, maxlen=90), wide=True)
        + "</main>")
write(OUT, page("Honeypot dashboard", head, body, refresh=True))
print(f"Wrote {OUT} + {len(summary_rows)} IP pages in {IP_DIR}: {len(events):,} events from {len(ips)} IPs")