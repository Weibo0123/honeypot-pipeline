#!/usr/bin/env python3
"""Cowrie honeypot -> one self-contained HTML dashboard (works offline).
Usage: python3 dashboard.py [LOG_DIR] [OUTPUT_HTML]
Every attacker-controlled string is HTML-escaped (usernames, passwords, commands...)."""
import glob, json, sys, html
from collections import Counter, defaultdict
from datetime import datetime, timezone

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/srv/cowrie/var/log/cowrie"
OUT = sys.argv[2] if len(sys.argv) > 2 else "dashboard.html"

def clean(s, n=60):
    """Make an attacker string safe to show: printable only, short, HTML-escaped."""
    s = str(s)
    s = "".join(c if c.isprintable() else "?" for c in s)
    if len(s) > n:
        s = s[:n - 1] + "…"
    return html.escape(s)

def is_junk(s):
    s = str(s)
    return (not s.isascii()) or ("\\x" in s) or not s.isprintable()

def by_ip(pairs_iter):
    """Count how many DIFFERENT IPs produced each value (so one noisy IP counts once)."""
    sets = defaultdict(set)
    for value, ip in pairs_iter:
        sets[value].add(ip)
    return Counter({v: len(s) for v, s in sets.items()})

events = []
for path in sorted(glob.glob(f"{LOG_DIR}/cowrie.json*")):
    with open(path, errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("src_ip"):
                events.append(e)

if not events:
    sys.exit(f"No Cowrie events found in {LOG_DIR}")

ips = Counter(e["src_ip"] for e in events)
logins = [e for e in events if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")]
success = [e for e in logins if e["eventid"] == "cowrie.login.success"]
users = Counter(str(e.get("username", "")) for e in logins)
pwds = Counter(str(e.get("password", "")) for e in logins)
pairs = Counter(f'{e.get("username","")}/{e.get("password","")}' for e in logins)
login_ips = Counter(e["src_ip"] for e in logins)
cmds = Counter(str(e.get("input", "")) for e in events if e.get("eventid") == "cowrie.command.input")
ver = lambda e: "(binary junk)" if is_junk(e["version"]) else e["version"]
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
hours = Counter()
for e in events:
    if e.get("eventid") == "cowrie.session.connect":
        hours[e["timestamp"][:13]] += 1

ts = sorted(e["timestamp"] for e in events if e.get("timestamp"))
first, last = ts[0][:16].replace("T", " "), ts[-1][:16].replace("T", " ")

plural = lambda u, n: u[:-1] if (n == 1 and u.endswith('s')) else u

def bars(counter, n=10, maxlen=40, unit="", sub=None, sub_unit=""):
    items = counter.most_common(n)
    if not items:
        return '<p class="empty">No data yet</p>'
    top = items[0][1]
    rows = []
    for label, v in items:
        w = max(2, round(100 * v / top))
        rows.append(f'<div class="row"><span class="lbl" title="{clean(label, 200)}">{clean(label, maxlen) or "(empty)"}</span>'
                    f'<span class="bar"><i style="width:{w}%"></i></span><span class="num">{v:,}{plural(unit, v)}'
                    + (f'<small>{sub[label]:,}{plural(sub_unit, sub[label])}</small>' if sub is not None else "") + '</span></div>')
    return "\n".join(rows)

def timeline():
    if not hours:
        return '<p class="empty">No data yet</p>'
    from datetime import timedelta
    a = datetime.strptime(min(hours), "%Y-%m-%dT%H")
    b = datetime.strptime(max(hours), "%Y-%m-%dT%H")
    keys = []
    while a <= b:  # include empty hours so gaps show up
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

NOTE_TRIES = '<p class="note">Ranked by total tries; small number = how many different IPs tried it.</p>'
NOTE = '<p class="note">Ranked by how many different IPs did it; small number = total.</p>'
card = lambda t, body: f'<section class="card"><h2>{t}</h2>{body}</section>'
stats = [("Unique IPs", len(ips)), ("Sessions", len(seen)), ("Login attempts", len(logins)),
         ("Successful logins", len(success)), ("Commands typed", sum(cmds.values()))]
stat_html = "".join(f'<div class="stat"><b>{v:,}</b><span>{k}</span></div>' for k, v in stats)
gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Honeypot dashboard</title><style>
:root{{--bg:#0f1218;--card:#171c25;--fg:#e6e9ef;--mut:#8a93a6;--acc:#4fb3a9;--grid:#262d3a}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}}
header{{padding:24px 28px 8px}} h1{{margin:0;font-size:22px}} header p{{margin:4px 0 0;color:var(--mut)}}
.stats{{display:flex;flex-wrap:wrap;gap:12px;padding:12px 28px}}
.stat{{background:var(--card);border-radius:10px;padding:12px 18px;min-width:150px}}
.stat b{{display:block;font-size:26px;font-variant-numeric:tabular-nums}} .stat span{{color:var(--mut);font-size:12px}}
main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px;padding:12px 28px 32px}}
.card{{background:var(--card);border-radius:10px;padding:16px 18px}} .card.wide{{grid-column:1/-1}}
h2{{margin:0 0 12px;font-size:14px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}}
.row{{display:grid;grid-template-columns:minmax(0,40%) 1fr 92px;gap:10px;align-items:center;margin:5px 0}}
.lbl{{font-family:ui-monospace,Menlo,monospace;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.bar{{background:var(--grid);border-radius:3px;height:10px}} .bar i{{display:block;height:100%;background:var(--acc);border-radius:3px}}
.num{{text-align:right;font-variant-numeric:tabular-nums;color:var(--fg)}} .num small{{display:block;font-size:11px;color:var(--mut)}}
.note{{color:var(--mut);font-size:12px;margin:-6px 0 10px}}
.tl rect{{fill:var(--acc)}} .tl text{{fill:var(--mut);font-size:11px}} .empty{{color:var(--mut)}}
</style></head><body>
<header><h1>Honeypot dashboard</h1><p>Data {first} → {last} UTC · generated {gen}</p></header>
<div class="stats">{stat_html}</div>
<main>
<section class="card wide"><h2>Connections per hour (UTC)</h2>{timeline()}</section>
{card("Top source IPs (all events)", bars(ips))}
{card("Top IPs by login attempts", bars(login_ips))}
{card("Top usernames", NOTE_TRIES + bars(users, unit=" tries", sub=users_ip, sub_unit=" IPs"))}
{card("Top passwords", NOTE_TRIES + bars(pwds, unit=" tries", sub=pwds_ip, sub_unit=" IPs"))}
{card("Top username/password pairs (tries)", bars(pairs))}
{card("Protocols", NOTE + bars(protos, unit=" IPs", sub=protos_s, sub_unit=" sessions"))}
{card("SSH client versions", NOTE + bars(clients, maxlen=50, unit=" IPs", sub=clients_s, sub_unit=" sessions"))}
{card("SSH client fingerprints (hassh)", NOTE + bars(hassh, maxlen=34, unit=" IPs", sub=hassh_s, sub_unit=" sessions"))}
<section class="card wide"><h2>Commands typed by attackers</h2>{bars(cmds, n=15, maxlen=90)}</section>
</main></body></html>"""

with open(OUT, "w") as f:
    f.write(page)
print(f"Wrote {OUT}: {len(events):,} events from {len(ips)} IPs")
