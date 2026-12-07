"""Network-visibility report.

Routopsy's attacks change what an attacker on the segment can *see*. This module
turns a run into a single self-contained HTML report that tells that story in
three states:

* **Accessible** -- networks the attacker could already reach before touching
  anything (the host routing table at the start of the run).
* **Reachable** -- networks that became visible by peering a weaponised router
  into the routing domain (the routes it learned). This is the reconnaissance
  payoff of the attack: everything the victim's routing process was willing to
  share with a new peer. It is only known once an attack has run -- a passive
  scan sees hellos, not the route table.
* **Post-attack** -- networks the attacker now originates or intercepts after an
  ``--inject`` / ``--redirect`` (the prefixes pulled toward the attacker).

The networks that appear in *reachable* but not *accessible* are what the attack
newly exposed -- the headline of the report.

The module is deliberately dependency-free (standard library only): the data
model and the HTML renderer are pure functions, so they can be unit-tested
without scapy, Docker, or a live capture.
"""

import datetime
import html
import ipaddress
import json


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

class Speaker:
    """One routing / FHRP speaker discovered by the scan."""

    def __init__(self, protocol, source_ip, authenticated, detail=""):
        self.protocol = protocol            # 'ospf', 'bgp', ...
        self.source_ip = source_ip
        self.authenticated = authenticated  # True = crypto auth seen (not directly attackable)
        self.detail = detail                # free-text, e.g. "AS 65000, router-id 10.0.0.1"


class VisibilityReport:
    """Everything one run exposes, ready to render to HTML."""

    def __init__(self, interface=None, protocols=None, target=None):
        self.interface = interface
        self.protocols = list(protocols) if protocols else []
        self.target = target
        self.generated = datetime.datetime.now()
        self.speakers = []
        self.accessible = []     # list[str] CIDR
        self.reachable = []      # list[str] CIDR
        self.post_attack = []    # list[str] CIDR
        self.intercept_mode = None   # 'inject' | 'redirect' | 'inject-local' | 'redirect-local'

    # -- population -------------------------------------------------------- #

    def add_speaker(self, protocol, source_ip, authenticated, detail=""):
        self.speakers.append(Speaker(protocol, source_ip, authenticated, detail))

    def set_accessible(self, networks):
        self.accessible = normalise_networks(networks)

    def set_reachable(self, networks):
        self.reachable = normalise_networks(networks)

    def set_post_attack(self, networks):
        self.post_attack = normalise_networks(networks)

    # -- derived ----------------------------------------------------------- #

    def newly_exposed(self):
        """Networks reachable only *after* peering in -- the attack's payoff."""
        before = set(self.accessible)
        return [n for n in self.reachable if n not in before]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def normalise_networks(networks):
    """Clean, de-duplicate and sort a list of CIDR strings.

    Drops blanks and ``None`` placeholders, rewrites the kernel's ``None/0``
    default-route marker to ``0.0.0.0/0``, and sorts numerically by address so
    the report reads predictably. Unparseable entries are kept (sorted last) so
    nothing is silently lost.
    """
    cleaned = set()
    for n in networks or []:
        if not n:
            continue
        n = str(n).strip()
        if not n or n.lower().startswith("none"):
            if n.lower() == "none/0":
                cleaned.add("0.0.0.0/0")
            continue
        cleaned.add(n)

    def sort_key(cidr):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            return (0, int(net.network_address), net.prefixlen)
        except ValueError:
            return (1, 0, 0)

    return sorted(cleaned, key=sort_key)


def parse_frr_routes(show_ip_route_json):
    """Extract the prefixes from FRR's ``show ip route json`` output.

    The JSON is an object keyed by prefix (``"10.0.0.0/24": [...]``). Accepts
    either a decoded dict or the raw JSON string; returns a list of CIDRs.
    Connected/local routes are included -- they are reachable too.
    """
    data = show_ip_route_json
    if isinstance(data, str):
        # vtysh often prints a warning line (e.g. about a missing vtysh.conf)
        # before the JSON, so parse from the first '{' rather than the start.
        brace = data.find("{")
        if brace < 0:
            return []
        try:
            data = json.loads(data[brace:])
        except (ValueError, TypeError):
            return []
    if not isinstance(data, dict):
        return []
    return list(data.keys())


# --------------------------------------------------------------------------- #
# HTML rendering
# --------------------------------------------------------------------------- #

_CSS = """
:root{--bg:#0f1419;--panel:#1a222c;--line:#2b3744;--fg:#e6edf3;--mut:#8b98a5;
--accent:#4da3ff;--new:#ffb454;--danger:#ff6b6b;--ok:#6bcB77;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:22px;margin:0 0 4px} h2{font-size:15px;margin:0 0 12px;color:var(--mut);
text-transform:uppercase;letter-spacing:.06em}
.sub{color:var(--mut);margin:0 0 24px;font-size:13px}
.meta{display:flex;flex-wrap:wrap;gap:8px 24px;margin:0 0 28px;color:var(--mut);font-size:13px}
.meta b{color:var(--fg);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:0 0 28px}
@media(max-width:760px){.cards{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px}
.card .n{font-size:30px;font-weight:700} .card .l{color:var(--mut);font-size:12px;
text-transform:uppercase;letter-spacing:.05em}
.card.flow{position:relative}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:18px;margin:0 0 20px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
td.net{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
tr:last-child td{border-bottom:0}
.tag{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600}
.tag.new{background:rgba(255,180,84,.15);color:var(--new)}
.tag.auth{background:rgba(255,107,107,.15);color:var(--danger)}
.tag.open{background:rgba(107,203,119,.15);color:var(--ok)}
.flowrap{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
@media(max-width:760px){.flowrap{grid-template-columns:1fr}}
.col h3{margin:0 0 8px;font-size:13px} .col .cnt{color:var(--mut);font-weight:400}
.netlist{list-style:none;margin:0;padding:0;font-family:ui-monospace,Menlo,monospace;font-size:13px}
.netlist li{padding:5px 8px;border-bottom:1px solid var(--line);display:flex;
justify-content:space-between;gap:8px}
.netlist li:last-child{border-bottom:0}
.netlist li.new{background:rgba(255,180,84,.08)}
.empty{color:var(--mut);font-style:italic;font-size:13px;padding:6px 8px}
.foot{color:var(--mut);font-size:12px;margin-top:32px;border-top:1px solid var(--line);padding-top:16px}
.warn{background:rgba(255,107,107,.1);border:1px solid rgba(255,107,107,.3);
color:#ffd0d0;border-radius:8px;padding:10px 14px;margin:0 0 24px;font-size:13px}
"""


def _esc(x):
    return html.escape(str(x)) if x is not None else ""


def _net_list(networks, newly=()):
    newly = set(newly)
    if not networks:
        return '<div class="empty">None.</div>'
    out = ['<ul class="netlist">']
    for n in networks:
        cls = ' class="new"' if n in newly else ""
        tag = '<span class="tag new">new</span>' if n in newly else ""
        out.append("<li{}><span>{}</span>{}</li>".format(cls, _esc(n), tag))
    out.append("</ul>")
    return "".join(out)


def render_html(report):
    """Render a :class:`VisibilityReport` to a self-contained HTML string."""
    r = report
    newly = report.newly_exposed()

    speakers_rows = []
    for s in r.speakers:
        badge = ('<span class="tag auth">authenticated</span>' if s.authenticated
                 else '<span class="tag open">unauthenticated</span>')
        speakers_rows.append(
            "<tr><td>{}</td><td class=net>{}</td><td>{}</td><td>{}</td></tr>".format(
                _esc(s.protocol.upper()), _esc(s.source_ip), badge, _esc(s.detail)))
    speakers_html = ("".join(speakers_rows) if speakers_rows else
                     '<tr><td colspan="4" class="empty">No speakers discovered.</td></tr>')

    mode = r.intercept_mode
    post_title = "Post-attack ({})".format(_esc(mode)) if mode else "Post-attack"

    meta = []
    if r.interface:
        meta.append("<span>Interface <b>{}</b></span>".format(_esc(r.interface)))
    if r.protocols:
        meta.append("<span>Protocols <b>{}</b></span>".format(_esc(", ".join(r.protocols))))
    if r.target:
        meta.append("<span>Target <b>{}</b></span>".format(_esc(r.target)))
    meta.append("<span>Generated <b>{}</b></span>".format(
        _esc(r.generated.strftime("%Y-%m-%d %H:%M:%S"))))

    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Routopsy visibility report</title><style>{css}</style></head>
<body><div class="wrap">
<h1>Routopsy &mdash; network visibility report</h1>
<p class="sub">What this run exposed on the segment, in three states:
accessible before the attack, reachable after peering in, and what is pulled
toward the attacker post-attack.</p>
<div class="meta">{meta}</div>
<div class="cards">
  <div class="card"><div class="n">{n_acc}</div><div class="l">Accessible</div></div>
  <div class="card"><div class="n">{n_reach}</div><div class="l">Reachable</div></div>
  <div class="card"><div class="n" style="color:var(--new)">{n_new}</div><div class="l">Newly exposed</div></div>
</div>
<div class="panel">
  <h2>Discovered speakers</h2>
  <table><thead><tr><th>Protocol</th><th>Source</th><th>Auth</th><th>Detail</th></tr></thead>
  <tbody>{speakers}</tbody></table>
</div>
<div class="panel">
  <h2>Network visibility</h2>
  <div class="flowrap">
    <div class="col"><h3>Accessible <span class="cnt">({n_acc})</span></h3>{acc}</div>
    <div class="col"><h3>Reachable <span class="cnt">({n_reach})</span></h3>{reach}</div>
    <div class="col"><h3>{post_title} <span class="cnt">({n_post})</span></h3>{post}</div>
  </div>
</div>
<p class="foot">Generated by Routopsy. Networks shown are derived from the host
routing table, the weaponised router's learned routes, and the prefixes you
injected. Only test networks you are authorised to.</p>
</div></body></html>""".format(
        css=_CSS,
        meta="".join(meta),
        n_acc=len(r.accessible), n_reach=len(r.reachable), n_new=len(newly),
        n_post=len(r.post_attack),
        speakers=speakers_html,
        acc=_net_list(r.accessible),
        reach=_net_list(r.reachable, newly),
        post=_net_list(r.post_attack),
        post_title=post_title)


def write_report(report, path):
    """Render ``report`` and write the HTML to ``path``."""
    with open(path, "w") as fh:
        fh.write(render_html(report))
    return path
