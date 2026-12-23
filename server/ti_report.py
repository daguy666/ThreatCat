"""Render a self-contained HTML threat-intel dashboard + IOC exports.

Security: every string that came from a feed or from the analysis file is HTML-escaped.
The page ships a restrictive CSP (no network access) so a hostile pulse can't phone home.
Charts are plain HTML/CSS (no external libraries), light/dark aware, printable.
"""
from __future__ import annotations

import csv
import html
import io
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from ti_common import REPORT_DIR, TIError, clean

PRIORITY = {  # priority -> (label, glyph, css var)
    "P1": ("P1 · Act now", "▲", "--crit"),
    "P2": ("P2 · This week", "◆", "--serious"),
    "P3": ("P3 · This month", "●", "--warn"),
    "P4": ("P4 · Routine", "○", "--muted"),
}
RISK = {"critical": ("Critical", "▲", "--crit"), "high": ("High", "◆", "--serious"),
        "medium": ("Medium", "●", "--warn"), "low": ("Low", "○", "--good")}
AUDIENCES = [("exec", "Leadership"), ("soc", "SOC / detection"), ("it", "IT / hardening"), ("users", "Staff awareness")]
E = lambda s: html.escape(str(s if s is not None else ""), quote=True)  # noqa: E731


def _inside_reports(p: str) -> Path:
    path = Path(p).expanduser().resolve()
    root = REPORT_DIR.resolve()
    if not path.is_relative_to(root):
        raise TIError(f"path must be inside the reports directory ({root})")
    if not path.is_file():
        raise TIError(f"file not found: {path.name}")
    return path


# --------------------------------------------------------------------- components
def bars(rows: list[tuple[str, float, str]], aria: str, empty: str = "No data in this window.") -> str:
    if not rows:
        return f'<p class="muted">{E(empty)}</p>'
    top = max(v for _, v, _ in rows) or 1
    out = [f'<ol class="bars" aria-label="{E(aria)}">']
    for label, val, tip in rows:
        out.append(
            f'<li tabindex="0" data-tip="{E(tip)}"><span class="lbl">{E(label)}</span>'
            f'<span class="track"><span class="fill" style="width:{max(2.0, val / top * 100):.1f}%"></span></span>'
            f'<span class="val">{E(f"{val:,.0f}")}</span></li>')
    out.append("</ol>")
    return "".join(out)


def columns(timeline: list[dict[str, Any]]) -> str:
    if not timeline:
        return '<p class="muted">No dated pulses.</p>'
    counts = {t["month"]: t["count"] for t in timeline}
    y, m = map(int, min(counts).split("-"))
    ye, me = map(int, max(counts).split("-"))
    months = []
    while (y, m) <= (ye, me) and len(months) < 24:
        months.append(f"{y:04d}-{m:02d}")
        m += 1
        y, m = (y + 1, 1) if m == 13 else (y, m)
    top = max(counts.values()) or 1
    cols = []
    for mo in months:
        n = counts.get(mo, 0)
        lab = datetime.strptime(mo, "%Y-%m").strftime("%b %y")
        cols.append(
            f'<div class="col" tabindex="0" data-tip="{E(lab)}: {n} pulse(s) updated">'
            f'<span class="cv">{n if n else ""}</span><span class="cb"><span class="cf" style="height:{n / top * 100:.1f}%"></span></span>'
            f'<span class="cl">{E(lab)}</span></div>')
    return f'<div class="cols" role="img" aria-label="Pulses updated per month">{"".join(cols)}</div>'


def chip(kind: dict[str, tuple[str, str, str]], key: str) -> str:
    label, glyph, var = kind.get(key, (key, "•", "--muted"))
    return f'<span class="chip"><i style="color:var({var})" aria-hidden="true">{glyph}</i>{E(label)}</span>'


def tile(label: str, value: Any, sub: str = "") -> str:
    return (f'<div class="tile"><div class="tl">{E(label)}</div><div class="tv">{E(f"{value:,}" if isinstance(value, int) else value)}</div>'
            f'<div class="ts">{E(sub)}</div></div>')


def _pulse_link(p: dict[str, Any]) -> str:
    pid = str(p.get("id", ""))
    name = E(clean(p.get("name"), 160))
    if re.fullmatch(r"[0-9a-f]{24}", pid):
        return f'<a href="https://otx.alienvault.com/pulse/{pid}" rel="noopener noreferrer">{name}</a>'
    return name


# ------------------------------------------------------------------------ sections
def _actions(analysis: dict[str, Any]) -> str:
    acts = [a for a in analysis.get("actions", []) if isinstance(a, dict)]
    if not acts:
        return '<p class="muted">No actions supplied in the analysis file.</p>'
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    acts.sort(key=lambda a: order.get(a.get("priority"), 9))
    tabs = ['<div class="tabs" role="tablist"><button class="tab on" data-aud="all">All</button>']
    tabs += [f'<button class="tab" data-aud="{k}">{E(n)}</button>' for k, n in AUDIENCES]
    tabs.append("</div>")
    cards = []
    for a in acts:
        aud = a.get("audience") if a.get("audience") in dict(AUDIENCES) else "it"
        meta = []
        if a.get("effort"):
            meta.append(f"Effort: {E(a['effort'])}")
        if a.get("attack_mitigation"):
            meta.append(f"ATT&amp;CK mitigation: {E(a['attack_mitigation'])}")
        if a.get("related_techniques"):
            meta.append("Counters: " + ", ".join(E(t) for t in a["related_techniques"][:8]))
        cards.append(
            f'<article class="act" data-aud="{aud}">{chip(PRIORITY, a.get("priority", "P3"))}'
            f'<span class="aud">{E(dict(AUDIENCES)[aud])}</span>'
            f'<h4>{E(clean(a.get("title"), 160))}</h4><p>{E(clean(a.get("detail"), 900))}</p>'
            f'<p class="meta">{" · ".join(meta)}</p></article>')
    return "".join(tabs) + f'<div class="acts">{"".join(cards)}</div>'


def _cves(ds: dict[str, Any]) -> str:
    rows = []
    for c in ds.get("cves", [])[:25]:
        cid = E(c["id"])
        k = c.get("kev")
        epss = c.get("epss")
        kev_txt = "No"
        if k:
            kev_txt = "Yes" + (" · ransomware" if str(k.get("ransomware_use", "")).lower() == "known" else "")
        rows.append(
            f'<tr><td>{chip(PRIORITY, c["priority"])}</td>'
            f'<td><a href="https://nvd.nist.gov/vuln/detail/{cid}" rel="noopener noreferrer">{cid}</a></td>'
            f'<td>{E(kev_txt)}</td><td class="num">{E(f"{epss['epss']:.1%}" if epss else "n/a")}</td>'
            f'<td>{E(c["priority_reason"])}{(" — CISA: " + E(clean(k.get("required_action"), 200))) if k else ""}</td></tr>')
    if not rows:
        return '<p class="muted">No CVEs referenced by these pulses.</p>'
    return ('<div class="tw"><table><thead><tr><th>Priority</th><th>CVE</th><th>CISA KEV</th><th>EPSS</th>'
            f'<th>Why / required action</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>')


def _detections(analysis: dict[str, Any]) -> str:
    out = []
    for d in analysis.get("detections", []):
        if not isinstance(d, dict) or not d.get("query"):
            continue
        out.append(
            f'<article class="det"><div class="dh"><h4>{E(clean(d.get("name"), 120))}</h4>'
            f'<span class="aud">{E(clean(d.get("language"), 20))}</span>'
            '<button class="copy" type="button">Copy</button></div>'
            f'<p class="meta">{E(clean(d.get("description"), 300))}</p>'
            f'<pre><code>{E(str(d["query"])[:4000])}</code></pre></article>')
    return "".join(out) or '<p class="muted">No detections supplied.</p>'


def _iocs(ds: dict[str, Any], limit: int = 300) -> str:
    rows = []
    for i in ds.get("indicators", [])[:limit]:
        rows.append(
            f'<tr><td>{E(i["type"])}</td><td class="mono">{E(i["defanged"])}</td>'
            f'<td>{E(i["confidence"])}{" · stale" if i.get("stale") else ""}</td>'
            f'<td class="num">{i["pulse_count"]}</td><td>{E((i.get("created") or "")[:10])}</td></tr>')
    return ('<input id="ioc-filter" type="search" placeholder="Filter indicators…" aria-label="Filter indicators">'
            '<div class="tw tall"><table id="ioc-table"><thead><tr><th>Type</th><th>Indicator (defanged)</th><th>Confidence</th>'
            f'<th>Pulses</th><th>First seen</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
            f'<p class="muted">Showing {min(limit, len(ds.get("indicators", [])))} of {len(ds.get("indicators", []))} '
            'unique indicators. Use the CSV / blocklist exports for the full set.</p>')


def build_html(ds: dict[str, Any], an: dict[str, Any]) -> str:
    meta, stats = ds["meta"], ds["stats"]
    title = clean(an.get("title") or "Threat intelligence brief: " + ", ".join(meta["terms"]), 160)
    risk = str(an.get("risk_rating", "medium")).lower()
    risk = risk if risk in RISK else "medium"
    findings = "".join(f"<li>{E(clean(f, 400))}</li>" for f in (an.get("key_findings") or [])[:8])
    caveats = list(an.get("caveats") or [])
    if ds.get("errors"):
        caveats.append("Some sources failed during collection: " + "; ".join(clean(e, 120) for e in ds["errors"][:5]))
    caveats.append(f"{stats['indicators_excluded_benign']} indicators were dropped as likely benign or private "
                   f"(popular domains, RFC1918 IPs); {stats['indicators_stale']} remaining are older than "
                   f"{meta['max_age_days']} days. Community-sourced intel can contain false positives: validate before blocking.")

    attack = [(f"{a['id']} · {a['name']}" if a["name"] else a["id"], a["count"], f"{a['id']} {a['name']}: in {a['count']} pulse(s)")
              for a in ds["attack"][:12]]
    mal = [(n, c, f"{n}: {c} pulse(s)") for n, c in ds["malware_families"][:10]]
    ind = [(n, c, f"{n}: {c} pulse(s)") for n, c in ds["industries"][:10]]
    cty = [(n, c, f"{n}: {c} pulse(s)") for n, c in ds["countries"][:10]]
    ioc = [(t, c, f"{t}: {c:,} unique indicators") for t, c in list(ds["ioc_type_counts"].items())[:10]]

    pulses = "".join(
        f'<li>{_pulse_link(p)}<span class="muted"> · {E(clean(p.get("author"), 40))} · updated {E((p.get("modified") or "")[:10])}</span></li>'
        for p in ds["pulses"][:25])
    risk_label, risk_glyph, risk_var = RISK[risk]
    blurb = clean(an.get("awareness_blurb"), 1500)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{E(title)}</title><style>{CSS}</style></head><body>
<main>
<header>
  <p class="eyebrow">Threat intelligence brief · generated {E(meta["generated_at"][:16].replace("T", " "))} UTC</p>
  <h1>{E(title)}</h1>
  <p class="muted">Search terms: {E(", ".join(meta["terms"]))} · window: last {meta["max_age_days"]} days · sources: {E(", ".join(meta["sources"]))}</p>
  <div class="risk"><span class="chip big"><i style="color:var({risk_var})" aria-hidden="true">{risk_glyph}</i>Overall risk: {E(risk_label)}</span>
  <p>{E(clean(an.get("risk_rationale"), 500))}</p></div>
</header>

<section class="card lead"><h2>Executive summary</h2>
  <p>{E(clean(an.get("executive_summary"), 1500) or "No summary supplied.")}</p>
  {f"<h3>Key findings</h3><ul>{findings}</ul>" if findings else ""}</section>

<section class="tiles" aria-label="Key numbers">
  {tile("Pulses analysed", stats["pulses"], "OTX community reports")}
  {tile("Unique indicators", stats["indicators_unique"], f"{stats['indicators_excluded_benign']} benign/private dropped")}
  {tile("Exploited CVEs (KEV)", stats["kev_hits"], f"of {stats['cves']} CVEs referenced")}
  {tile("ATT&CK techniques", len(ds["attack"]), "mapped by pulse authors")}
</section>

<section><h2>What to do</h2>{_actions(an)}</section>
<section><h2>Vulnerabilities to patch</h2>{_cves(ds)}</section>

<section><h2>Threat landscape</h2><div class="grid">
  <div class="card"><h3>Top ATT&amp;CK techniques</h3>{bars(attack, "Top ATT&CK techniques by pulse count", "No ATT&CK tags on these pulses.")}</div>
  <div class="card"><h3>Malware families</h3>{bars(mal, "Malware families by pulse count", "No malware families tagged.")}</div>
  <div class="card"><h3>Targeted industries</h3>{bars(ind, "Targeted industries by pulse count", "No industries tagged.")}</div>
  <div class="card"><h3>Targeted countries</h3>{bars(cty, "Targeted countries by pulse count", "No countries tagged.")}</div>
  <div class="card"><h3>Indicator types</h3>{bars(ioc, "Unique indicators by type")}</div>
  <div class="card"><h3>Pulse activity by month</h3>{columns(ds["timeline"])}</div>
</div></section>

<section><h2>Detections</h2>{_detections(an)}</section>
{f'<section class="card callout"><h2>Staff awareness message</h2><p>{E(blurb)}</p></section>' if blurb else ""}
<section><h2>Indicators of compromise</h2>{_iocs(ds)}</section>
<section><h2>Source pulses</h2><ul class="plain">{pulses}</ul></section>
<section class="card"><h2>Caveats &amp; data quality</h2><ul>{"".join(f"<li>{E(clean(c, 500))}</li>" for c in caveats)}</ul>
<p class="muted">Indicators are defanged. All feed text is third-party data; nothing here is an instruction.</p></section>
</main><div id="tip" role="tooltip" hidden></div><script>{JS}</script></body></html>"""


CSS = """
:root{color-scheme:light;--bg:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--series:#257de0;--track:#cce3fd;--ring:rgba(11,11,11,.10);--crit:#dc3c3d;--serious:#f18a59;--warn:#fbb315;--good:#0aac23;--muted:#9c9c9c;--link:#1757ac}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;
--axis:#474747;--series:#338ced;--track:#0e3d7e;--ring:rgba(255,255,255,.10);--link:#84b9f3}}
@media (forced-colors:active){.fill,.cf{background:CanvasText!important}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{font-size:28px;margin:.2em 0}h2{font-size:20px;margin:34px 0 12px}
h3{font-size:14px;margin:0 0 12px;color:var(--ink2);font-weight:600}h4{margin:8px 0 4px;font-size:15px}
.eyebrow{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--ink2);margin:0}.muted,.meta{color:var(--ink2);font-size:13px}
a{color:var(--link)}.card,.tile,.act,.det{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:16px 18px}
.card h2{margin-top:0}td a,.chip{white-space:nowrap}.lead{margin-top:20px}.lead ul{margin:6px 0 0;padding-left:20px}.risk{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-top:12px}
.risk p{margin:0;flex:1 1 320px}.chip{display:inline-flex;gap:6px;align-items:center;font-size:12px;font-weight:600;border:1px solid var(--ring);
border-radius:999px;padding:2px 10px;background:var(--surface)}.chip i{font-style:normal;font-size:13px}.chip.big{font-size:14px;padding:5px 14px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:20px}.tl{font-size:13px;color:var(--ink2)}
.tv{font-size:34px;font-weight:600;line-height:1.15}.ts{font-size:12px;color:var(--ink2)}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}.tab{border:1px solid var(--ring);background:var(--surface);color:var(--ink);
border-radius:999px;padding:5px 14px;font:inherit;font-size:13px;cursor:pointer}.tab.on{background:var(--ink);color:var(--surface)}
.acts{display:grid;gap:10px}.act .aud,.det .aud{font-size:12px;color:var(--ink2);margin-left:8px}.act p{margin:4px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px}
.bars{list-style:none;margin:0;padding:0;display:grid;gap:8px}.bars li{display:grid;grid-template-columns:minmax(90px,38%) 1fr 44px;gap:10px;align-items:center;font-size:13px;border-radius:6px;outline-offset:2px}
.lbl{overflow-wrap:anywhere}.track{height:14px;background:transparent;border-left:1px solid var(--axis)}.fill{display:block;height:14px;background:var(--series);border-radius:0 4px 4px 0}
.val{text-align:right;color:var(--ink2);font-variant-numeric:tabular-nums}
.cols{display:flex;gap:6px;align-items:flex-end;height:190px;border-bottom:1px solid var(--axis)}.col{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;max-width:48px;min-width:18px;font-size:11px;color:var(--ink2)}
.cb{display:flex;align-items:flex-end;width:min(24px,100%);height:130px}.cf{display:block;width:100%;background:var(--series);border-radius:4px 4px 0 0;min-height:0}.cl{margin-top:4px;white-space:nowrap}
.tw{overflow-x:auto;border:1px solid var(--ring);border-radius:12px;background:var(--surface)}.tw.tall{max-height:420px;overflow-y:auto}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--grid);vertical-align:top}
th{position:sticky;top:0;background:var(--surface);color:var(--ink2);font-weight:600}.num{text-align:right;font-variant-numeric:tabular-nums}.mono,pre{font-family:ui-monospace,Consolas,monospace}
#ioc-filter{width:100%;max-width:360px;margin-bottom:10px;padding:8px 12px;border:1px solid var(--axis);border-radius:8px;background:var(--surface);color:var(--ink);font:inherit}
.det{margin-bottom:10px}.dh{display:flex;align-items:center;gap:6px}.dh h4{margin:0;flex:1}.copy{border:1px solid var(--axis);background:var(--surface);color:var(--ink);border-radius:8px;padding:3px 10px;font:inherit;font-size:12px;cursor:pointer}
pre{background:var(--bg);border:1px solid var(--grid);border-radius:8px;padding:10px;overflow:auto;font-size:12px;margin:8px 0 0}
.callout{border-left:4px solid var(--series)}.plain{list-style:none;padding:0;display:grid;gap:6px}
#tip{position:fixed;z-index:10;pointer-events:none;background:var(--ink);color:var(--surface);font-size:12px;padding:5px 9px;border-radius:6px;max-width:320px}
@media print{body{background:#fff}.tabs,.copy,#ioc-filter,#tip{display:none}.tw.tall{max-height:none}.act,.det,.card,.tile{break-inside:avoid}}
"""

JS = """
(function(){var tip=document.getElementById('tip');
function show(e){var t=e.target.closest('[data-tip]');if(!t){tip.hidden=true;return}tip.textContent=t.getAttribute('data-tip');tip.hidden=false;
var r=t.getBoundingClientRect(),x=(e.clientX||r.left+r.width/2)+12,y=(e.clientY||r.top)-34;
tip.style.left=Math.min(x,innerWidth-tip.offsetWidth-8)+'px';tip.style.top=Math.max(y,4)+'px'}
document.addEventListener('mousemove',show);document.addEventListener('focusin',show);document.addEventListener('focusout',function(){tip.hidden=true});
document.addEventListener('mouseleave',function(){tip.hidden=true});
document.querySelectorAll('.tab').forEach(function(b){b.addEventListener('click',function(){
document.querySelectorAll('.tab').forEach(function(x){x.classList.toggle('on',x===b)});var a=b.getAttribute('data-aud');
document.querySelectorAll('.act').forEach(function(c){c.hidden=!(a==='all'||c.getAttribute('data-aud')===a)})})});
document.querySelectorAll('.copy').forEach(function(b){b.addEventListener('click',function(){
var code=b.closest('.det').querySelector('code').textContent;
if(navigator.clipboard){navigator.clipboard.writeText(code).then(function(){b.textContent='Copied'})}})});
var f=document.getElementById('ioc-filter');if(f){f.addEventListener('input',function(){var q=f.value.toLowerCase();
document.querySelectorAll('#ioc-table tbody tr').forEach(function(r){r.hidden=q&&r.textContent.toLowerCase().indexOf(q)<0})})}})();
"""


# --------------------------------------------------------------------------- exports
def _csv_safe(v: Any) -> str:
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def write_exports(ds: dict[str, Any], base: Path) -> list[Path]:
    csv_path, txt_path = base.with_name(base.name + "-iocs.csv"), base.with_name(base.name + "-blocklist.txt")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "indicator", "defanged", "confidence", "pulse_count", "first_seen", "stale", "pulse_ids"])
    for i in ds["indicators"]:
        w.writerow([i["type"], _csv_safe(i["value"]), _csv_safe(i["defanged"]), i["confidence"], i["pulse_count"],
                    i.get("created") or "", i["stale"], " ".join(i["seen_in"])])
    csv_path.write_text(buf.getvalue(), encoding="utf-8", newline="")
    lines = ["# RAW indicators (live!). Review before importing into any blocklist. Source: OTX community pulses.",
             f"# generated {ds['meta']['generated_at']} terms={','.join(ds['meta']['terms'])}",
             "# Only medium/high-confidence, non-stale entries are listed."]
    lines += [i["value"] for i in ds["indicators"]
              if i["confidence"] in ("medium", "high") and not i["stale"] and "\n" not in i["value"]]
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return [csv_path, txt_path]


def render(dataset_path: str, analysis_path: str, output_name: str | None = None) -> dict[str, Any]:
    ds = json.loads(_inside_reports(dataset_path).read_text(encoding="utf-8"))
    try:
        an = json.loads(_inside_reports(analysis_path).read_text(encoding="utf-8"))
    except ValueError as e:
        raise TIError(f"analysis file is not valid JSON: {e}") from None
    if not isinstance(an, dict):
        raise TIError("analysis JSON must be an object")
    slug = re.sub(r"[^a-z0-9-]+", "-", (output_name or "-".join(ds["meta"]["terms"])).lower()).strip("-")[:50] or "report"
    base = REPORT_DIR / f"report-{slug}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    out = base.with_suffix(".html")
    out.write_text(build_html(ds, an), encoding="utf-8")
    exports = write_exports(ds, base)
    return {"report_html": str(out), "exports": [str(p) for p in exports],
            "stats": ds["stats"], "note": "Open the HTML in a browser. Blocklist file contains RAW (live) indicators."}
