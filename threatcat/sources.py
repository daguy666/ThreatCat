"""threatcat sources.

To add one: write a function (kind, value, ips, key) -> result(...) and register it in SOURCES.
kind is 'ip', 'domain', 'url', 'email', 'phone', 'hash' or 'actor'. The page renders any result, so nothing else needs changing.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import sys
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

import ti_otx  # noqa: E402  (also loads OTX_API_KEY from .env)
from ti_common import TIError, age_days, clean, defang_indicator, defang_text, http_get_json  # noqa: E402

import actors  # noqa: E402
import usage  # noqa: E402
import vt_quota  # noqa: E402


def api_key(name: str) -> str:
    """A key from the environment, else from the project's .env file."""
    value = os.environ.get(name, "").strip()
    if value:
        return value
    try:
        lines = (ROOT / ".env").read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return ""
    for line in lines:
        left, sep, right = line.partition("=")
        if sep and left.strip() == name:
            return right.strip().strip("'\"")
    return ""


def result(*, flag=None, facts=(), chips=(), items=(), note="", clean_bill=False) -> dict[str, Any]:
    """flag = (level, title, detail) with level 'bad', 'good' or 'warn'."""
    return {
        "flag": dict(zip(("level", "title", "detail"), flag)) if flag else None,
        "facts": [[k, v] for k, v in facts if v not in (None, "", [])],
        "chips": [{"label": label, "items": [str(i) for i in values]} for label, values in chips if values],
        "items": list(items),
        "note": note,
        "clean": clean_bill and not flag,
    }


def item(text: str, sub: str = "", url: str = "") -> dict[str, str]:
    return {"text": text, "sub": sub, "url": url if url.startswith("https://") else ""}


def get(url: str, **kwargs: Any) -> Any:
    return http_get_json(url, timeout=20, retries=1, **kwargs)


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def day(value: Any) -> str:
    return str(value or "")[:10]


def _common(values, limit: int) -> list[str]:
    """The most repeated short names, ignoring case. Hashes and pasted notes in the fields are skipped."""
    counts: dict[str, list[Any]] = {}
    for value in values:
        for part in re.split(r"[,;|]", str(value or "")):
            text = clean(part, 60)
            if not 1 < len(text) <= 28 or ":" in text or re.search(r"[0-9a-fA-F]{16}", text):
                continue
            counts.setdefault(text.lower(), [0, defang_text(text, 60)])[0] += 1
    return [text for _, text in sorted(counts.values(), key=lambda c: -c[0])[:limit]]


def blurb(pulses: list[dict[str, Any]], total: int) -> str:
    """A few short lines summing up OTX reports, built only from what the reports say."""
    if not pulses:
        return ""
    n = len(pulses)
    first = plural(total, "report") + (f" (newest {n} read)" if total > n else "")
    ages = [a for a in (age_days(p.get("modified")) for p in pulses) if a is not None]
    if ages:
        days = int(min(ages))
        ago = ("today" if days < 1 else plural(days, "day") + " ago" if days < 60 else
               plural(days // 30, "month") + " ago" if days < 730 else plural(days // 365, "year") + " ago")
        first += f", last updated {ago}" + (" (old news)" if days > 365 else "")
    lines = [first + "."]

    def add(label: str, field: str, limit: int) -> bool:
        values = (p.get(field) for p in pulses)
        found = _common((v for x in values for v in (x if isinstance(x, list) else [x])), limit)
        if found:
            lines.append(f"{label}: {', '.join(found)}")
        return bool(found)

    named = [add("Attributed to", "adversary", 3), add("Malware", "malware_families", 3)]
    themed = add("Themes", "tags", 4)
    add("Targeted industries", "industries", 3)
    add("Targeted countries", "targeted_countries", 3)
    if not any(named) and not themed:  # nothing structured, so fall back on what the reports are called
        titles = [defang_text(p.get("name"), 60) for p in pulses]
        lines.append("Report titles: " + "; ".join(list(dict.fromkeys(t for t in titles if t))[:3]))
    if not any(named):
        lines.append("No report names an actor or malware family.")
    bulk = sum((p.get("indicator_count") or 0) > 1000 for p in pulses)
    if bulk * 2 >= n:
        lines.append(f"Caution: {bulk} of {n} are bulk lists of over 1,000 indicators, so this is weak evidence.")
    return "\n".join(lines)


# indicator types in an OTX report that ThreatCat can look up
PULSE_TYPES = {"ipv4", "ipv6", "domain", "hostname", "url", "uri", "email",
               "filehash-md5", "filehash-sha1", "filehash-sha256"}


def otx_pulse(pulse_id: str, limit: int = 10) -> dict[str, Any]:
    """The indicators in one OTX report, defanged. A long report is sampled across its types."""
    info = ti_otx.get_pulse(pulse_id, max_indicators=1)["pulse"]  # also checks the ID
    # old reports' indicators are often marked inactive, and OTX leaves those out unless asked
    rows = ti_otx._get(f"/pulses/{info['id']}/indicators",
                       {"limit": 200, "page": 1, "include_inactive": 1}).get("results") or []
    rows.sort(key=lambda r: not r.get("is_active", 1))  # active ones first
    by_type: dict[str, dict[str, bool]] = {}
    for row in rows:
        kind, value = str(row.get("type", "")), str(row.get("indicator", "")).strip()
        if kind.lower() in PULSE_TYPES and value:
            by_type.setdefault(kind, {}).setdefault(defang_indicator(value, kind), not row.get("is_active", 1))
    queues, picked = [list(v.items()) for v in by_type.values()], []
    while len(picked) < limit and any(queues):
        picked += [q.pop(0) for q in queues if q][:limit - len(picked)]
    total = max(len(rows), info.get("indicator_count") or 0)
    return {"name": info.get("name") or "Untitled report", "url": info.get("url"), "total": total,
            "indicators": [value for value, _ in picked], "inactive": sum(old for _, old in picked)}


# ------------------------------------------------------------------- sources
def otx(kind, value, ips, key):
    d = ti_otx.lookup_indicator({"domain": "domain", "hash": "file"}.get(kind, "ipv4"), value)
    count = d.get("pulse_count") or 0
    known_good = [clean(v.get("message") or v.get("name"), 200)
                  for v in d.get("validation") or [] if isinstance(v, dict)]
    flag = None
    if known_good:
        flag = ("good", "Listed as known good", "OTX marks this as benign, so its reports may be false positives.")
    elif count:
        flag = ("bad", f"Named in {plural(count, 'OTX threat report')}",
                "Read the reports to judge relevance. Being listed does not prove it is malicious.")
    pulses = d.get("recent_pulses") or []
    out = result(
        flag=flag,
        clean_bill=not count,
        facts=[("Reports", str(count)), ("Known good", ", ".join(known_good)),
               ("Country", d.get("country")), ("Network", d.get("asn"))],
        items=[item(p.get("name") or "Untitled",
                    " · ".join(x for x in [day(p.get("modified")), p.get("adversary"),
                                           *(p.get("malware_families") or [])] if x),
                    p.get("url") or "")
               for p in pulses],
    )
    out["tldr"] = blurb(pulses, count)
    out["links"] = {
        "actors": [p["adversary"] for p in pulses if p.get("adversary")],
        "malware": [m for p in pulses for m in p.get("malware_families") or []],
        # only reports that name an actor or malware say anything about a campaign
        "reports": [(p["name"], p["url"], day(p.get("modified"))) for p in pulses
                    if p.get("url") and p.get("name") and (p.get("adversary") or p.get("malware_families"))],
    }
    return out


# the order an intrusion usually moves through
TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "stealth", "defense-evasion", "defense-impairment", "credential-access",
           "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]


def chain_of(techniques: list[list[Any]]) -> list[dict[str, Any]]:
    """[id, name, tactics] rows grouped into stages, in attack order."""
    stages: dict[str, list[str]] = {}
    for tid, name, tactics in techniques:
        for tactic in tactics or ["other"]:
            stages.setdefault(tactic, []).append(f"{tid} {name}".strip())
    order = sorted(stages, key=lambda t: TACTICS.index(t) if t in TACTICS else len(TACTICS))
    return [{"stage": t.replace("-", " ").capitalize(), "steps": stages[t]} for t in order]


def mitre_attack(kind, value, ips, key):
    g = actors.find(value)
    if not g:
        return result(note="MITRE ATT&CK has no group by this name. Check the spelling or try another alias. "
                           "That does not mean the actor is not real.")
    out = result(
        facts=[("Name", g["name"]), ("ATT&CK ID", g["id"]), ("Profile updated", g["modified"]),
               ("Techniques", str(len(g["techniques"]))), ("Malware and tools", str(len(g["software"]))),
               ("About", g["description"])],
        chips=[("Also known as", g["aliases"]), ("Malware and tools used", g["software"])],
    )
    out["chain"] = chain_of(g["techniques"])
    out["report"] = f"https://attack.mitre.org/groups/{g['id']}/"
    return out


def otx_actor(kind, value, ips, key):
    d = ti_otx.search_pulses(value, limit=25)
    pulses = [p for p in d["pulses"] if p["mentions_query"]]
    found: dict[str, dict[str, None]] = {}
    for p in pulses[:3]:
        try:
            rows = ti_otx.get_pulse_indicators_raw(p["id"], limit=100)
        except TIError:
            continue
        for row in rows:
            kind_name, raw = clean(row.get("type"), 30), str(row.get("indicator", ""))
            if raw:
                found.setdefault(kind_name, {})[defang_indicator(clean(raw, 200), kind_name)] = None
    out = result(
        chips=[(f"Indicators: {k} ({len(v)} found)", list(v)[:10])
               for k, v in sorted(found.items(), key=lambda kv: -len(kv[1]))],
        facts=[("Search matches", str(d.get("total_matches") or 0)), ("Listed below", str(len(pulses[:10])))],
        items=[item(p["name"] or "Untitled",
                    " · ".join(x for x in [day(p["modified"]), p["author"], *p["malware_families"][:3]] if x),
                    p["url"] or "")
               for p in pulses[:10]],
        note="" if pulses else "No recent OTX report names this actor in its own text.",
    )
    out["tldr"] = blurb(pulses[:10], len(pulses))
    return out


MAX_CVES = 100  # details fetched per host; each is one request


def _cve(cve: str) -> dict[str, Any]:
    """Score and one-sentence summary from Shodan's free CVE database (no key)."""
    out = {"id": cve, "score": None, "severity": "unknown", "summary": "",
           "url": f"https://nvd.nist.gov/vuln/detail/{cve}"}
    try:
        d = get(f"https://cvedb.shodan.io/cve/{cve}", ttl=86400)
    except TIError:
        return out
    text = clean(d.get("summary"), 600)
    first = re.split(r"(?<=[.!?])\s+(?=[A-Z])", text, maxsplit=1)[0]
    out["summary"] = first if len(first) <= 160 else first[:157].rsplit(" ", 1)[0] + "…"
    try:
        score = float(d.get("cvss_v3") or d.get("cvss") or d.get("cvss_v2"))
    except (TypeError, ValueError):
        return out
    out["score"] = score
    out["severity"] = ("critical" if score >= 9 else "high" if score >= 7 else
                       "medium" if score >= 4 else "low")
    return out


def cve_details(ids: Any) -> list[dict[str, Any]]:
    """Worst first. Only well-formed IDs are looked up."""
    good = sorted({i for i in ids or [] if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(i))}, reverse=True)[:MAX_CVES]
    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(_cve, good))
    return sorted(rows, key=lambda r: -1 if r["score"] is None else r["score"], reverse=True)


def internetdb(kind, value, ips, key):
    if not ips:
        return result(note="No public address to check.")
    facts, ports, cves = [], [], []
    for ip in ips[:3]:
        try:
            d = get(f"https://internetdb.shodan.io/{ip}")
        except TIError as exc:
            if "404" not in str(exc):
                raise
            continue
        facts.append((ip, ", ".join(d.get("hostnames") or []) or "(no hostnames)"))
        ports.append((f"Open ports on {ip}", d.get("ports")))
        cves += d.get("vulns") or []
    cves = sorted(set(cves))
    flag = None
    if cves:
        flag = ("warn", f"Exposed host with {plural(len(cves), 'possible CVE')}",
                "Shodan infers these from software versions; they are not confirmed.")
    note = "" if facts else "No data for these addresses."
    if len(cves) > MAX_CVES:
        note = f"Showing details for {MAX_CVES} of {len(cves)} CVEs, newest first. Open the raw data for the rest."
    out = result(flag=flag, facts=facts, chips=ports, note=note)
    out["cves"] = cve_details(cves)
    return out


def shodan(kind, value, ips, key):
    if not ips:
        return result(note="No public address to check.")
    # Not cached: this key travels in the query string and must never reach the
    # cache or an error message.
    try:
        r = httpx.get(f"https://api.shodan.io/shodan/host/{ips[0]}", params={"key": key}, timeout=20)
    except httpx.HTTPError as exc:
        raise TIError(f"could not reach Shodan ({type(exc).__name__})") from None
    if r.status_code == 404:
        return result(note="Shodan has no record of this address.")
    if r.status_code != 200:
        raise TIError(f"Shodan returned HTTP {r.status_code}")
    d = r.json()
    out = result(
        facts=[("Address", ips[0]), ("Organisation", clean(d.get("org"), 100)),
               ("OS", clean(d.get("os"), 60)), ("Last seen", day(d.get("last_update")))],
        items=[item(" ".join(clean(x, 60) for x in [f"{s.get('port')}/{s.get('transport')}",
                                                    s.get("product"), s.get("version")] if x))
               for s in (d.get("data") or [])[:40]],
    )
    out["cves"] = cve_details(d.get("vulns"))
    return out


def urlscan(kind, value, ips, key):
    field = "domain" if kind == "domain" else "ip"
    d = get("https://urlscan.io/api/v1/search/", params={"q": f'{field}:"{value}"', "size": 8},
            headers={"API-Key": key} if key else {}, ttl=3600)
    rows = d.get("results") or []
    return result(
        facts=[("Public scans", str(d.get("total", len(rows))))],
        items=[item(clean((r.get("page") or {}).get("title") or (r.get("page") or {}).get("domain") or "Scan", 100),
                    " · ".join(x for x in [day((r.get("task") or {}).get("time")),
                                           clean((r.get("page") or {}).get("domain"), 80)] if x),
                    f"https://urlscan.io/result/{r.get('_id')}/")
               for r in rows],
    )


def crtsh(kind, value, ips, key):
    if kind != "domain":
        return result(note="Only applies to domains.")
    rows = get("https://crt.sh/", params={"q": f"%.{value}", "output": "json"}, ttl=86400)
    names = sorted({clean(n, 120).lower() for row in rows for n in str(row.get("name_value", "")).split("\n")
                    if n.lower().endswith("." + value)})
    return result(facts=[("Names seen", str(len(names)))], chips=[("Subdomains (first 60)", names[:60])])


def rdap(kind, value, ips, key):
    """Registration data. rdap.org redirects to the responsible registry."""
    labels = value.split(".")
    # for domains, try the name then its parents (www.example.co.uk -> example.co.uk)
    names = [".".join(labels[i:]) for i in range(len(labels) - 1)] if kind == "domain" else [value]
    for name in names:
        try:
            d = get(f"https://rdap.org/{kind}/{name}", ttl=86400)
            break
        except TIError as exc:
            if "404" not in str(exc) or name == names[-1]:
                raise
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events") or []}
    return result(facts=[
        ("Name", clean(d.get("ldhName") or d.get("name"), 100)),
        ("Registrar", _entity(d, "registrar")),
        ("Registrant", _entity(d, "registrant")),
        ("Country", clean(d.get("country"), 10)),
        ("Registered", day(events.get("registration"))),
        ("Changed", day(events.get("last changed"))),
        ("Expires", day(events.get("expiration"))),
        ("Name servers", ", ".join(clean(n.get("ldhName"), 100).lower() for n in (d.get("nameservers") or [])[:8])),
    ])


def _entity(d: dict[str, Any], role: str) -> str:
    for e in d.get("entities") or []:
        if role in (e.get("roles") or []):
            for field in (e.get("vcardArray") or [None, []])[1]:
                if field[0] == "fn":
                    return clean(field[3], 100)
    return ""


_vt_cache: dict[str, tuple[float, Any]] = {}  # in memory only; spares quota on repeat searches


def _virustotal_get(path: str, key: str) -> Any:
    """One request per new lookup, counted against the free limits. None means not found."""
    hit = _vt_cache.get(path)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    why = usage.holding("VirusTotal")  # before spend(), so a call that is not sent does not use up quota
    if why:
        usage.record("VirusTotal", -1, reason=why)
        raise TIError(why)
    try:
        vt_quota.spend()
    except vt_quota.QuotaExceeded as exc:
        why = str(exc).split(", so not sending")[0]  # leave the file path off the dashboard
        usage.record("VirusTotal", -1, reason=f"Not sent, to stay inside the free limit: {why}.")
        raise TIError(str(exc)) from None
    # no automatic retry: a retry would be a second request against the quota
    try:
        r = httpx.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key}, timeout=20)
    except httpx.HTTPError as exc:
        raise TIError(f"could not reach VirusTotal ({type(exc).__name__})") from None
    if r.status_code == 429:
        raise TIError("VirusTotal says a quota is used up (429); wait before trying again")
    if r.status_code in (401, 403):
        raise TIError(f"VirusTotal returned {r.status_code}: check the API key")
    if r.status_code not in (200, 404):
        raise TIError(f"VirusTotal returned HTTP {r.status_code}")
    data = r.json() if r.status_code == 200 else None
    _vt_cache[path] = (time.time(), data)
    return data


def virustotal(kind, value, ips, key):
    path = {"domain": "domains", "hash": "files"}.get(kind, "ip_addresses")
    d = _virustotal_get(f"{path}/{value}", key)
    if d is None:
        return result(note="VirusTotal has no record of this.", facts=[("API use", vt_quota.usage())])
    a = (d.get("data") or {}).get("attributes") or {}
    s = a.get("last_analysis_stats") or {}
    bad, odd = s.get("malicious", 0), s.get("suspicious", 0)
    harmless, silent = s.get("harmless", 0), s.get("undetected", 0)
    total = bad + odd + harmless + silent
    flag = None
    if bad:
        flag = ("bad", f"Flagged malicious by {plural(bad, 'VirusTotal engine')}", "Check which engines and how recently.")
    elif odd:
        flag = ("warn", f"Flagged suspicious by {plural(odd, 'VirusTotal engine')}", "Treat with care.")

    if not total:
        summary = "No engine has given a result yet."
    elif not bad + odd:
        summary = f"None of {total} engines flagged this. New threats can still slip past all of them."
    else:
        share = (bad + odd) / total
        weight = ("a handful, which can be a false positive" if bad + odd <= 3
                  else "a minority, so read the names below" if share < 0.4 else "a broad agreement")
        summary = f"{bad + odd} of {total} engines flagged this: {weight}."

    hits = sorted((r.get("category") != "malicious", clean(name, 40), clean(r.get("result"), 80))
                  for name, r in (a.get("last_analysis_results") or {}).items()
                  if r.get("category") in ("malicious", "suspicious"))
    threat = a.get("popular_threat_classification") or {}
    votes = a.get("total_votes") or {}
    categories = sorted({clean(c, 40) for c in (a.get("categories") or {}).values()})
    out = result(
        flag=flag,
        clean_bill=bool(total) and not bad + odd,
        facts=[
            ("Summary", summary),
            ("Threat label", clean(threat.get("suggested_threat_label"), 100)),
            ("Threat type", ", ".join(clean(c.get("value"), 30) for c in threat.get("popular_threat_category") or [])),
            ("File name", clean(a.get("meaningful_name"), 150)),
            ("File type", clean(a.get("type_description"), 80)),
            ("Size", f"{a['size']:,} bytes" if a.get("size") is not None else ""),
            ("Network owner", clean(a.get("as_owner"), 100)),
            ("Network", clean(a.get("network"), 50)),
            ("Country", clean(a.get("country"), 10)),
            ("Registrar", clean(a.get("registrar"), 100)),
            ("Created", _when(a.get("creation_date"))),
            ("First submitted", _when(a.get("first_submission_date"))),
            ("Last submitted", _when(a.get("last_submission_date"))),
            ("Times submitted", str(a.get("times_submitted") or "")),
            ("Last analysed", _when(a.get("last_analysis_date"))),
            ("Engine results", f"{bad} malicious, {odd} suspicious, {harmless} harmless, {silent} no detection"),
            ("Community votes", f"{votes.get('harmless', 0)} harmless, {votes.get('malicious', 0)} malicious"),
            ("Reputation score", f"{a.get('reputation', 0)} (set by community votes, not by the engines)"),
            ("API use", vt_quota.usage()),
        ],
        chips=[("Categories", categories),
               ("Tags", [clean(t, 40) for t in (a.get("tags") or [])[:12]]),
               ("Also seen as", [clean(n, 80) for n in (a.get("names") or [])[:8]])],
        items=[item(f"{name}: {found or 'flagged'}") for _, name, found in hits[:10]],
        note=f"Showing 10 of {len(hits)} engines that flagged it. The full report has the rest." if len(hits) > 10 else "",
    )
    family = clean(threat.get("suggested_threat_label"), 100).partition(".")[2].split("/")[0]
    out["links"] = {"malware": [clean(n.get("value"), 60) for n in (threat.get("popular_threat_name") or [])[:3]]
                    or ([family] if family else [])}
    return out


def _when(stamp: Any) -> str:
    return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%d") if stamp else ""


def abuseipdb(kind, value, ips, key):
    if not ips or ipaddress.ip_address(ips[0]).is_loopback:
        return result(note="No public address to check.")
    d = get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ips[0], "maxAgeInDays": 90},
            headers={"Key": key}, ttl=3600).get("data") or {}
    score = d.get("abuseConfidenceScore") or 0
    flag = None
    if score >= 50:
        flag = ("bad", f"AbuseIPDB confidence {score}%", "Users have reported abuse from this address.")
    elif score:
        flag = ("warn", f"Some abuse reports ({score}%)", "AbuseIPDB users have reported this address.")
    return result(flag=flag, clean_bill=not score, facts=[("Address", ips[0]), ("Confidence", f"{score}%"),
                                    ("Reports (90 days)", str(d.get("totalReports", 0))),
                                    ("Provider", clean(d.get("isp"), 100)), ("Usage", clean(d.get("usageType"), 100))])


# Malwarebytes has no documented public API. This is the server behind its Claude
# connector, which accepted requests without a login. It could change or close.
MALWAREBYTES_URL = "https://scamguard.malwarebytes.com/claude/mcp"


async def _malwarebytes_call(tool: str, args: dict[str, str]) -> str:
    async with streamable_http_client(MALWAREBYTES_URL) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            reply = await session.call_tool(tool, args)
    if getattr(reply, "is_error", False):
        raise TIError("Malwarebytes rejected the request")
    return reply.content[0].text


def _malwarebytes(tool: str, args: dict[str, str]) -> dict[str, Any]:
    why = usage.holding("Malwarebytes")
    if why:
        usage.record("Malwarebytes", -1, reason=why)
        raise TIError(why)
    try:
        text = asyncio.run(asyncio.wait_for(_malwarebytes_call(tool, args), 25))
        # the reply is a JSON object followed by general advice text
        reply = json.JSONDecoder().raw_decode(text.lstrip())[0]
        usage.record("Malwarebytes", True)
        return reply
    except TIError as exc:
        usage.record("Malwarebytes", False, reason=f"{exc}.")
        raise
    except Exception as exc:
        usage.record("Malwarebytes", False, reason=f"No usable answer ({type(exc).__name__}).")
        raise TIError(f"could not get an answer from Malwarebytes ({type(exc).__name__})") from None


def _rated(d: dict[str, Any], what: str, safe_note: str, facts=()):
    rating = clean(d.get("verdict"), 20).lower()
    flags = {
        "malicious": ("bad", f"Malicious {what}", f"Malwarebytes rates this {what} malicious."),
        "suspicious": ("warn", f"Suspicious {what}", f"Malwarebytes rates this {what} suspicious."),
        "safe": ("good", "Rated safe", safe_note),
    }
    return result(flag=flags.get(rating), facts=[("Verdict", rating), *facts])


def malwarebytes_phone(kind, value, ips, key):
    d = _malwarebytes("reputation-check_phone", {"phone": value})
    return _rated(d, "phone number", "Caller ID can be faked, so a safe number can still be spoofed.", [
        ("Carrier", clean(d.get("carrier"), 80)), ("Line type", clean(d.get("phone_type"), 60)),
        ("Location", clean(d.get("location"), 80)), ("Region", clean(d.get("region"), 10))])


def malwarebytes_link(kind, value, ips, key):
    d = _malwarebytes("reputation-check_link", {"url": value if kind == "url" else f"https://{value}/"})
    return _rated(d, "link", "Sites can be compromised later, so stay alert.", [
        ("Details", clean(d.get("description"), 400)), ("Popularity rank", str(d.get("domain_rank") or ""))])


def malwarebytes_email(kind, value, ips, key):
    d = _malwarebytes("reputation-check_email", {"email": value})
    return _rated(d, "email address", "Sender addresses can be forged, so still check the message itself.", [
        ("Details", clean(d.get("description"), 400))])


_pd_cache: dict[str, tuple[float, Any]] = {}  # in memory only


def pulsedive(kind, value, ips, key):
    """Plain lookup only. analyze.php is never used, so nothing is scanned or probed."""
    hit = _pd_cache.get(value)
    if hit and time.time() - hit[0] < 3600:
        return hit[1]
    # Not cached on disk: the key travels in the query string. No retries.
    try:
        r = httpx.get("https://pulsedive.com/api/indicator.php",
                      params={"indicator": value, "key": key}, timeout=20)
    except httpx.HTTPError as exc:
        raise TIError(f"could not reach Pulsedive ({type(exc).__name__})") from None
    if r.status_code == 429:
        raise TIError("Pulsedive rate limit reached; wait before trying again")
    if r.status_code in (401, 403):
        raise TIError(f"Pulsedive returned {r.status_code}: check the API key")
    if r.status_code not in (200, 404):
        raise TIError(f"Pulsedive returned HTTP {r.status_code}")
    d = r.json()
    left = ", ".join(f"{r.headers[h]} this {span}" for span in ("day", "month")
                     if (h := f"X-Requests-Remaining-{span.title()}") in r.headers)
    if r.status_code == 404 or d.get("error"):
        if "not found" not in str(d.get("error", "")).lower():
            raise TIError(f"Pulsedive: {clean(d.get('error'), 150)}")
        out = result(note="Pulsedive has never catalogued this. That is not a clean result, so go by the "
                          "other sources. You can submit it on their Analyze page; choose a passive scan so "
                          "the host is not contacted." + (f" Requests left: {left}." if left else ""))
        out["report"], out["report_label"] = "https://pulsedive.com/analyze/", "Open Pulsedive's Analyze page"
    else:
        risk = clean(d.get("risk"), 20).lower()
        flag = None
        if risk in ("high", "critical"):
            flag = ("bad", f"Pulsedive rates this {risk} risk", "See the risk factors and feeds on its card.")
        elif risk == "medium":
            flag = ("warn", "Pulsedive rates this medium risk", "See the risk factors and feeds on its card.")
        names = lambda rows, field: [clean(x.get(field), 80) for x in (rows or [])[:12]]
        out = result(
            flag=flag,
            clean_bill=risk in ("none", "very low", "low"),
            facts=[("Risk", risk), ("Retired", "yes: not seen recently" if d.get("retired") else ""),
                   ("First added", day(d.get("stamp_added"))), ("Last seen", day(d.get("stamp_seen"))),
                   ("Requests left", left)],
            chips=[("Threats", names(d.get("threats"), "name")), ("Feeds", names(d.get("feeds"), "name")),
                   ("Risk factors", names(d.get("riskfactors"), "description"))],
        )
        out["links"] = {"malware": names(d.get("threats"), "name")}
        if d.get("iid"):
            out["report"] = f"https://pulsedive.com/indicator/?iid={int(d['iid'])}"
    _pd_cache[value] = (time.time(), out)
    return out


@dataclass(frozen=True)
class Source:
    title: str
    run: Callable[..., dict[str, Any]]
    key_name: str = ""
    key_required: bool = False
    threat: bool = False  # reports on maliciousness; a failure makes the verdict incomplete
    kinds: tuple[str, ...] = ("ip", "domain")


SOURCES = [
    Source("MITRE ATT&CK", mitre_attack, kinds=("actor",)),
    Source("AlienVault OTX reports", otx_actor, "OTX_API_KEY", kinds=("actor",)),
    Source("Malwarebytes", malwarebytes_phone, threat=True, kinds=("phone",)),
    Source("Malwarebytes", malwarebytes_email, threat=True, kinds=("email",)),
    Source("Malwarebytes link check", malwarebytes_link, threat=True, kinds=("url", "domain")),
    Source("AlienVault OTX", otx, "OTX_API_KEY", threat=True, kinds=("ip", "domain", "hash")),
    Source("VirusTotal", virustotal, "VIRUSTOTAL_API_KEY", key_required=True, threat=True,
           kinds=("ip", "domain", "hash")),
    Source("AbuseIPDB", abuseipdb, "ABUSEIPDB_API_KEY", key_required=True, threat=True),
    Source("Pulsedive", pulsedive, "PULSEDIVE_API_KEY", key_required=True, threat=True),
    Source("Shodan InternetDB", internetdb),
    Source("Shodan host", shodan, "SHODAN_API_KEY", key_required=True),
    Source("urlscan.io", urlscan, "URLSCAN_API_KEY"),
    Source("Certificates (crt.sh)", crtsh),
    Source("Registration (RDAP)", rdap),
]


# ------------------------------------------------------------- logos and links
def footer(run: Callable[..., Any], kind: str, value: str, ips: list[str]) -> dict[str, str]:
    """The service's icon (loaded from the service itself) and where to read more.

    Email addresses and phone numbers are never put in a link.
    """
    q = quote(value, safe=":" if kind in ("ip", "domain") else "")
    ip = ips[0] if ips else ""
    site, url, label = "", "", "Open full report"
    if run is mitre_attack:
        site, url = "attack.mitre.org", ""  # the report link comes from the lookup itself
    elif run is otx_actor:
        site = "otx.alienvault.com"
        url, label = f"https://{site}/browse/global/pulses?q={quote(value, safe='')}", "Open all OTX reports"
    elif run is otx:
        site = "otx.alienvault.com"
        url = f"https://{site}/indicator/{ {'ip': 'ip', 'domain': 'domain', 'hash': 'file'}[kind] }/{q}"
    elif run is virustotal:
        site = "www.virustotal.com"
        url = f"https://{site}/gui/{ {'ip': 'ip-address', 'domain': 'domain', 'hash': 'file'}[kind] }/{q}"
    elif run is abuseipdb:
        site = "www.abuseipdb.com"
        url = f"https://{site}/check/{ip}" if ip else ""
    elif run is pulsedive:
        site = "pulsedive.com"  # the report link comes from the lookup itself
    elif run is internetdb:
        site = "www.shodan.io"
        url, label = (f"https://internetdb.shodan.io/{ip}" if ip else ""), "Open raw data"
    elif run is shodan:
        site = "www.shodan.io"
        url = f"https://{site}/host/{ip}" if ip else ""
    elif run is urlscan:
        site = "urlscan.io"
        url, label = f"https://{site}/search/#{'domain' if kind == 'domain' else 'ip'}:{q}", "Open all scans"
    elif run is crtsh:
        site = "crt.sh"
        url, label = (f"https://{site}/?q=%25.{q}" if kind == "domain" else ""), "Open certificate list"
    elif run is rdap:
        site = "rdap.org"
        url, label = f"https://{site}/{kind}/{q}", "Open registration record"
    else:  # Malwarebytes has public checkers but no page for an individual result
        site = "www.malwarebytes.com"
        page = {malwarebytes_phone: "phone", malwarebytes_link: "link"}.get(run)
        url = f"https://{site}/scam-check/{page}" if page else ""
        label = f"Open the Malwarebytes {page} checker" if page else ""
    logo = f"https://{site}/favicon.ico"
    if site == "www.shodan.io":
        logo = "https://static.shodan.io/shodan/img/favicon.png"
    elif site == "attack.mitre.org":
        logo = f"https://{site}/theme/favicon.ico"
    elif site == "rdap.org":
        logo = ""  # a protocol, with no logo of its own
    return {"logo": logo, "url": url, "label": label}
