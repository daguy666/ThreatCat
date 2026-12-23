"""Build a normalised, scored dataset for one or more search terms.

Output is a JSON file on disk (consumed by ti_report.py) plus a compact summary
that is small enough to hand back to the model.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from ti_common import CVE_RE, REPORT_DIR, UNTRUSTED_NOTICE, TIError, age_days, clean, defang_indicator, parse_ts
from ti_enrich import _kev_row, epss_scores, kev_index, prioritize
from ti_otx import get_pulse_indicators_raw, otx_key_present, search_pulses_raw, summarize_pulse

# Very common legitimate services that show up as noise in community pulses.
BENIGN_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windows.com", "windowsupdate.com",
    "live.com", "office.com", "office365.com", "azure.com", "apple.com", "icloud.com", "amazon.com",
    "amazonaws.com", "cloudflare.com", "akamai.net", "github.com", "githubusercontent.com", "mozilla.org",
    "w3.org", "wikipedia.org", "digicert.com", "verisign.com", "letsencrypt.org", "openssl.org",
    "ubuntu.com", "debian.org", "python.org", "adobe.com", "facebook.com", "twitter.com", "linkedin.com",
    "youtube.com", "yahoo.com", "bing.com", "msftncsi.com", "oracle.com",
}


def _host_of(itype: str, value: str) -> str | None:
    t = itype.lower()
    if t in ("domain", "hostname"):
        return value.lower().rstrip(".")
    if t in ("url", "uri"):
        try:
            return (urlparse(value if "://" in value else "http://" + value).hostname or "").lower() or None
        except ValueError:
            return None
    return None


def is_benign(itype: str, value: str) -> bool:
    t = itype.lower()
    if t in ("ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return True
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                    or ip.is_reserved or ip.is_unspecified)
    host = _host_of(t, value)
    if host:
        labels = host.split(".")
        return ".".join(labels[-2:]) in BENIGN_DOMAINS
    return False


def _slug(terms: list[str]) -> str:
    return re.sub(r"[^a-z0-9]+", "-", "-".join(terms).lower()).strip("-")[:50] or "intel"


def build_dataset(terms: list[str], max_age_days: int = 180, pulses_per_term: int = 10,
                  indicators_per_pulse: int = 100, max_pulses: int = 30) -> dict[str, Any]:
    terms = [clean(t, 100) for t in terms if clean(t, 100)]
    if not terms:
        raise TIError("provide at least one search term")
    if len(terms) > 8:
        raise TIError("max 8 terms per run")
    errors: list[str] = []

    # 1. collect pulses per term -------------------------------------------------
    pulses: dict[str, dict[str, Any]] = {}
    matched: dict[str, set[str]] = defaultdict(set)
    for term in terms:
        try:
            data = search_pulses_raw(term, limit=min(pulses_per_term * 3, 50))
        except TIError as e:
            errors.append(f"search '{term}': {e}")
            continue
        fresh = [p for p in data.get("results", []) if (age_days(p.get("modified")) or 0) <= max_age_days]
        fresh.sort(key=lambda p: p.get("modified") or "", reverse=True)
        for p in fresh[:pulses_per_term]:
            if p.get("id") and (p["id"] in pulses or len(pulses) < max_pulses):
                pulses[p["id"]] = p
                matched[p["id"]].add(term)
    if not pulses:
        raise TIError("no pulses found for these terms in the age window" + (f" ({'; '.join(errors)})" if errors else ""))

    # 2. indicators ---------------------------------------------------------------
    ind_map: dict[tuple[str, str], dict[str, Any]] = {}
    excluded_benign = 0
    cve_pulses: dict[str, set[str]] = defaultdict(set)
    for pid, p in pulses.items():
        for src in (p.get("name"), p.get("description"), " ".join(p.get("tags") or [])):
            for m in CVE_RE.findall(str(src or "")):
                cve_pulses[m.upper()].add(pid)
        try:
            inds = get_pulse_indicators_raw(pid, limit=indicators_per_pulse)
        except TIError as e:
            errors.append(f"indicators for pulse {pid}: {e}")
            continue
        for i in inds:
            itype, val = str(i.get("type", "")), str(i.get("indicator", "")).strip()
            if not itype or not val:
                continue
            if itype.upper() == "CVE":
                cve_pulses[val.upper()].add(pid)
                continue
            if is_benign(itype, val):
                excluded_benign += 1
                continue
            key = (itype, val.lower() if itype.lower() in ("domain", "hostname", "url", "uri") else val)
            rec = ind_map.setdefault(key, {"type": itype, "value": val, "seen_in": set(), "created": i.get("created")})
            rec["seen_in"].add(pid)
            if (i.get("created") or "") > (rec["created"] or ""):
                rec["created"] = i.get("created")

    indicators = []
    stale = 0
    for rec in ind_map.values():
        n = len(rec["seen_in"])
        a = age_days(rec["created"])
        is_stale = a is not None and a > max_age_days
        stale += is_stale
        indicators.append({
            "type": rec["type"], "value": rec["value"], "defanged": defang_indicator(rec["value"], rec["type"]),
            "seen_in": sorted(rec["seen_in"]), "pulse_count": n, "created": rec["created"], "stale": is_stale,
            "confidence": "high" if n >= 3 else "medium" if n == 2 else "low",
        })
    indicators.sort(key=lambda r: (r["pulse_count"], r["created"] or ""), reverse=True)

    # 3. aggregates ---------------------------------------------------------------
    attack: Counter[str] = Counter()
    attack_names: dict[str, str] = {}
    malware, adversaries, industries, countries, tags = (Counter() for _ in range(5))
    months: Counter[str] = Counter()
    summaries = []
    for pid, p in pulses.items():
        s = summarize_pulse(p)
        s["matched_terms"] = sorted(matched[pid])
        summaries.append(s)
        for a in s["attack_ids"]:
            if a["id"]:
                attack[a["id"]] += 1
                attack_names.setdefault(a["id"], a["name"])
        malware.update(s["malware_families"])
        if s["adversary"]:
            adversaries[s["adversary"]] += 1
        industries.update(s["industries"])
        countries.update(s["targeted_countries"])
        tags.update(t.lower() for t in s["tags"] if t)
        dt = parse_ts(p.get("modified"))
        if dt:
            months[dt.strftime("%Y-%m")] += 1
    summaries.sort(key=lambda s: s.get("modified") or "", reverse=True)

    # 4. CVE enrichment (KEV + EPSS) ---------------------------------------------
    cves: list[dict[str, Any]] = []
    if cve_pulses:
        try:
            kev = kev_index()
        except TIError as e:
            kev = {}
            errors.append(f"KEV: {e}")
        ids = sorted(cve_pulses)[:60]
        try:
            epss = epss_scores(ids)
        except TIError as e:
            epss = {}
            errors.append(f"EPSS: {e}")
        for cid in ids:
            k = _kev_row(kev[cid]) if cid in kev else None
            pr, why = prioritize(k, epss.get(cid), None)
            cves.append({"id": cid, "pulse_ids": sorted(cve_pulses[cid]), "kev": k, "epss": epss.get(cid),
                         "priority": pr, "priority_reason": why})
        cves.sort(key=lambda c: (c["priority"], -(c["epss"] or {}).get("epss", 0)))

    dataset = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "terms": terms, "max_age_days": max_age_days, "pulses_per_term": pulses_per_term,
            "sources": ["AlienVault OTX", "CISA KEV", "FIRST EPSS"],
            "otx_authenticated": otx_key_present(), "notice": UNTRUSTED_NOTICE,
        },
        "stats": {
            "pulses": len(summaries), "indicators_unique": len(indicators), "indicators_stale": stale,
            "indicators_excluded_benign": excluded_benign, "cves": len(cves),
            "kev_hits": sum(1 for c in cves if c["kev"]),
        },
        "pulses": summaries,
        "ioc_type_counts": dict(Counter(i["type"] for i in indicators).most_common()),
        "indicators": indicators[:3000],
        "attack": [{"id": k, "name": attack_names.get(k, ""), "count": v} for k, v in attack.most_common(40)],
        "malware_families": malware.most_common(15),
        "adversaries": adversaries.most_common(10),
        "industries": industries.most_common(12),
        "countries": countries.most_common(12),
        "tags": tags.most_common(25),
        "timeline": [{"month": m, "count": n} for m, n in sorted(months.items())],
        "cves": cves,
        "errors": errors,
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"dataset-{_slug(terms)}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps(dataset, indent=1), encoding="utf-8")
    dataset["_path"] = str(path)
    return dataset


def dataset_summary(ds: dict[str, Any]) -> dict[str, Any]:
    """Compact view for the model: no raw indicator dump, defanged samples only."""
    top_inds = [{"type": i["type"], "indicator": i["defanged"], "pulses": i["pulse_count"],
                 "confidence": i["confidence"]} for i in ds["indicators"][:15]]
    return {
        "_notice": UNTRUSTED_NOTICE,
        "dataset_path": ds["_path"],
        "meta": {k: ds["meta"][k] for k in ("generated_at", "terms", "max_age_days", "sources", "otx_authenticated")},
        "stats": ds["stats"],
        "ioc_type_counts": ds["ioc_type_counts"],
        "top_attack_techniques": ds["attack"][:15],
        "malware_families": ds["malware_families"][:10],
        "adversaries": ds["adversaries"][:8],
        "industries": ds["industries"][:8],
        "countries": ds["countries"][:8],
        "top_tags": ds["tags"][:15],
        "timeline": ds["timeline"],
        "cves": [{"id": c["id"], "priority": c["priority"], "why": c["priority_reason"],
                  "kev": bool(c["kev"]), "epss": (c["epss"] or {}).get("epss"),
                  "kev_required_action": (c["kev"] or {}).get("required_action")} for c in ds["cves"][:15]],
        "pulses": [{"id": p["id"], "name": p["name"], "modified": p["modified"], "author": p["author"],
                    "adversary": p["adversary"], "description": p["description"][:300]} for p in ds["pulses"][:12]],
        "top_indicators_defanged": top_inds,
        "errors": ds["errors"],
    }
