"""AlienVault OTX client (read-only). Uses the DirectConnect REST API."""
from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from ti_common import (
    UNTRUSTED_NOTICE,
    TIError,
    age_days,
    clean,
    defang_indicator,
    defang_text,
    http_get_json,
)

OTX_BASE = "https://otx.alienvault.com/api/v1"
OTX_MIN_INTERVAL = 0.3  # seconds between calls; be polite on the free tier

_TYPE_ALIASES = {
    "ip": "IPv4", "ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "hostname": "hostname",
    "host": "hostname", "url": "url", "file": "file", "hash": "file", "md5": "file",
    "sha1": "file", "sha256": "file", "cve": "cve",
}
_SECTIONS = {
    "IPv4": {"general", "reputation", "geo", "malware", "url_list", "passive_dns", "http_scans"},
    "IPv6": {"general", "reputation", "geo", "malware", "url_list", "passive_dns", "http_scans"},
    "domain": {"general", "geo", "malware", "url_list", "passive_dns", "whois", "http_scans"},
    "hostname": {"general", "geo", "malware", "url_list", "passive_dns", "http_scans"},
    "url": {"general", "url_list"},
    "file": {"general", "analysis"},
    "cve": {"general"},
}
_DEFANG_KEYS = {"hostname", "address", "url", "indicator", "domain", "ip", "host", "base_indicator"}


def otx_key_present() -> bool:
    return bool(os.environ.get("OTX_API_KEY", "").strip())


def _headers() -> dict[str, str]:
    key = os.environ.get("OTX_API_KEY", "").strip()
    return {"X-OTX-API-KEY": key} if key else {}


def _get(path: str, params: dict[str, Any] | None = None, ttl: int = 3600) -> Any:
    return http_get_json(f"{OTX_BASE}{path}", params=params, headers=_headers(), ttl=ttl,
                         min_interval=OTX_MIN_INTERVAL)


def _require_key() -> None:
    if not otx_key_present():
        raise TIError("OTX_API_KEY environment variable is not set (free key: otx.alienvault.com > Settings)")


# ------------------------------------------------------------------ summarisers
def _names(items: Any, limit: int = 10) -> list[str]:
    out: list[str] = []
    for it in items or []:
        if isinstance(it, dict):
            val = it.get("display_name") or it.get("name") or it.get("id") or ""
        else:
            val = it
        val = clean(val, 120)
        if val:
            out.append(val)
    return out[:limit]


def summarize_pulse(p: dict[str, Any], raw: bool = False) -> dict[str, Any]:
    attack = []
    for a in p.get("attack_ids") or []:
        if isinstance(a, dict):
            attack.append({"id": clean(a.get("id"), 20), "name": clean(a.get("name") or a.get("display_name"), 80)})
        else:
            attack.append({"id": clean(a, 20), "name": ""})
    desc = p.get("description") or ""
    refs = [clean(r, 200) if raw else defang_text(r, 200) for r in (p.get("references") or [])[:5]]
    pid = p.get("id")
    return {
        "id": pid,
        "url": f"https://otx.alienvault.com/pulse/{pid}" if pid else None,
        "name": clean(p.get("name"), 200),
        "author": clean(p.get("author_name"), 60),
        "created": p.get("created"),
        "modified": p.get("modified"),
        "tlp": p.get("TLP") or p.get("tlp"),
        "adversary": clean(p.get("adversary"), 80),
        "tags": [clean(t, 40) for t in (p.get("tags") or [])[:15]],
        "malware_families": _names(p.get("malware_families")),
        "targeted_countries": [clean(c, 40) for c in (p.get("targeted_countries") or [])[:15]],
        "industries": [clean(i, 60) for i in (p.get("industries") or [])[:15]],
        "attack_ids": attack[:25],
        "indicator_count": p.get("indicator_count"),
        "indicator_type_counts": p.get("indicator_type_counts"),
        "description": clean(desc, 700) if raw else defang_text(desc, 700),
        "references": refs,
    }


def summarize_indicator(i: dict[str, Any], raw: bool = False) -> dict[str, Any]:
    itype = clean(i.get("type"), 30)
    val = str(i.get("indicator", ""))
    return {
        "type": itype,
        "indicator": clean(val, 500) if raw else defang_indicator(clean(val, 500), itype),
        "created": i.get("created"),
        "is_active": i.get("is_active"),
        "role": clean(i.get("role"), 40),
        "title": clean(i.get("title"), 120),
        "description": clean(i.get("description"), 160) if raw else defang_text(i.get("description"), 160),
    }


def _trim(obj: Any, raw: bool, depth: int = 0, key: str = "") -> Any:
    """Generic bounded copy of an OTX section response."""
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        return {str(k)[:60]: _trim(v, raw, depth + 1, str(k)) for k, v in list(obj.items())[:40]}
    if isinstance(obj, list):
        items = [_trim(v, raw, depth + 1, key) for v in obj[:25]]
        if len(obj) > 25:
            items.append(f"… {len(obj) - 25} more")
        return items
    if isinstance(obj, str):
        if not raw and key in _DEFANG_KEYS:
            return defang_indicator(clean(obj, 300))
        return clean(obj, 300) if raw else defang_text(obj, 300)
    return obj


# ------------------------------------------------------------------ operations
def search_pulses_raw(query: str, limit: int = 20, page: int = 1) -> dict[str, Any]:
    query = clean(query, 200)
    if len(query) < 2:
        raise TIError("query must be at least 2 characters")
    # OTX sorts oldest-first unless the field is prefixed with "-".
    params = {"q": _as_phrase(query), "sort": "-modified", "limit": max(1, min(limit, 50)), "page": max(1, page)}
    return _get("/search/pulses", params, ttl=1800)


def _as_phrase(query: str) -> str:
    """Quote multi-word queries so OTX matches the phrase (e.g. an actor name), not loose words."""
    return f'"{query}"' if " " in query and '"' not in query else query


def _mentions(pulse: dict[str, Any], query: str) -> bool:
    """True if the query appears in the pulse's own text. OTX also returns pulses that match elsewhere."""
    fields = ("name", "description", "adversary", "tags", "malware_families", "references")
    return query.replace('"', "").lower() in " ".join(str(pulse.get(k) or "") for k in fields).lower()


def search_pulses(query: str, limit: int = 10, max_age_days: int | None = None, raw: bool = False) -> dict[str, Any]:
    limit = max(1, min(limit, 25))
    data = search_pulses_raw(query, limit=min(limit * 3, 50) if max_age_days else limit)
    pulses = data.get("results") or []
    if max_age_days:
        pulses = [p for p in pulses if (age_days(p.get("modified")) or 0) <= max_age_days]
    pulses.sort(key=lambda p: p.get("modified") or "", reverse=True)
    return {
        "_notice": UNTRUSTED_NOTICE,
        "query": clean(query, 200),
        "total_matches": data.get("count"),
        "returned": len(pulses[:limit]),
        "pulses": [{**summarize_pulse(p, raw), "mentions_query": _mentions(p, clean(query, 200))}
                   for p in pulses[:limit]],
    }


def get_pulse_indicators_raw(pulse_id: str, limit: int = 100) -> list[dict[str, Any]]:
    pid = _check_pulse_id(pulse_id)
    data = _get(f"/pulses/{pid}/indicators", {"limit": max(1, min(limit, 500)), "page": 1}, ttl=3600)
    return data.get("results") or []


def _check_pulse_id(pulse_id: str) -> str:
    pid = str(pulse_id).strip()
    if not re.fullmatch(r"[0-9a-fA-F]{24}", pid):
        raise TIError("pulse_id must be a 24-character hex OTX pulse id")
    return pid


def get_pulse(pulse_id: str, max_indicators: int = 50, raw: bool = False) -> dict[str, Any]:
    pid = _check_pulse_id(pulse_id)
    pulse = _get(f"/pulses/{pid}", ttl=3600)
    inds = get_pulse_indicators_raw(pid, limit=max(1, min(max_indicators, 200)))
    counts: dict[str, int] = {}
    for i in inds:
        counts[i.get("type", "?")] = counts.get(i.get("type", "?"), 0) + 1
    return {
        "_notice": UNTRUSTED_NOTICE,
        "pulse": summarize_pulse(pulse, raw),
        "indicators_returned": len(inds),
        "indicator_types_in_sample": counts,
        "indicators": [summarize_indicator(i, raw) for i in inds],
    }


def lookup_indicator(indicator_type: str, value: str, section: str = "general", raw: bool = False) -> dict[str, Any]:
    t = _TYPE_ALIASES.get(indicator_type.strip().lower())
    if t is None:
        raise TIError(f"indicator_type must be one of: {sorted(set(_TYPE_ALIASES))}")
    value = value.strip()
    # accept defanged input like hxxp://evil[.]com
    value = re.sub(r"^hxxp", "http", value, flags=re.I).replace("[.]", ".").replace("[@]", "@")
    if t == "IPv4" and ":" in value:
        t = "IPv6"
    if t == "file" and not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        raise TIError("file indicators must be an MD5, SHA1 or SHA256 hex hash")
    if t == "cve":
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", value, re.I):
            raise TIError("cve must look like CVE-2024-12345")
        value = value.upper()
    if not value or len(value) > 2000:
        raise TIError("value is empty or too long")
    section = section.strip().lower()
    if section not in _SECTIONS[t]:
        raise TIError(f"section '{section}' not valid for {t}; choose from {sorted(_SECTIONS[t])}")

    data = _get(f"/indicators/{t}/{quote(value, safe='')}/{section}", ttl=3600)
    out: dict[str, Any] = {"_notice": UNTRUSTED_NOTICE, "type": t, "section": section}

    if section == "general":
        pi = data.get("pulse_info") or {}
        pulses = sorted(pi.get("pulses") or [], key=lambda p: p.get("modified") or "", reverse=True)
        related = pi.get("related") or {}
        out.update({
            "indicator": clean(value, 300) if raw else defang_indicator(value, t),
            "pulse_count": pi.get("count", len(pulses)),
            "recent_pulses": [summarize_pulse(p, raw) for p in pulses[:10]],
            "related": _trim(related, raw),
            "reputation": data.get("reputation"),
            "country": clean(data.get("country_name"), 60),
            "asn": clean(data.get("asn"), 80),
            "validation": _trim(data.get("validation"), raw),
            "alexa": clean(data.get("alexa"), 100),
            "sections_available": data.get("sections"),
        })
        if t == "cve":
            out["cve"] = {
                "cvss": data.get("cvss"),
                "description": clean(data.get("description"), 700),
                "date_created": data.get("date_created"),
            }
    else:
        out["data"] = _trim(data, raw)
    return out


def subscribed_pulses(modified_since_days: int = 7, limit: int = 10, raw: bool = False) -> dict[str, Any]:
    _require_key()
    since = (datetime.now(timezone.utc) - timedelta(days=max(1, min(modified_since_days, 365)))).strftime("%Y-%m-%dT%H:%M:%S")
    data = _get("/pulses/subscribed", {"modified_since": since, "limit": max(1, min(limit, 50)), "page": 1}, ttl=900)
    pulses = data.get("results") or []
    return {
        "_notice": UNTRUSTED_NOTICE,
        "modified_since": since,
        "total_matches": data.get("count"),
        "returned": len(pulses),
        "pulses": [summarize_pulse(p, raw) for p in pulses],
    }
