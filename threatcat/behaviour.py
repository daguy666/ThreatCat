"""What a file did when VirusTotal's sandboxes ran it: process tree, attack chain and indicators.

Only reads VirusTotal's existing sandbox results. Nothing is uploaded or run here.
"""
from __future__ import annotations

from typing import Any

import actors
from sources import TIError, _virustotal_get, chain_of, clean, result
from ti_common import defang_indicator

MAX_PROCESSES = 60


def tree(nodes: Any, budget: list[int], depth: int = 0) -> list[dict[str, Any]]:
    """A bounded copy of VirusTotal's process tree; command lines are untrusted text."""
    out = []
    for node in nodes or []:
        if budget[0] <= 0 or depth > 7:
            break
        budget[0] -= 1
        out.append({"name": clean(node.get("name"), 220) or "(unnamed)",
                    "children": tree(node.get("children"), budget, depth + 1)})
    return out


def _unique(values: Any, limit: int = 12) -> list[str]:
    return list(dict.fromkeys(v for v in values if v))[:limit]


def _techniques(found: list[dict[str, Any]]) -> list[list[Any]]:
    """[id, name, tactics], taking names and tactics from the ATT&CK index."""
    try:
        known = {tid: (name, tactics) for g in actors.load() for tid, name, tactics in g["techniques"]}
    except TIError:
        known = {}
    ids = sorted({clean(t.get("id"), 12) for t in found if t.get("id")})
    return [[tid, *known.get(tid, ("", []))] for tid in ids]


def card(data: dict[str, Any]) -> dict[str, Any]:
    nodes = tree(data.get("processes_tree"), [MAX_PROCESSES])
    if not nodes:  # some sandboxes list processes without saying which started which
        nodes = [{"name": clean(p, 220), "children": []} for p in _unique(data.get("processes_created") or [], 20)]
    chips = [
        ("Domains looked up", _unique(defang_indicator(clean(d.get("hostname"), 120), "domain")
                                      for d in data.get("dns_lookups") or [])),
        ("IP connections", _unique(f"{defang_indicator(clean(c.get('destination_ip'), 60), 'IPv4')}:{c.get('destination_port')}"
                                   for c in data.get("ip_traffic") or [] if c.get("destination_ip"))),
        ("Web requests", _unique(defang_indicator(clean(h.get("url"), 160), "URL")
                                 for h in data.get("http_conversations") or [])),
        ("Files dropped", _unique(clean(f.get("path"), 160) for f in data.get("files_dropped") or [])),
        ("Registry keys set", _unique(clean(k.get("key"), 160) for k in data.get("registry_keys_set") or [])),
    ]
    out = result(chips=chips, note="From VirusTotal's sandboxes. Sandboxes differ, and malware can behave "
                                   "differently on a real machine. Some traffic is normal Windows background noise. Up to 60 processes are shown.")
    out["tree"] = nodes
    out["chain"] = chain_of(_techniques(data.get("mitre_attack_techniques") or []))
    if not (nodes or out["chain"] or out["chips"]):
        out["note"] = "VirusTotal has no sandbox behaviour for this file."
    return out


def fetch(digest: str, key: str) -> dict[str, Any]:
    """One VirusTotal request against the free quota (repeats within an hour are cached)."""
    if not key:
        raise TIError("add VIRUSTOTAL_API_KEY to your .env file")
    d = _virustotal_get(f"files/{digest}/behaviour_summary", key)
    return {"title": "Attack chain (VirusTotal sandboxes)", "ok": True, **card((d or {}).get("data") or {}),
            "footer": {"logo": "https://www.virustotal.com/favicon.ico", "label": "Open full behaviour report",
                       "url": f"https://www.virustotal.com/gui/file/{digest}/behavior"}}
