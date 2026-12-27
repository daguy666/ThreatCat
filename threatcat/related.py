"""Which threat actors, malware and reports the sources tie an indicator to.

These are leads, not attribution, so every entry says why it is listed. Sources add a
"links" key to their card: {"actors": [...], "malware": [...], "reports": [(name, url, date)]}.
"""
from __future__ import annotations

from typing import Any

import actors
from ti_common import TIError

COMMON = 5  # malware used by more groups than this points to nobody in particular


def _norm(name: str) -> str:
    return "".join(ch for ch in name.lower() if ch.isalnum())


def build(cards: list[dict[str, Any]]) -> dict[str, Any] | None:
    cards = [c for c in cards if c.get("ok")]
    # "known good" indicators collect junk reports, which would point at innocent names
    if any(c.get("flag") and c["flag"]["level"] == "good" for c in cards):
        return None
    try:
        groups = actors.load()
    except TIError:
        groups = []

    named: dict[str, dict[str, Any]] = {}  # actors a source names outright
    malware: dict[str, dict[str, Any]] = {}
    reports: dict[str, list[str]] = {}

    def add(table: dict[str, dict[str, Any]], name: str, source: str) -> None:
        entry = table.setdefault(_norm(name), {"name": name, "sources": {}})
        entry["sources"][source] = entry["sources"].get(source, 0) + 1

    for card in cards:
        links = card.get("links") or {}
        source = card["title"]
        # OTX's adversary field is free text: a long comma list names nobody in particular
        stated = [p.strip() for n in links.get("actors", []) if n.count(",") < 3 for p in n.split(",") if p.strip()]
        for name in stated:
            group = actors.find(name) if groups else None
            add(named, group["name"] if group else name, source)
        for name in links.get("malware", []):
            group = actors.find(name) if groups else None  # some feeds list actors among threats
            add(named if group else malware, group["name"] if group else name, source)
        for name, url, date in links.get("reports", []):
            reports.setdefault(name, [name, url, date])

    listed = {_norm(g["name"]) for g in groups}
    software = {_norm(n) for g in groups for n in g["software"]}
    # reports often put the malware's name in the actor field
    for key in [k for k in named if k not in listed and (k in software or k in malware)]:
        entry = named.pop(key)
        target = malware.setdefault(key, {"name": entry["name"], "sources": {}})
        for source, n in entry["sources"].items():
            target["sources"][source] = target["sources"].get(source, 0) + n

    def why(entry: dict[str, Any]) -> str:
        return "Named by " + ", ".join(f"{s} ({n})" if n > 1 else s for s, n in entry["sources"].items())

    out_actors = [{"name": e["name"], "why": why(e) + ("" if key in listed or not listed
                                                       else ". Not a group MITRE ATT&CK lists.")}
                  for key, e in sorted(named.items(),
                                       key=lambda kv: (kv[0] not in listed, -sum(kv[1]["sources"].values())))]
    out_malware = []
    for key, entry in sorted(malware.items(), key=lambda kv: -sum(kv[1]["sources"].values())):
        users = [g["name"] for g in groups if key in map(_norm, g["software"])]
        note = why(entry)
        if len(users) > COMMON:
            note += f". Used by {len(users)} groups, so it points to none of them."
        elif users:
            note += ". MITRE ATT&CK lists it as used by " + ", ".join(users) + "."
        out_malware.append({"name": entry["name"], "why": note, "used_by": users if len(users) <= COMMON else []})

    if not (out_actors or out_malware or reports):
        return None
    newest = sorted(reports.values(), key=lambda r: r[2], reverse=True)[:6]
    return {"actors": out_actors[:8], "malware": out_malware[:8],
            "reports": [{"name": n, "url": u, "date": d} for n, u, d in newest]}
