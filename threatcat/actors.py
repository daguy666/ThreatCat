"""Threat actor profiles from MITRE ATT&CK (Enterprise).

The data file (about 55 MB) is downloaded once, reduced to the groups and saved in .cache.
Delete .cache/attack-actors.json to fetch a newer release.
ATT&CK is (c) The MITRE Corporation, used under its terms of use.

The spelling check also uses the names in the MISP threat actor galaxy (github.com/MISP/misp-galaxy),
which has many vendor names ATT&CK lacks. Delete .cache/misp-actor-names.json to fetch it again.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any

import httpx

from ti_common import TIError

URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
       "master/enterprise-attack/enterprise-attack.json")
INDEX = Path(__file__).resolve().parent.parent / ".cache" / "attack-actors.json"

MISP_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
MISP_INDEX = INDEX.with_name("misp-actor-names.json")

_lock = threading.Lock()
_misp: list[str] | None = None
_groups: list[dict[str, Any]] | None = None


def _norm(name: str) -> str:
    """'Fancy Bear', 'fancy-bear' and 'FancyBear' are the same name."""
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _plain(text: str) -> str:
    """Drop ATT&CK's citations, links and tags from a description."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return " ".join(re.sub(r"<[^>]+>", "", text).split())


def _attack_id(obj: dict[str, Any]) -> str:
    return next((r.get("external_id", "") for r in obj.get("external_references") or []
                 if r.get("source_name") == "mitre-attack"), "")


def build(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    live = {o["id"]: o for o in bundle["objects"]
            if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    groups = {
        oid: {"id": _attack_id(o), "name": o["name"],
              "aliases": [a for a in o.get("aliases") or [] if a != o["name"]],
              "description": _plain(o.get("description", "")),
              "modified": o.get("modified", "")[:10], "techniques": [], "software": []}
        for oid, o in live.items() if o["type"] == "intrusion-set"}
    for rel in live.values():
        if rel["type"] != "relationship" or rel.get("relationship_type") != "uses":
            continue
        group, used = groups.get(rel.get("source_ref")), live.get(rel.get("target_ref"))
        if not group or not used:
            continue
        if used["type"] == "attack-pattern":
            tactics = [p["phase_name"] for p in used.get("kill_chain_phases") or []]
            group["techniques"].append([_attack_id(used), used["name"], tactics])
        elif used["type"] in ("malware", "tool"):
            group["software"].append(used["name"])
    for group in groups.values():
        group["techniques"].sort()
        group["software"].sort(key=str.lower)
    return sorted(groups.values(), key=lambda g: g["id"])


def _download() -> list[dict[str, Any]]:
    try:
        r = httpx.get(URL, timeout=120, follow_redirects=True)
        r.raise_for_status()
        groups = build(r.json())
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        raise TIError(f"could not download the ATT&CK data ({type(exc).__name__})") from None
    INDEX.parent.mkdir(exist_ok=True)
    temp = INDEX.with_suffix(".tmp")
    temp.write_text(json.dumps(groups), encoding="utf-8")
    os.replace(temp, INDEX)
    return groups


def load() -> list[dict[str, Any]]:
    global _groups
    with _lock:
        if _groups is None:
            try:
                _groups = json.loads(INDEX.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                _groups = _download()
        return _groups


def find(name: str) -> dict[str, Any] | None:
    """The group with this name, alias or ATT&CK ID."""
    wanted = _norm(name)
    groups = load()
    for fields in (lambda g: [g["name"], g["id"]], lambda g: g["aliases"]):
        for group in groups:
            if wanted in map(_norm, fields(group)):
                return group
    return None


def misp_names(bundle: dict[str, Any]) -> list[str]:
    """Every actor name and synonym in the MISP galaxy."""
    return sorted({n for v in bundle["values"]
                   for n in (v["value"], *(v.get("meta") or {}).get("synonyms", [])) if isinstance(n, str)})


def _extra_names() -> list[str]:
    """The MISP names, or none if they cannot be had: ATT&CK alone still works."""
    global _misp
    with _lock:
        if _misp is None:
            try:
                _misp = json.loads(MISP_INDEX.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                try:
                    r = httpx.get(MISP_URL, timeout=15)
                    r.raise_for_status()
                    _misp = misp_names(r.json())
                    MISP_INDEX.parent.mkdir(exist_ok=True)
                    MISP_INDEX.write_text(json.dumps(_misp), encoding="utf-8")
                except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError, AttributeError):
                    _misp = _misp or []  # do not retry on every search; a restart tries again
        return _misp


def known(name: str) -> bool:
    """True if this is a listed actor, or malware or a tool that an ATT&CK group uses."""
    if find(name):
        return True
    wanted = _norm(name)
    return (any(wanted == _norm(s) for g in load() for s in g["software"])
            or any(wanted == _norm(n) for n in _extra_names()))


def suggest(name: str, limit: int = 4) -> list[str]:
    """Names that look like a misspelling of this one, closest first."""
    names = {_norm(n): n for n in _extra_names()}
    names.update({_norm(n): n for g in load() for n in (*g["software"], *g["aliases"], g["name"])})
    return [names[k] for k in difflib.get_close_matches(_norm(name), list(names), n=limit, cutoff=0.6)]
