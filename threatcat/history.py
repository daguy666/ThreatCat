"""The front page's feed of submitted indicators, and the Investigation page's feed of OTX pulses.

Indicators are defanged BEFORE they are saved, so nothing live is ever stored or sent to the page.
Kept in .cache/history.db on this PC, which git ignores.
"""
from __future__ import annotations

import re
import sqlite3
import time
import unicodedata
from contextlib import closing
from pathlib import Path
from typing import Any

DB = Path(__file__).resolve().parent.parent / ".cache" / "history.db"
KEEP = 200                  # entries in the front page feed
LOG_SECONDS = 91 * 86400    # how long each submission is counted
TYPES = ["ip", "domain", "url", "email", "phone", "hash", "actor"]  # graph colour order
SPIKE = 3                   # this many in 24 hours, and this many times the usual day
PULSES = 10                 # entries in the Investigation page feed


def safe(kind: str, value: str) -> str:
    """Make an indicator harmless to look at, copy or paste."""
    # control and invisible characters can disguise or reorder text
    s = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    if kind == "url":
        # logins and query strings often carry passwords, tokens or email addresses
        s = re.sub(r"^([a-z][a-z0-9+.-]*://)[^/?#]*@", r"\1", s, flags=re.I)
        cut = re.search(r"[?#]", s)
        if cut:
            s = s[:cut.start()] + "?…"
        s = re.sub(r"^http", "hxxp", s, flags=re.I)
        s = re.sub(r"^ftp", "fxp", s, flags=re.I)
        s = s.replace("://", "[://]")
    if kind == "ip" and ":" in s:
        s = s.replace(":", "[:]")
    s = s.replace(".", "[.]").replace("@", "[@]")
    return s if len(s) <= 140 else s[:139] + "…"


def _db() -> sqlite3.Connection:
    DB.parent.mkdir(exist_ok=True)
    db = sqlite3.connect(DB, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS lookups "
               "(indicator TEXT PRIMARY KEY, ts REAL, kind TEXT, light TEXT, badge TEXT, verdict TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS submissions (ts REAL, kind TEXT, indicator TEXT, light TEXT)")
    db.execute("CREATE INDEX IF NOT EXISTS submissions_ts ON submissions (ts)")
    db.execute("CREATE TABLE IF NOT EXISTS pulses (id TEXT PRIMARY KEY, ts REAL, name TEXT, total INTEGER)")
    return db


def record(result: dict[str, Any]) -> None:
    """Save one finished lookup. Never raises: the feed must not break a lookup."""
    if result.get("kind") == "spelling":
        return
    try:
        tldr = result["tldr"]
        light = tldr["light"]
        indicator, now = safe(result["kind"], result["value"]), time.time()
        with closing(_db()) as db, db:
            # every submission is counted, for the dashboard
            db.execute("INSERT INTO submissions VALUES (?, ?, ?, ?)", (now, result["kind"], indicator, light))
            db.execute("DELETE FROM submissions WHERE ts < ?", (now - LOG_SECONDS,))
            # in the feed, searching the same thing again moves it to the top
            db.execute("INSERT OR REPLACE INTO lookups VALUES (?, ?, ?, ?, ?, ?)",
                       (indicator, now, result["kind"], light,
                        tldr.get("badge") or light.upper(),
                        tldr.get("headline") or result["verdict"]["title"]))
            db.execute("DELETE FROM lookups WHERE indicator NOT IN "
                       "(SELECT indicator FROM lookups ORDER BY ts DESC LIMIT ?)", (KEEP,))
    except (sqlite3.Error, OSError, KeyError):
        pass


def recent(limit: int = 50) -> list[dict[str, Any]]:
    try:
        with closing(_db()) as db:
            rows = db.execute("SELECT ts, kind, indicator, light, badge, verdict FROM lookups "
                              "ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [dict(zip(("ts", "kind", "indicator", "light", "badge", "verdict"), row)) for row in rows]


def record_pulse(pulse_id: str, name: str, total: int) -> None:
    """Remember an OTX pulse that was investigated. Never raises."""
    pulse_id = pulse_id.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{24}", pulse_id):
        return
    # the name is someone else's text: drop control characters and defang anything that looks live
    name = "".join(c for c in name if not unicodedata.category(c).startswith("C"))
    name = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", lambda m: m.group(0).replace(".", "[.]"), name)
    name = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1[://]", name)
    try:
        with closing(_db()) as db, db:
            db.execute("INSERT OR REPLACE INTO pulses VALUES (?, ?, ?, ?)", (pulse_id, time.time(), name[:140], int(total)))
            db.execute("DELETE FROM pulses WHERE id NOT IN (SELECT id FROM pulses ORDER BY ts DESC LIMIT ?)", (PULSES,))
    except (sqlite3.Error, OSError, ValueError):
        pass


def pulses() -> list[dict[str, Any]]:
    try:
        with closing(_db()) as db:
            rows = db.execute("SELECT id, ts, name, total FROM pulses ORDER BY ts DESC LIMIT ?", (PULSES,)).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [dict(zip(("id", "ts", "name", "total"), row)) for row in rows]


def activity(starts: list[int], width: int, limit: int = 200) -> dict[str, Any]:
    """Submissions per bar and type, the most repeated indicators (up to limit), and any sudden spikes."""
    now, count = time.time(), len(starts)
    series = {t: [0] * count for t in TYPES}
    seen: dict[str, dict[str, Any]] = {}
    try:
        with closing(_db()) as db:
            for ts, kind, indicator, light in db.execute(
                    "SELECT ts, kind, indicator, light FROM submissions WHERE ts >= ? ORDER BY ts", (starts[0],)):
                i = min(int((ts - starts[0]) // width), count - 1)
                series.setdefault(kind, [0] * count)[i] += 1
                row = seen.setdefault(indicator, {"indicator": indicator, "kind": kind, "count": 0,
                                                  "spark": [0] * count})
                row["count"] += 1
                row["spark"][i] += 1
                row["light"], row["last"] = light, ts
            # spikes always compare the last 24 hours with the 30 days before, whatever range is shown
            spikes = {}
            for indicator, today, before in db.execute(
                    "SELECT indicator, SUM(ts >= :day), SUM(ts < :day) FROM submissions WHERE ts >= :start "
                    "GROUP BY indicator", {"day": now - 86400, "start": now - 31 * 86400}):
                if today >= SPIKE and today > SPIKE * (before / 30):
                    spikes[indicator] = {"indicator": indicator, "today": today, "usual": round(before / 30, 1)}
    except (sqlite3.Error, OSError):
        spikes = {}
    top = sorted(seen.values(), key=lambda r: (r["indicator"] not in spikes, -r["count"], -r["last"]))[:limit]
    for row in top:
        row["spike"] = spikes.get(row["indicator"])
    return {"buckets": starts, "width": width, "groups": TYPES, "series": series, "top": top,
            "total": sum(r["count"] for r in seen.values()), "unique": len(seen),
            "spikes": sorted(spikes.values(), key=lambda s: -s["today"])}
