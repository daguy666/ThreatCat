"""Count every call ThreatCat makes to an outside service, for the dashboard.

Only the time, the service and whether it worked are stored, never what was searched.
Kept for 91 days in .cache/usage.db on this PC.
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx

DB = Path(__file__).resolve().parent.parent / ".cache" / "usage.db"
KEEP = 91 * 86400

# the eight lines on the graph, in fixed colour order
GROUPS = ["VirusTotal", "urlscan.io", "Shodan", "AlienVault OTX", "AbuseIPDB", "Pulsedive", "Malwarebytes", "Other"]
HOSTS = {
    "www.virustotal.com": "VirusTotal",
    "otx.alienvault.com": "AlienVault OTX",
    "api.abuseipdb.com": "AbuseIPDB",
    "pulsedive.com": "Pulsedive",
    "api.shodan.io": "Shodan host",
    "internetdb.shodan.io": "Shodan InternetDB",
    "cvedb.shodan.io": "Shodan CVE database",
    "crt.sh": "Certificates (crt.sh)",
    "rdap.org": "Registration (RDAP)",
    "raw.githubusercontent.com": "Actor data (GitHub)",
}
# (window in seconds, bar width in seconds)
RANGES = {"1h": (3600, 60), "12h": (43200, 900), "24h": (86400, 1800),
          "7d": (7 * 86400, 10800), "30d": (30 * 86400, 86400), "90d": (90 * 86400, 86400)}


def group_of(api: str) -> str:
    for group in GROUPS[:-1]:
        if api.startswith(group.split(".")[0]):
            return group
    return "Other"


def _db() -> sqlite3.Connection:
    DB.parent.mkdir(exist_ok=True)
    db = sqlite3.connect(DB, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS calls (ts REAL, api TEXT, ok INTEGER)")
    db.execute("CREATE INDEX IF NOT EXISTS calls_ts ON calls (ts)")
    db.execute("CREATE TABLE IF NOT EXISTS limits (api TEXT PRIMARY KEY, left INTEGER, cap INTEGER, ts REAL)")
    return db


def record(api: str, ok: bool, left: str | None = None, cap: str | None = None) -> None:
    """Never raises: counting must not break a lookup."""
    try:
        with closing(_db()) as db, db:
            now = time.time()
            db.execute("INSERT INTO calls VALUES (?, ?, ?)", (now, api, int(ok)))
            db.execute("DELETE FROM calls WHERE ts < ?", (now - KEEP,))
            if left and left.isdigit():
                db.execute("INSERT OR REPLACE INTO limits VALUES (?, ?, ?, ?)",
                           (api, int(left), int(cap) if cap and cap.isdigit() else None, now))
    except (sqlite3.Error, OSError):
        pass


def _name(request: httpx.Request) -> str:
    host, path = request.url.host, request.url.path
    if host == "urlscan.io":
        if path.startswith("/api/v1/search"):
            return "urlscan.io search"
        return "urlscan.io private scan" if request.method == "POST" else "urlscan.io results"
    return HOSTS.get(host, host)


def _note(request: httpx.Request, response: httpx.Response | None) -> None:
    # Malwarebytes takes several requests per check, so sources.py counts it once itself
    if request.url.host in ("scamguard.malwarebytes.com", "127.0.0.1", "localhost"):
        return
    headers = response.headers if response is not None else {}
    # 404 is an answer ("no record"), not a failure
    ok = response is not None and (response.status_code < 400 or response.status_code == 404)
    record(_name(request), ok,
           headers.get("X-RateLimit-Remaining") or headers.get("X-Requests-Remaining-Day"),
           headers.get("X-RateLimit-Limit"))


def install() -> None:
    """Watch every outgoing request made through httpx in this process."""
    send = httpx.Client.send

    def counted(self, request, *args, **kwargs):
        try:
            response = send(self, request, *args, **kwargs)
        except httpx.HTTPError:
            _note(request, None)
            raise
        _note(request, response)
        return response

    httpx.Client.send = counted


def buckets(span: str, offset_minutes: int = 0) -> tuple[list[int], int]:
    """Start time of each bar, and the bar width. Offset puts day bars on local midnight."""
    window, width = RANGES[span]
    offset = max(-840, min(840, offset_minutes)) * 60
    last = int((time.time() + offset) // width) * width - offset
    count = window // width
    return [last - (count - 1 - i) * width for i in range(count)], width


def summary(span: str, offset_minutes: int = 0) -> dict[str, Any]:
    """Call counts per bar and service. offset_minutes puts day bars on local midnight."""
    starts, width = buckets(span, offset_minutes)
    now, start, count = time.time(), starts[0], len(starts)
    series = {g: [0] * count for g in GROUPS}
    detail: dict[str, dict[str, Any]] = {}
    with closing(_db()) as db:
        for ts, api, ok in db.execute("SELECT ts, api, ok FROM calls WHERE ts >= ? ORDER BY ts", (start,)):
            i = min(int((ts - start) // width), count - 1)
            series[group_of(api)][i] += 1
            row = detail.setdefault(api, {"api": api, "group": group_of(api), "calls": 0, "errors": 0, "last": 0})
            row["calls"] += 1
            row["errors"] += not ok
            row["last"] = ts
        midnight = now - now % 86400  # urlscan's daily limits reset at 00:00 UTC
        today = dict(db.execute("SELECT api, COUNT(*) FROM calls WHERE ts >= ? GROUP BY api", (midnight,)))
        limits = [{"api": a, "left": left, "cap": cap, "ts": ts}
                  for a, left, cap, ts in db.execute("SELECT api, left, cap, ts FROM limits ORDER BY api")]
        since = db.execute("SELECT MIN(ts) FROM calls").fetchone()[0]
        recent = [{"ts": ts, "api": a, "ok": bool(ok)}
                  for ts, a, ok in db.execute("SELECT ts, api, ok FROM calls ORDER BY ts DESC LIMIT 12")]
    return {"range": span, "width": width, "buckets": starts,
            "groups": GROUPS, "series": series, "detail": sorted(detail.values(), key=lambda r: -r["calls"]),
            "limits": limits, "today": today, "recent": recent, "since": since}
