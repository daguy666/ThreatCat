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
    # ok: 1 answered, 0 failed, -1 held back by ThreatCat and never sent
    db.execute("CREATE TABLE IF NOT EXISTS calls (ts REAL, api TEXT, ok INTEGER, reason TEXT)")
    if "reason" not in [column[1] for column in db.execute("PRAGMA table_info(calls)")]:
        try:
            db.execute("ALTER TABLE calls ADD COLUMN reason TEXT")  # database from an older version
        except sqlite3.OperationalError:
            pass  # another thread added it first
    db.execute("CREATE INDEX IF NOT EXISTS calls_ts ON calls (ts)")
    db.execute("CREATE TABLE IF NOT EXISTS limits (api TEXT PRIMARY KEY, left INTEGER, cap INTEGER, ts REAL)")
    return db


def why_failed(status: int, headers: Any = None) -> str:
    """Plain words for a failed call, built only from the status and rate-limit headers.

    The service's own error text is left out, because it can repeat what was searched."""
    headers = headers or {}

    def number(*names: str) -> int | None:
        for name in names:
            value = str(headers.get(name) or "")
            if value.isdigit():
                return int(value)
        return None

    if number("X-Requests-Remaining-Day") == 0:  # Pulsedive's header
        return f"Daily limit used up: no requests left today (HTTP {status})."
    if status == 429:
        text = "Rate limit reached (HTTP 429)."
        cap = number("X-RateLimit-Limit", "X-Rate-Limit-Limit", "RateLimit-Limit")
        left = number("X-RateLimit-Remaining", "X-Rate-Limit-Remaining", "RateLimit-Remaining")
        if cap is not None:
            window = str(headers.get("X-Rate-Limit-Window") or "")
            text += f" {cap - (left or 0)} of {cap} requests used" + (f" this {window}." if window in ("minute", "hour", "day") else ".")
        wait = number("Retry-After", "X-Rate-Limit-Reset-After")
        if wait is not None:
            text += (f" Try again in {wait} seconds." if wait < 120 else f" Try again in {wait // 60} minutes." if wait < 7200
                     else f" Try again in {wait // 3600} hours.")
        return text
    meaning = {400: "The service did not accept the request", 401: "The API key is missing or wrong",
               403: "Refused: this key or request is not allowed"}.get(status)
    if status >= 500:
        meaning = "The service had a problem of its own"
    return f"{meaning or 'The request failed'} (HTTP {status})."


def record(api: str, ok: int, left: str | None = None, cap: str | None = None, reason: str | None = None) -> None:
    """Never raises: counting must not break a lookup."""
    try:
        with closing(_db()) as db, db:
            now = time.time()
            db.execute("INSERT INTO calls (ts, api, ok, reason) VALUES (?, ?, ?, ?)", (now, api, int(ok), reason))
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


def _note(request: httpx.Request, response: httpx.Response | None, error: Exception | None = None) -> None:
    # Malwarebytes takes several requests per check, so sources.py counts it once itself
    if request.url.host in ("scamguard.malwarebytes.com", "127.0.0.1", "localhost"):
        return
    headers = response.headers if response is not None else {}
    # 404 is an answer ("no record"), not a failure
    ok = response is not None and (response.status_code < 400 or response.status_code == 404)
    reason = None
    if response is None:
        reason = ("No answer: the connection timed out." if isinstance(error, httpx.TimeoutException)
                  else f"Could not connect ({type(error).__name__}).")
    elif not ok:
        reason = why_failed(response.status_code, headers)
    record(_name(request), ok,
           headers.get("X-RateLimit-Remaining") or headers.get("X-Requests-Remaining-Day"),
           headers.get("X-RateLimit-Limit"), reason)


def install() -> None:
    """Watch every outgoing request made through httpx in this process."""
    send = httpx.Client.send

    def counted(self, request, *args, **kwargs):
        try:
            response = send(self, request, *args, **kwargs)
        except httpx.HTTPError as exc:
            _note(request, None, exc)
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
        for ts, api, ok in db.execute("SELECT ts, api, ok FROM calls WHERE ts >= ? AND ok >= 0 ORDER BY ts", (start,)):
            i = min(int((ts - start) // width), count - 1)
            series[group_of(api)][i] += 1
            row = detail.setdefault(api, {"api": api, "group": group_of(api), "calls": 0, "errors": 0, "last": 0})
            row["calls"] += 1
            row["errors"] += not ok
            row["last"] = ts
        midnight = now - now % 86400  # urlscan's daily limits reset at 00:00 UTC
        today = dict(db.execute("SELECT api, COUNT(*) FROM calls WHERE ts >= ? AND ok >= 0 GROUP BY api", (midnight,)))
        limits = [{"api": a, "left": left, "cap": cap, "ts": ts}
                  for a, left, cap, ts in db.execute("SELECT api, left, cap, ts FROM limits ORDER BY api")]
        since = db.execute("SELECT MIN(ts) FROM calls").fetchone()[0]
        recent = [{"ts": ts, "api": a, "ok": ok == 1, "held": ok < 0, "why": reason or ""}
                  for ts, a, ok, reason in db.execute("SELECT ts, api, ok, reason FROM calls ORDER BY ts DESC LIMIT 12")]
    return {"range": span, "width": width, "buckets": starts,
            "groups": GROUPS, "series": series, "detail": sorted(detail.values(), key=lambda r: -r["calls"]),
            "limits": limits, "today": today, "recent": recent, "since": since}
