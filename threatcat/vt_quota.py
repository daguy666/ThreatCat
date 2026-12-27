"""Keeps ThreatCat inside the VirusTotal free Public API limits.

Every request is counted *before* it is sent, including ones that end in "not found"
or an error. When a limit is reached the request is refused; nothing waits or retries.
The count only covers ThreatCat: other tools using the same key are not seen.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

PER_MINUTE, PER_DAY, PER_MONTH = 4, 500, 15_500
STATE = Path(__file__).resolve().parent.parent / ".cache" / "vt_quota.json"
_lock = threading.Lock()


class QuotaExceeded(Exception):
    pass


def _load(now: float) -> dict:
    """Current counts, with expired windows dropped."""
    try:
        state = json.loads(STATE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        state = {}
    except (OSError, ValueError):
        # An unreadable count must not be treated as zero.
        raise QuotaExceeded(f"cannot read the VirusTotal usage file, so not sending: {STATE}") from None
    today = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")  # VT resets at 00:00 UTC
    return {
        "recent": [t for t in state.get("recent", []) if now - t < 60],
        "day": today,
        "day_count": state.get("day_count", 0) if state.get("day") == today else 0,
        "month": today[:7],
        "month_count": state.get("month_count", 0) if state.get("month") == today[:7] else 0,
    }


def _save(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, STATE)


def spend(now: float | None = None) -> None:
    """Record one request, or raise QuotaExceeded if it would break a limit."""
    now = time.time() if now is None else now
    with _lock:
        s = _load(now)
        if s["month_count"] >= PER_MONTH:
            raise QuotaExceeded(f"monthly VirusTotal limit reached ({PER_MONTH}); resets next month (UTC)")
        if s["day_count"] >= PER_DAY:
            raise QuotaExceeded(f"daily VirusTotal limit reached ({PER_DAY}); resets at 00:00 UTC")
        if len(s["recent"]) >= PER_MINUTE:
            wait = int(60 - (now - min(s["recent"]))) + 1
            raise QuotaExceeded(f"VirusTotal allows {PER_MINUTE} lookups a minute; try again in {wait} seconds")
        s["recent"].append(now)
        s["day_count"] += 1
        s["month_count"] += 1
        _save(s)


def used_up() -> str:
    """Why nothing more may be sent to VirusTotal today or this month, or ''."""
    try:
        with _lock:
            s = _load(time.time())
    except QuotaExceeded:
        return "Not sending: the VirusTotal usage file cannot be read."
    if s["month_count"] >= PER_MONTH:
        return f"Monthly limit used up: {PER_MONTH} requests. It resets next month (UTC)."
    if s["day_count"] >= PER_DAY:
        return f"Daily limit used up: {PER_DAY} requests. It resets at 00:00 UTC."
    return ""


def usage() -> str:
    with _lock:
        s = _load(time.time())
    return (f"{len(s['recent'])}/{PER_MINUTE} this minute, {s['day_count']}/{PER_DAY} today, "
            f"{s['month_count']}/{PER_MONTH} this month")
