"""Private urlscan.io scans, started only by the scan button.

Visibility is always private: a public scan would show the page to the whole world.
tests/test_urlscan_private.py fails if that changes.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from recommend import recommend
from sources import TIError, clean, day, result

API = "https://urlscan.io"
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def target(text: str) -> str:
    """The URL to scan. Refuses anything that is not a public web address."""
    url = text if re.match(r"https?://", text, re.I) else f"http://{f'[{text}]' if ':' in text else text}/"
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        raise TIError("that does not look like a web address") from None
    if parts.username or parts.password:
        raise TIError("remove the username and password from the link first")
    try:
        public = ipaddress.ip_address(host).is_global
    except ValueError:
        public = "." in host and not host.endswith((".local", ".lan", ".internal", ".localhost", ".home.arpa"))
    if not public or len(url) > 2000 or any(c.isspace() for c in url):
        raise TIError("only public web addresses can be scanned")
    return url


def _call(method: str, path: str, key: str, **kwargs: Any) -> httpx.Response:
    if not key:
        raise TIError("add URLSCAN_API_KEY to your .env file to scan")
    try:
        r = getattr(httpx, method)(API + path, headers={"API-Key": key}, timeout=30, **kwargs)
    except httpx.HTTPError as exc:
        raise TIError(f"could not reach urlscan.io ({type(exc).__name__})") from None
    if r.status_code == 429:
        raise TIError("urlscan.io scan limit reached; wait before trying again")
    if r.status_code in (401, 403):
        raise TIError(f"urlscan.io returned {r.status_code}: check the API key")
    return r


def _check(uuid: str) -> str:
    if not _UUID.fullmatch(uuid):
        raise TIError("that is not a scan ID")
    return uuid


def submit(text: str, key: str) -> str:
    """Start a private scan and return its ID."""
    r = _call("post", "/api/v1/scan", key, json={"url": target(text), "visibility": "private"})
    if r.status_code != 200:
        try:
            why = clean(r.json().get("message"), 150)
        except ValueError:
            why = ""
        raise TIError(f"urlscan.io would not scan this (HTTP {r.status_code}) {why}".strip())
    return _check(str(r.json().get("uuid", "")))


def fetch(uuid: str, key: str) -> dict[str, Any] | None:
    """The finished scan as a result card, or None while it is still running."""
    r = _call("get", f"/api/v1/result/{_check(uuid)}/", key)
    if r.status_code == 404:
        return None
    if r.status_code == 410:
        raise TIError("urlscan.io deleted this scan")
    if r.status_code != 200:
        raise TIError(f"urlscan.io returned HTTP {r.status_code}")
    return card(r.json(), uuid)


# the reasons urlscan.io itself gives when a page will not load
WHY_FAILED = ["The site could not be contacted (DNS or generic network issues)",
              "The site uses insecure TLS (weak ciphers e.g.)",
              "The site requires HTTP authentication"]


def _footer(uuid: str) -> dict[str, str]:
    return {"logo": f"{API}/favicon.ico", "url": f"{API}/result/{uuid}/", "label": "Open the scan (sign in to urlscan.io)"}


def card(d: dict[str, Any], uuid: str) -> dict[str, Any]:
    page = d.get("page") or {}
    if not page.get("status"):  # nothing answered, so there is no page to judge and no screenshot
        out = result(facts=[("Scanned", day((d.get("task") or {}).get("time"))), ("Visibility", "private")])
        return {"title": "urlscan.io private scan", "ok": True, **out, "actions": None, "footer": _footer(uuid),
                "failed": "urlscan.io could not scan this website", "reasons": WHY_FAILED}
    verdicts = d.get("verdicts") or {}
    overall, ours = verdicts.get("overall") or {}, verdicts.get("urlscan") or {}
    score = ours.get("score") or 0
    flag = None
    if overall.get("malicious"):
        flag = ("bad", "urlscan.io judged the page malicious", "Do not visit it.")
    elif score > 0:
        flag = ("warn", f"urlscan.io score {score} of 100", "The scan saw something suspicious.")
    out = result(
        flag=flag,
        clean_bill=not flag,
        facts=[("Final address", clean(page.get("url"), 500)), ("Page title", clean(page.get("title"), 200)),
               ("HTTP status", clean(page.get("status"), 10)), ("IP address", clean(page.get("ip"), 60)),
               ("Country", clean(page.get("country"), 10)), ("Network", clean(page.get("asnname"), 100)),
               ("Server", clean(page.get("server"), 80)), ("Certificate issuer", clean(page.get("tlsIssuer"), 100)),
               ("Certificate age (days)", str(page.get("tlsAgeDays", ""))),
               ("Scanned", day((d.get("task") or {}).get("time"))), ("Visibility", "private")],
        chips=[("Categories", [clean(c, 40) for c in ours.get("categories") or []]),
               ("Looks like", [clean(b.get("name"), 60) for b in ours.get("brands") or []])],
    )
    return {"title": "urlscan.io private scan", "ok": True, **out, "scan_id": uuid,
            "actions": recommend("url", {"level": flag[0], "title": flag[1]}) if flag else None,
            "footer": _footer(uuid)}


def screenshot(uuid: str, key: str) -> bytes | None:
    r = _call("get", f"/screenshots/{_check(uuid)}.png", key, follow_redirects=True)
    return r.content if r.status_code == 200 and r.content.startswith(b"\x89PNG") else None
