"""Nothing here may publish a scan. A public urlscan.io scan shows the page to the whole world.

Looking something up only searches existing scans. The only code that submits one is
threatcat/urlscan_scan.py, and it must send "visibility": "private".
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "threatcat"))

import sources  # noqa: E402
import urlscan_scan  # noqa: E402


def test_only_one_file_can_submit() -> None:
    files = [p for folder in ("threatcat", "server", "tools")
             for p in (ROOT / folder).rglob("*") if p.suffix in (".py", ".js", ".html", ".ps1")]
    found = sorted(p.name for p in files if "api/v1/scan" in p.read_text(encoding="utf-8", errors="ignore").lower()
                   and p.name not in ("app.py", "scan.js"))  # those use ThreatCat's own /api/scan
    assert found == ["urlscan_scan.py"], f"scan submission in unexpected files: {found}"
    for name in ("app.py", "scan.js"):
        assert "urlscan.io/api" not in (ROOT / "threatcat" / name).read_text(encoding="utf-8"), name
    code = (ROOT / "threatcat" / "urlscan_scan.py").read_text(encoding="utf-8")
    assert '"public"' not in code and '"unlisted"' not in code


def test_submission_is_private() -> None:
    sent = []

    class Reply:
        status_code = 200

        def json(self):
            return {"uuid": "00000000-0000-0000-0000-000000000000"}

    real = urlscan_scan.httpx.post
    urlscan_scan.httpx.post = lambda url, **kwargs: sent.append((url, kwargs["json"])) or Reply()
    try:
        urlscan_scan.submit("https://example.com/a?b=c", "not-a-real-key")
    finally:
        urlscan_scan.httpx.post = real
    assert sent == [("https://urlscan.io/api/v1/scan",
                     {"url": "https://example.com/a?b=c", "visibility": "private"})], sent


def test_lookup_only_searches() -> None:
    calls = []
    real = sources.get
    sources.get = lambda url, **kwargs: calls.append(url) or {"results": [], "total": 0}
    try:
        for kind, value in (("domain", "example.com"), ("ip", "8.8.8.8")):
            sources.urlscan(kind, value, [], "")
    finally:
        sources.get = real
    assert calls == ["https://urlscan.io/api/v1/search/"] * 2, calls


if __name__ == "__main__":
    test_only_one_file_can_submit()
    test_submission_is_private()
    test_lookup_only_searches()
    print("urlscan check passed: lookups only search, and scans are private")
