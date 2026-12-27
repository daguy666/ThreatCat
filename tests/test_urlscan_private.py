"""Nothing here may publish a scan. A public urlscan.io scan shows the page to the whole world.

ThreatCat only searches scans that already exist. If scan submission is ever added, it must send
"visibility": "private" (never urlscan's default), and this test must be changed to prove it.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "threatcat"))

import sources  # noqa: E402


def test_no_code_can_submit_a_scan() -> None:
    files = [p for folder in ("threatcat", "server", "tools")
             for p in (ROOT / folder).rglob("*") if p.suffix in (".py", ".js", ".html", ".ps1")]
    assert files
    found = [p.name for p in files if "api/v1/scan" in p.read_text(encoding="utf-8", errors="ignore").lower()]
    assert not found, f"urlscan scan submission found in {found}: scans must be private"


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
    test_no_code_can_submit_a_scan()
    test_lookup_only_searches()
    print("urlscan check passed: searches only, nothing is submitted")
