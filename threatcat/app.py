"""threatcat web app. Listens on this computer only, unless THREATCAT_HOST=0.0.0.0."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from lookup import TIError, lookup, parse_hash
import behaviour
import history
import urlscan_scan
import usage
import vt_quota
from sources import api_key as setting
from sources import otx_pulse

# 0.0.0.0 lets other devices on your network use it. There is no password.
HOST, PORT = setting("THREATCAT_HOST") or "127.0.0.1", 8765
PAGE = Path(__file__).with_name("index.html")
STARTED = time.time()


def page_version() -> str:
    """Changes whenever the page or its scripts change on disk."""
    digest = hashlib.sha256()
    for path in sorted([PAGE, *PAGE.parent.glob("*.js")]):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def needs_restart() -> bool:
    """True if Python code changed after the server started; it keeps running the old code."""
    folders = (PAGE.parent, PAGE.parent.parent / "server")
    return any(p.stat().st_mtime > STARTED for folder in folders for p in folder.glob("*.py"))
LOGO = Path(__file__).with_name("logo.webp")
SOC = Path(__file__).with_name("soc.svg")


def allowed_host(header: str) -> bool:
    """Only this computer's own names and private addresses. A website using DNS
    rebinding arrives under its own domain name, so it is refused."""
    name, _, port = header.rpartition(":")
    if port != str(PORT):
        return False
    me = socket.gethostname().lower()
    if name.lower() in ("localhost", me, f"{me}.local"):
        return True
    try:
        return ipaddress.ip_address(name).is_private
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    def _may_scan(self) -> bool:
        """Scans send a link out under your account, so only this PC may start or read them."""
        return (allowed_host(self.headers.get("Host") or "") and self.headers.get("X-Threatcat") == "1"
                and self.client_address[0] in ("127.0.0.1", "::1"))

    def _scan_get(self, path: str, scan_id: str) -> None:
        if not self._may_scan():
            return self._json(403, {"error": "Scanning only works on the PC that runs ThreatCat."})
        key = setting("URLSCAN_API_KEY")
        try:
            if path == "/api/screenshot":
                image = urlscan_scan.screenshot(scan_id, key)
                return self._send(200, "image/png", image) if image else self._json(404, {"error": "no screenshot"})
            card = urlscan_scan.fetch(scan_id, key)
            return self._json(200, {"card": card})
        except TIError as exc:
            return self._json(400, {"error": str(exc)})

    def do_POST(self) -> None:
        used = urlsplit(self.path)
        if used.path == "/api/drive-used" and self._may_scan():
            query = parse_qs(used.query)
            ok, status = query.get("ok") == ["1"], query.get("status", [""])[0]
            usage.record("Google Drive", ok, reason=None if ok or not status.isdigit() else usage.why_failed(int(status)))
            return self._json(200, {})
        if self.path != "/api/scan" or not self._may_scan():
            return self._json(403, {"error": "Scanning only works on the PC that runs ThreatCat."})
        try:
            size = min(int(self.headers.get("Content-Length") or 0), 8192)
            url = str(json.loads(self.rfile.read(size))["url"])
            self._json(200, {"id": urlscan_scan.submit(url, setting("URLSCAN_API_KEY"))})
        except TIError as exc:
            self._json(400, {"error": str(exc)})
        except (ValueError, KeyError, TypeError):
            self._json(400, {"error": "bad request"})

    def do_GET(self) -> None:
        # Refuse other Host names so a website cannot reach this server by DNS rebinding.
        if not allowed_host(self.headers.get("Host") or ""):
            return self._send(403, "text/plain", b"forbidden")
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "text/html; charset=utf-8", PAGE.read_bytes().replace(b"__VERSION__", page_version().encode()))
        if url.path == "/logo.webp":
            return self._send(200, "image/webp", LOGO.read_bytes())
        if url.path == "/soc.svg":
            return self._send(200, "image/svg+xml", SOC.read_bytes())
        if url.path == "/favicon.svg":
            return self._send(200, "image/svg+xml", PAGE.with_name("favicon.svg").read_bytes())
        if url.path in ("/favicon.ico", "/icon.png"):
            name, ctype = ("threatcat.ico", "image/x-icon") if url.path.endswith("ico") else ("icon.png", "image/png")
            return self._send(200, ctype, PAGE.with_name(name).read_bytes())
        if url.path == "/scan.js":
            return self._send(200, "text/javascript; charset=utf-8", PAGE.with_name("scan.js").read_bytes())
        if url.path == "/report.js":
            return self._send(200, "text/javascript; charset=utf-8", PAGE.with_name("report.js").read_bytes())
        if url.path == "/api/config":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            # a client ID only names the app to Google; it is not a secret
            return self._json(200, {"google_client_id": setting("GOOGLE_CLIENT_ID")})
        if url.path in ("/api/scan", "/api/screenshot"):
            return self._scan_get(url.path, parse_qs(url.query).get("id", [""])[0])
        if url.path == "/api/behaviour":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            digest = parse_hash(parse_qs(url.query).get("hash", [""])[0])
            if not digest:
                return self._json(400, {"error": "that is not a file hash"})
            try:
                return self._json(200, {"card": behaviour.fetch(digest, setting("VIRUSTOTAL_API_KEY"))})
            except TIError as exc:
                return self._json(400, {"error": str(exc)})
        if url.path == "/investigation":
            return self._send(200, "text/html; charset=utf-8", PAGE.with_name("investigation.html").read_bytes())
        if url.path == "/investigation.js":
            return self._send(200, "text/javascript; charset=utf-8", PAGE.with_name("investigation.js").read_bytes())
        if url.path == "/dashboard":
            return self._send(200, "text/html; charset=utf-8", PAGE.with_name("dashboard.html").read_bytes())
        if url.path == "/dashboard.js":
            return self._send(200, "text/javascript; charset=utf-8", PAGE.with_name("dashboard.js").read_bytes())
        if url.path == "/api/usage":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            query = parse_qs(url.query)
            span = query.get("range", ["24h"])[0]
            try:
                offset = int(query.get("tz", ["0"])[0])
            except ValueError:
                offset = 0
            if span not in usage.RANGES:
                return self._json(400, {"error": "unknown range"})
            return self._json(200, {**usage.summary(span, offset), "virustotal": vt_quota.usage(),
                                    "integrations": usage.status(setting, {"VirusTotal": vt_quota.used_up()}),
                                    "submissions": history.activity(*usage.buckets(span, offset))})
        if url.path == "/api/version":
            return self._json(200, {"page": page_version(), "restart": needs_restart()})
        if url.path == "/api/recent":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"rows": history.recent()})
        if url.path == "/api/pulse":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            pulse_id = parse_qs(url.query).get("id", [""])[0]
            try:
                pulse = otx_pulse(pulse_id)
            except TIError as exc:
                return self._json(400, {"error": str(exc)})
            history.record_pulse(pulse_id, pulse["name"], pulse["total"])
            return self._json(200, pulse)
        if url.path == "/api/pulses":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"rows": history.pulses()})
        if url.path == "/api/lookup":
            # A custom header cannot be sent cross-site without permission, so other
            # pages cannot spend your API quota.
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            query = parse_qs(url.query)
            try:
                result = lookup(query.get("q", [""])[0][:2000], "as_typed" in query)
                if "replay" not in query:  # test runs from the feed must not look like new submissions
                    history.record(result)
                if result.get("value"):
                    result["safe"] = history.safe(result["kind"], result["value"])
                return self._json(200, result)
            except TIError as exc:
                return self._json(400, {"error": str(exc)})
        self._send(404, "text/plain", b"not found")

    def log_message(self, *args) -> None:
        """No request log: it would record searches as typed, and there is no console when
        started from the desktop icon."""

    def _json(self, status: int, body: dict) -> None:
        self._send(status, "application/json", json.dumps(body).encode())

    def _send(self, status: int, ctype: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    usage.install()
    print(f"threatcat is running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
