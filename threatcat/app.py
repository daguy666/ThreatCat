"""threatcat web app. Listens on this computer only, unless THREATCAT_HOST=0.0.0.0."""
from __future__ import annotations

import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from lookup import TIError, lookup
from sources import api_key as setting

# 0.0.0.0 lets other devices on your network use it. There is no password.
HOST, PORT = setting("THREATCAT_HOST") or "127.0.0.1", 8765
PAGE = Path(__file__).with_name("index.html")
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
    def do_GET(self) -> None:
        # Refuse other Host names so a website cannot reach this server by DNS rebinding.
        if not allowed_host(self.headers.get("Host") or ""):
            return self._send(403, "text/plain", b"forbidden")
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "text/html; charset=utf-8", PAGE.read_bytes())
        if url.path == "/logo.webp":
            return self._send(200, "image/webp", LOGO.read_bytes())
        if url.path == "/soc.svg":
            return self._send(200, "image/svg+xml", SOC.read_bytes())
        if url.path == "/favicon.svg":
            return self._send(200, "image/svg+xml", PAGE.with_name("favicon.svg").read_bytes())
        if url.path in ("/favicon.ico", "/icon.png"):
            name, ctype = ("threatcat.ico", "image/x-icon") if url.path.endswith("ico") else ("icon.png", "image/png")
            return self._send(200, ctype, PAGE.with_name(name).read_bytes())
        if url.path == "/report.js":
            return self._send(200, "text/javascript; charset=utf-8", PAGE.with_name("report.js").read_bytes())
        if url.path == "/api/config":
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            # a client ID only names the app to Google; it is not a secret
            return self._json(200, {"google_client_id": setting("GOOGLE_CLIENT_ID")})
        if url.path == "/api/lookup":
            # A custom header cannot be sent cross-site without permission, so other
            # pages cannot spend your API quota.
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            query = parse_qs(url.query)
            try:
                return self._json(200, lookup(query.get("q", [""])[0][:2000], "as_typed" in query))
            except TIError as exc:
                return self._json(400, {"error": str(exc)})
        self._send(404, "text/plain", b"not found")

    def log_message(self, *args) -> None:
        """No request log: it would record what you searched, and there is no console when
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
    print(f"threatcat is running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
