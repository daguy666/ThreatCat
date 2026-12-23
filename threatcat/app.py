"""threatcat web app. Listens on this computer only."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from lookup import TIError, lookup

HOST, PORT = "127.0.0.1", 8765
PAGE = Path(__file__).with_name("index.html")
LOGO = Path(__file__).with_name("logo.webp")
SOC = Path(__file__).with_name("soc.svg")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        # Refuse other Host names so a website cannot reach this server by DNS rebinding.
        if self.headers.get("Host") not in (f"127.0.0.1:{PORT}", f"localhost:{PORT}"):
            return self._send(403, "text/plain", b"forbidden")
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "text/html; charset=utf-8", PAGE.read_bytes())
        if url.path == "/logo.webp":
            return self._send(200, "image/webp", LOGO.read_bytes())
        if url.path == "/soc.svg":
            return self._send(200, "image/svg+xml", SOC.read_bytes())
        if url.path == "/api/lookup":
            # A custom header cannot be sent cross-site without permission, so other
            # pages cannot spend your API quota.
            if self.headers.get("X-Threatcat") != "1":
                return self._json(403, {"error": "forbidden"})
            try:
                return self._json(200, lookup(parse_qs(url.query).get("q", [""])[0][:2000]))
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
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print(f"threatcat is running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
