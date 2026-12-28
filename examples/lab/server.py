"""Loopback-only HTTP lab server for the ReconForge 1.0 walkthrough.

This is a tiny, dependency-free target used to demonstrate authorized active
scanning, content discovery, and report comparison without touching the
internet. It binds to loopback only. Start it with ``--admin`` for the second
scan in the walkthrough to introduce a new ``/admin`` path.
"""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

_HOME = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>ReconForge Lab</title>
<link rel="stylesheet" href="/static/app.css"></head>
<body><h1>ReconForge loopback lab</h1>
<p><a href="/about">About this lab</a></p>
</body></html>
"""

_ABOUT = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>About the lab</title></head>
<body><h1>About</h1>
<p>Offline target for the ReconForge walkthrough.</p>
<p><a href="/">Home</a></p>
</body></html>
"""

_ADMIN = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Lab Admin</title></head>
<body><h1>Administrative console</h1>
<p>Added for the second walkthrough scan.</p>
</body></html>
"""

_CSS = "body { font-family: sans-serif; margin: 2rem; }\n"
_NOT_FOUND = "not found\n"


class LabHTTPServer(ThreadingHTTPServer):
    """HTTP server carrying the walkthrough's admin-path toggle."""

    allow_reuse_address = True
    daemon_threads = True
    admin_enabled = False


class LabRequestHandler(BaseHTTPRequestHandler):
    """Serve the fixed walkthrough site and never expose stateful writes."""

    server: LabHTTPServer
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "nginx/1.24.0"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self._handle_get(send_body=False)

    def do_GET(self) -> None:
        self._handle_get(send_body=True)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _handle_get(self, *, send_body: bool) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self._respond(HTTPStatus.OK, "text/html; charset=utf-8", _HOME, send_body)
        elif path == "/about":
            self._respond(HTTPStatus.OK, "text/html; charset=utf-8", _ABOUT, send_body)
        elif path == "/robots.txt":
            host = self.headers.get("Host") or "127.0.0.1:8080"
            body = f"User-agent: *\nDisallow: /private\nSitemap: http://{host}/sitemap.xml\n"
            self._respond(HTTPStatus.OK, "text/plain; charset=utf-8", body, send_body)
        elif path == "/sitemap.xml":
            host = self.headers.get("Host") or "127.0.0.1:8080"
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>http://{host}/</loc></url>"
                f"<url><loc>http://{host}/about</loc></url>"
                "</urlset>"
            )
            self._respond(HTTPStatus.OK, "application/xml; charset=utf-8", body, send_body)
        elif path == "/static/app.css":
            self._respond(HTTPStatus.OK, "text/css; charset=utf-8", _CSS, send_body)
        elif path == "/admin" and self.server.admin_enabled:
            self._respond(HTTPStatus.OK, "text/html; charset=utf-8", _ADMIN, send_body)
        else:
            self._respond(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", _NOT_FOUND, send_body)

    def _respond(
        self,
        status: HTTPStatus,
        content_type: str,
        body: str,
        send_body: bool,
    ) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        if content_type.startswith("text/html"):
            self.send_header("X-Powered-By", "PHP/8.2.1")
        self.end_headers()
        if send_body:
            self.wfile.write(payload)


def run_server(*, host: str = "127.0.0.1", port: int = 8080, admin: bool = False) -> None:
    """Run the lab server until interrupted."""

    server = LabHTTPServer((host, port), LabRequestHandler)
    server.admin_enabled = admin
    address, bound_port = server.server_address[:2]
    print(f"lab server listening on http://{address}:{bound_port}/ (admin={admin})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "::1", "localhost"])
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--admin",
        action="store_true",
        help="serve /admin with 200 (off by default for baseline scans)",
    )
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, admin=args.admin)


if __name__ == "__main__":
    main()
