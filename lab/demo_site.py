"""A tiny, DELIBERATELY WEAK practice website for testing scanners like OWASP ZAP.

Safety:
    * It only ever listens on 127.0.0.1 (your own computer). The address is
      fixed in the code on purpose - do not change it and never expose it.
    * The weaknesses are intentional: missing security headers, a version
      banner, a cookie without protection flags, and a search page that
      echoes input without escaping (reflected cross-site scripting).

Run:   python lab\\demo_site.py
Stop:  Ctrl+C
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"  # loopback only - never change this
PORT = 8000

PAGES = {
    "/": (
        "<html><head><title>VulnMind Demo Site</title></head><body>"
        "<h1>VulnMind practice site</h1>"
        '<p><a href="/about">About</a> | '
        '<a href="/search?q=hello">Search</a></p>'
        '<form action="/search" method="get">'
        '<input name="q"><input type="submit" value="Search"></form>'
        "</body></html>"
    ),
    "/about": "<html><body><h1>About</h1><p>A deliberately weak demo.</p><a href='/'>Home</a></body></html>",
}


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "DemoServer/1.0"  # intentionally reveals a version banner

    def do_GET(self) -> None:  # noqa: N802 (name required by http.server)
        parsed = urlparse(self.path)
        if parsed.path == "/search":
            query = parse_qs(parsed.query).get("q", [""])[0]
            # INTENTIONAL WEAKNESS: input is echoed without escaping.
            body = f"<html><body><h1>Results</h1><p>You searched for: {query}</p></body></html>"
            status = 200
        elif parsed.path in PAGES:
            body, status = PAGES[parsed.path], 200
        else:
            body, status = "<html><body><h1>Not found</h1></body></html>", 404

        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        # INTENTIONAL WEAKNESS: cookie without HttpOnly / Secure / SameSite.
        self.send_header("Set-Cookie", "session=demo123; Path=/")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        print(f"[demo-site] {self.address_string()} {format % args}")


def make_server(port: int = PORT) -> ThreadingHTTPServer:
    """Create a multi-threaded server bound to loopback only."""
    server = ThreadingHTTPServer((HOST, port), DemoHandler)
    server.daemon_threads = True  # idle connections must not keep the app alive
    return server


if __name__ == "__main__":
    server = make_server()
    print(f"Demo site running at http://{HOST}:{PORT}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
        