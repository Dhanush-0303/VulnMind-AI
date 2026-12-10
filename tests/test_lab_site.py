"""The practice site must stay on loopback and keep its intentional weaknesses."""

from __future__ import annotations

import http.client
import threading

from lab.demo_site import HOST, make_server


def test_demo_site_is_loopback_only_and_weak() -> None:
    assert HOST == "127.0.0.1"
    server = make_server(port=0)  # port 0 = let the OS pick a free port
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection(HOST, port, timeout=5)
        conn.request("GET", "/search?q=abc")
        response = conn.getresponse()
        body = response.read().decode()
        assert response.status == 200
        assert "abc" in body
        assert response.getheader("X-Frame-Options") is None  # intentionally missing
        assert "DemoServer" in response.getheader("Server")
    finally:
        server.shutdown()
        server.server_close()


def test_idle_connection_does_not_block_other_requests() -> None:
    """A browser's idle spare connection must not stall a scanner (ZAP)."""
    import socket

    server = make_server(port=0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    idle = socket.create_connection((HOST, port))  # connects, sends nothing
    try:
        conn = http.client.HTTPConnection(HOST, port, timeout=3)
        conn.request("GET", "/")
        assert conn.getresponse().status == 200
    finally:
        idle.close()
        server.shutdown()
        server.server_close()
        