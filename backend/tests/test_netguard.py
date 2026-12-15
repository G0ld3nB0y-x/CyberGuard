import ipaddress
import socket

import pytest

from app.core import netguard
from app.core.config import get_settings
from app.core.netguard import BlockedTarget, blocked_reason, resolve_public, safe_http_get

BLOCKED = [
    "127.0.0.1", "127.1.2.3", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "169.254.0.1",
    "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "::1", "::", "fe80::1",
    "fc00::1", "fd12:3456::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
    "64:ff9b::7f00:1", "2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
]
ALLOWED = ["8.8.8.8", "1.1.1.1", "41.82.0.1", "2606:4700:4700::1111"]


@pytest.mark.parametrize("ip", BLOCKED)
def test_blocked_addresses(ip):
    assert blocked_reason(ipaddress.ip_address(ip), allow_private=False), ip


@pytest.mark.parametrize("ip", ALLOWED)
def test_public_addresses_allowed(ip):
    assert blocked_reason(ipaddress.ip_address(ip), allow_private=False) is None


def test_internal_mode_allows_private_but_never_loopback_or_metadata():
    p = lambda s: ipaddress.ip_address(s)  # noqa: E731
    assert blocked_reason(p("10.1.2.3"), allow_private=True) is None
    assert blocked_reason(p("192.168.0.9"), allow_private=True) is None
    for ip in ("127.0.0.1", "169.254.169.254", "::1", "fd00:ec2::254", "::ffff:127.0.0.1"):
        assert blocked_reason(p(ip), allow_private=True), ip


def _fake_dns(monkeypatch, addrs):
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **kw: [
        (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addrs])


def test_resolver_rejects_names_pointing_inside(monkeypatch):
    _fake_dns(monkeypatch, ["127.0.0.1"])
    with pytest.raises(BlockedTarget):
        resolve_public("evil.example.com", 80)


def test_resolver_rejects_mixed_answers(monkeypatch):
    _fake_dns(monkeypatch, ["8.8.8.8", "169.254.169.254"])  # rebinding-style: one good, one metadata
    with pytest.raises(BlockedTarget):
        resolve_public("sneaky.example.com", 80)


def test_resolver_accepts_public(monkeypatch):
    _fake_dns(monkeypatch, ["8.8.8.8"])
    assert resolve_public("ok.example.com", 80) == ["8.8.8.8"]


def test_connection_is_pinned_to_validated_ip_not_hostname(monkeypatch):
    """DNS rebinding: after validation we must connect to the validated IP, never re-resolve the name."""
    seen = []

    class Boom(Exception):
        pass

    def fake_connect(addr, timeout=None):
        seen.append(addr)
        raise OSError("stop here")

    monkeypatch.setattr(socket, "create_connection", fake_connect)
    with pytest.raises(BlockedTarget):
        safe_http_get("rebind.example.com", 80, False, "/x", resolver=lambda h, p: ["8.8.8.8"])
    assert seen == [("8.8.8.8", 80)]


def test_localhost_server_is_unreachable_through_the_guard():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # pragma: no cover - must never be reached
            self.send_response(200); self.end_headers(); self.wfile.write(b"secret")
        def log_message(self, *a): pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for host in ("127.0.0.1", "localhost"):
            with pytest.raises(BlockedTarget):
                safe_http_get(host, srv.server_port, False, "/")
    finally:
        srv.shutdown()


def test_http_get_parses_response_without_following_redirect(monkeypatch):
    class FakeSock:
        def __init__(self, payload): self.payload, self.sent = payload, b""
        def settimeout(self, t): pass
        def sendall(self, d): self.sent += d
        def recv(self, n):
            out, self.payload = self.payload[:n], self.payload[n:]
            return out
        def __enter__(self): return self
        def __exit__(self, *a): return False

    sock = FakeSock(b"HTTP/1.0 301 Moved\r\nLocation: http://127.0.0.1/\r\n\r\n")
    monkeypatch.setattr(socket, "create_connection", lambda addr, timeout=None: sock)
    res = safe_http_get("a.example.com", 80, False, "/p", resolver=lambda h, p: ["8.8.8.8"])
    assert res.status == 301 and b"Host: a.example.com" in sock.sent and sock.sent.startswith(b"GET /p HTTP/1.0")
    assert get_settings().verification_timeout_seconds > 0 and netguard.BlockedTarget
