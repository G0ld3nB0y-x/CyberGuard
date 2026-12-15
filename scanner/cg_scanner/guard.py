"""Outbound destination guard for the scanner (independent copy: defence in depth).

The application validates targets before queueing a job, and the scanner validates AGAIN right before
every connection, so a bug or compromise on either side cannot turn the scanner into an SSRF proxy.
A parity test in the backend suite keeps this table identical to backend/app/core/netguard.py.
"""
import ipaddress
import os
import socket

_ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8", "fd00:ec2::/32",
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",
)]


class Blocked(ValueError):
    pass


def allow_private() -> bool:
    return os.environ.get("SCANNER_ALLOW_PRIVATE", "").lower() in ("1", "true", "yes")


def parse_ip(value: str):
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def blocked_reason(ip, allow_priv: bool | None = None) -> str | None:
    if allow_priv is None:
        allow_priv = allow_private()
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if any(ip in net for net in _ALWAYS_BLOCKED):
        return "local, loopback, metadata or reserved address"
    if ip.is_global:
        return None
    if allow_priv and ip.is_private and not (ip.is_loopback or ip.is_link_local):
        return None
    return "private or non-routable address"


def assert_public(ip_text: str) -> str:
    ip = parse_ip(ip_text)
    if ip is None:
        raise Blocked("not an IP address")
    reason = blocked_reason(ip)
    if reason:
        raise Blocked(reason)
    return str(ip)


def connect_pinned(ip_text: str, port: int, timeout: float) -> socket.socket:
    """Validate then connect to the IP itself (never to a hostname): no DNS rebinding window."""
    ip = assert_public(ip_text)
    if not 1 <= int(port) <= 65535:
        raise Blocked("invalid port")
    return socket.create_connection((ip, int(port)), timeout=timeout)
