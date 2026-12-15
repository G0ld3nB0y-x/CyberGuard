"""Outbound network safety (SSRF / DNS-rebinding protection).

Every outbound connection CyberGuard makes on behalf of a user (ownership verification now,
scanners in Phase 3) must go through this module:

* the destination IP is validated against a deny-list (loopback, private, link-local,
  cloud metadata, CGNAT, multicast, reserved, NAT64/6to4/Teredo, IPv4-mapped IPv6...);
* hostnames are resolved ONCE by us, EVERY returned address must be public (a mixed answer is
  rejected), and the connection is then made to that validated IP (pinning), never to the
  hostname again, which defeats DNS rebinding;
* redirects are never followed, responses are size- and time-limited.
"""
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass

from app.core.config import get_settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class BlockedTarget(ValueError):
    """Raised when a destination is not allowed. The message is safe to show to users."""


# Blocked in EVERY mode, even internal deployments.
_ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8", "fd00:ec2::/32",  # AWS IPv6 metadata range
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",     # NAT64, 6to4, Teredo
)]


def _unwrap(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def blocked_reason(ip: IPAddress, allow_private: bool | None = None) -> str | None:
    """Return why `ip` must not be contacted, or None if it is allowed."""
    if allow_private is None:
        allow_private = get_settings().internal_deployment_mode
    ip = _unwrap(ip)
    if any(ip in net for net in _ALWAYS_BLOCKED):
        return "adresse locale, de bouclage, de métadonnées ou réservée"
    if ip.is_global:
        return None
    if allow_private and ip.is_private and not (ip.is_loopback or ip.is_link_local):
        return None  # RFC1918 / ULA, only in explicit internal deployment mode
    return "adresse privée ou non routable"


def parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def assert_public_ip(ip: IPAddress, allow_private: bool | None = None) -> None:
    reason = blocked_reason(ip, allow_private)
    if reason:
        raise BlockedTarget(f"Cible refusée : {reason}.")


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve `host` and return validated IPs. Rejects the whole answer if ANY address is blocked."""
    literal = parse_ip(host)
    if literal is not None:
        assert_public_ip(literal)
        return [str(literal)]
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise BlockedTarget("Le nom de domaine ne se résout pas.") from None
    ips: list[str] = []
    for *_, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        assert_public_ip(ip)
        if str(ip) not in ips:
            ips.append(str(ip))
    if not ips:
        raise BlockedTarget("Le nom de domaine ne se résout pas.")
    return ips


@dataclass
class HttpResult:
    status: int
    body: str


def safe_http_get(host: str, port: int, tls: bool, path: str, *, max_bytes: int = 4096,
                  resolver=resolve_public) -> HttpResult:
    """GET without redirects to a validated, pinned IP. HTTP/1.0 avoids chunked encoding."""
    timeout = get_settings().verification_timeout_seconds
    deadline = time.monotonic() + timeout * 2
    ips = resolver(host, port)  # validated list: connect to THESE, never re-resolve `host`
    last: Exception | None = None
    for ip in ips:
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
            sock.settimeout(timeout)
            if tls:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            with sock:
                default = 443 if tls else 80
                host_hdr = f"[{host}]" if ":" in host else host
                if port != default:
                    host_hdr += f":{port}"
                sock.sendall((f"GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: CyberGuard-Verifier/1.0\r\n"
                              "Accept: text/plain\r\nConnection: close\r\n\r\n").encode())
                data = b""
                while len(data) < max_bytes + 2048 and time.monotonic() < deadline:
                    chunk = sock.recv(2048)
                    if not chunk:
                        break
                    data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            parts = head.split(b"\r\n", 1)[0].split(b" ")
            if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
                raise OSError("réponse HTTP invalide")
            return HttpResult(int(parts[1]), body[:max_bytes].decode("utf-8", "replace"))
        except (OSError, ValueError, ssl.SSLError) as e:
            last = e
    raise BlockedTarget(f"Connexion impossible ({type(last).__name__}).") if last else BlockedTarget("Connexion impossible.")
