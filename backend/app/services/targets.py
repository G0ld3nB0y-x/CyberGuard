"""Validation and normalisation of asset values (domain, subdomain, IP, web application)."""
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.netguard import BlockedTarget, assert_public_ip, parse_ip

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_RESERVED_TLDS = {"localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp",
                  "invalid", "test", "example", "onion", "arpa"}
MAX_PATH = 200


class InvalidAsset(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    value: str          # canonical value stored in DB
    host: str | None    # hostname or IP literal (None never happens today)
    is_ip: bool
    scheme: str | None = None
    port: int | None = None
    path: str = ""


def _hostname(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if not host or len(host) > 253:
        raise InvalidAsset("Nom de domaine invalide.")
    try:
        host = host.encode("idna").decode("ascii")  # internationalised names -> punycode
    except UnicodeError:
        raise InvalidAsset("Nom de domaine invalide.") from None
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidAsset("Nom de domaine invalide (ex. exemple.sn).")
    if labels[-1] in _RESERVED_TLDS or labels[-1].isdigit():
        raise InvalidAsset("Ce nom de domaine n'est pas public.")
    return host


def _ip(raw: str) -> str:
    ip = parse_ip(raw)
    if ip is None:
        raise InvalidAsset("Adresse IP invalide.")
    try:
        assert_public_ip(ip)
    except BlockedTarget as e:
        raise InvalidAsset(str(e)) from None
    return str(ip)


def normalize(asset_type: str, raw: str) -> Target:
    raw = raw.strip()
    if asset_type == "domain":
        host = _hostname(raw)
        return Target(host, host, False)
    if asset_type == "subdomain":
        host = _hostname(raw)
        if host.count(".") < 2:
            raise InvalidAsset("Un sous-domaine comporte au moins trois niveaux (ex. app.exemple.sn).")
        return Target(host, host, False)
    if asset_type == "ip":
        ip = _ip(raw)
        return Target(ip, ip, True)
    if asset_type == "web_app":
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise InvalidAsset("URL invalide : utilisez http:// ou https://.")
        if parts.username or parts.password:
            raise InvalidAsset("Les identifiants dans l'URL ne sont pas autorisés.")
        if parts.query or parts.fragment:
            raise InvalidAsset("L'URL ne doit contenir ni paramètres ni fragment.")
        try:
            port = parts.port
        except ValueError:
            raise InvalidAsset("Port invalide.") from None
        host_raw = parts.hostname
        is_ip = parse_ip(host_raw) is not None
        host = _ip(host_raw) if is_ip else _hostname(host_raw)
        default = 443 if parts.scheme == "https" else 80
        if port == default:
            port = None
        path = parts.path.rstrip("/")
        if len(path) > MAX_PATH or any(c.isspace() for c in path):
            raise InvalidAsset("Chemin d'URL invalide.")
        shown = f"[{host}]" if ":" in host else host
        value = f"{parts.scheme}://{shown}{':' + str(port) if port else ''}{path}"
        return Target(value, host, is_ip, parts.scheme, port or default, path)
    raise InvalidAsset("Type d'actif inconnu.")


def host_of(asset_type: str, value: str) -> str | None:
    """Hostname of a stored asset value (used for subdomain inheritance)."""
    if asset_type == "ip":
        return None
    try:
        t = normalize(asset_type, value)
    except InvalidAsset:
        return None
    return None if t.is_ip else t.host
