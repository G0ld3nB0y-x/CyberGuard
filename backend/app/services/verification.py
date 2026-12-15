"""Ownership verification: DNS TXT and HTTP file challenges (manual authorization lives in the router)."""
import re

import dns.exception
import dns.resolver

from app.core.config import get_settings
from app.core.netguard import BlockedTarget, safe_http_get
from app.models import Asset
from app.services.targets import normalize

CHALLENGE_LABEL = "_cyberguard-challenge"
WELL_KNOWN = "/.well-known/cyberguard-verification.txt"
VALUE_PREFIX = "cyberguard-verification="


def _target(asset: Asset):
    return normalize(asset.type, asset.value)


def supported_methods(asset: Asset) -> list[str]:
    t = _target(asset)
    return ["http_file", "manual"] if t.is_ip else ["dns_txt", "http_file", "manual"]


def instructions(asset: Asset, method: str, token: str) -> dict | None:
    t = _target(asset)
    if method == "dns_txt":
        return {"kind": "dns_txt", "record_type": "TXT", "record_name": f"{CHALLENGE_LABEL}.{t.host}",
                "record_value": f"{VALUE_PREFIX}{token}"}
    if method == "http_file":
        if asset.type == "web_app":
            origin = asset.value.split("://", 1)[0] + "://" + asset.value.split("://", 1)[1].split("/", 1)[0]
        else:
            origin = f"http://{t.host}"
        return {"kind": "http_file", "url": f"{origin}{WELL_KNOWN}", "content": token}
    return None


def lookup_txt(name: str) -> list[str]:
    """TXT strings for `name`. Isolated so tests can replace it."""
    resolver = dns.resolver.Resolver()
    custom = [r.strip() for r in get_settings().dns_resolvers.split(",") if r.strip()]
    if custom:
        resolver.nameservers = custom
    resolver.lifetime = get_settings().verification_timeout_seconds
    answers = resolver.resolve(name, "TXT")
    return ["".join(part.decode("utf-8", "replace") for part in rdata.strings) for rdata in answers]


def check_dns(asset: Asset, token: str) -> tuple[bool, str | None]:
    t = _target(asset)
    if t.is_ip:
        return False, "Un TXT DNS ne s'applique pas à une adresse IP."
    name = f"{CHALLENGE_LABEL}.{t.host}"
    try:
        values = lookup_txt(name)
    except dns.resolver.NXDOMAIN:
        return False, f"Enregistrement TXT introuvable : {name}"
    except dns.resolver.NoAnswer:
        return False, f"Aucun enregistrement TXT sur {name}"
    except (dns.exception.Timeout, dns.resolver.NoNameservers):
        return False, "Le serveur DNS n'a pas répondu à temps. Réessayez dans quelques minutes."
    except dns.exception.DNSException:
        return False, "Erreur lors de la requête DNS."
    expected = f"{VALUE_PREFIX}{token}"
    if any(v.strip() == expected for v in values):
        return True, None
    return False, "L'enregistrement TXT existe mais sa valeur ne correspond pas."


def _http_attempts(asset: Asset) -> list[tuple[str, int, bool, str]]:
    t = _target(asset)
    if asset.type == "web_app":
        return [(t.host, t.port or 80, t.scheme == "https", WELL_KNOWN)]
    attempts = [(t.host, 443, True, WELL_KNOWN), (t.host, 80, False, WELL_KNOWN)]
    return attempts[1:] if t.is_ip else attempts  # no valid TLS certificate for a bare IP


def check_http(asset: Asset, token: str) -> tuple[bool, str | None]:
    last = "Fichier de vérification introuvable."
    for host, port, tls, path in _http_attempts(asset):
        try:
            res = safe_http_get(host, port, tls, path)
        except BlockedTarget as e:
            last = str(e)
            continue
        if res.status != 200:
            last = f"Le serveur a répondu {res.status} pour {path}"
            continue
        body = res.body.strip()
        if body == token or body == f"{VALUE_PREFIX}{token}" or re.fullmatch(rf"{re.escape(token)}\s*", body):
            return True, None
        last = "Le fichier existe mais son contenu ne correspond pas."
    return False, last
