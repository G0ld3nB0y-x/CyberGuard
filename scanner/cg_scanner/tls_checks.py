import datetime as dt
import hashlib
import ssl
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from . import guard

PROTOCOLS = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
             ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]


def _handshake(ip: str, port: int, sni: str | None, verify: bool, timeout: float):
    if verify and sni:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = guard.connect_pinned(ip, port, timeout)
    try:
        tls = ctx.wrap_socket(sock, server_hostname=sni)
    except BaseException:
        sock.close()
        raise
    with tls:
        return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def _cn(name: x509.Name, oid=NameOID.COMMON_NAME) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    return str(attrs[0].value)[:200] if attrs else None


def parse_cert(der: bytes, now: dt.datetime | None = None) -> dict:
    cert = x509.load_der_x509_certificate(der)
    now = now or dt.datetime.now(dt.UTC)
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        ktype, bits = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        ktype, bits = "EC", pub.key_size
    elif isinstance(pub, dsa.DSAPublicKey):
        ktype, bits = "DSA", pub.key_size
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        ktype, bits = "EdDSA", 256
    else:
        ktype, bits = "unknown", 0
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    return {
        "subject_cn": _cn(cert.subject), "issuer_cn": _cn(cert.issuer), "issuer_org": _cn(cert.issuer, NameOID.ORGANIZATION_NAME),
        "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
        "days_left": (cert.not_valid_after_utc - now).days, "san": list(san)[:50], "signature_hash": sig,
        "key_type": ktype, "key_bits": bits, "self_signed": cert.issuer == cert.subject,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def probe_protocols(ip: str, port: int, sni: str | None, timeout: float) -> dict:
    """True = accepted, False = refused, None = this client cannot test it (unknown, NOT 'safe')."""
    out: dict = {}
    for name, version in PROTOCOLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = version
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            out[name] = None
            continue
        try:
            sock = guard.connect_pinned(ip, port, timeout)
        except (OSError, guard.Blocked):
            out[name] = None
            continue
        try:
            with ctx.wrap_socket(sock, server_hostname=sni):
                out[name] = True
        except ssl.SSLError as e:
            out[name] = False if "alert" in str(e).lower() or "version" in str(e).lower() or "handshake" in str(e).lower() else None
        except OSError:
            out[name] = None
    return out


def analyze(ip: str, port: int, sni: str | None, *, full: bool, timeout: float = 6.0) -> dict:
    """TLS analysis of ONE already-resolved address. The guard runs inside every connection."""
    res: dict = {"ip": ip, "port": port, "reachable": False, "verification": {"ok": None, "error": None}}
    try:
        version, cipher, der = _handshake(ip, port, sni, verify=bool(sni), timeout=timeout)
        if sni:
            res["verification"] = {"ok": True, "error": None}
    except ssl.SSLCertVerificationError as e:
        res["verification"] = {"ok": False, "error": str(e.verify_message)[:200], "code": e.verify_code}
        try:
            version, cipher, der = _handshake(ip, port, sni, verify=False, timeout=timeout)
        except (OSError, ssl.SSLError, guard.Blocked) as e2:
            res["error"] = type(e2).__name__
            return res
    except guard.Blocked as e:
        res["error"] = f"blocked: {e}"
        return res
    except (OSError, ssl.SSLError) as e:
        res["error"] = type(e).__name__
        return res
    res["reachable"] = True
    res["negotiated"] = {"version": version, "cipher": cipher[0] if cipher else None, "bits": cipher[2] if cipher else None}
    if der:
        res["cert"] = parse_cert(der)
    if full:
        res["protocols"] = probe_protocols(ip, port, sni, timeout)
    return res
