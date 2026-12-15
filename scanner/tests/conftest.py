import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cg_scanner import guard


@pytest.fixture()
def allow_loopback(monkeypatch):
    """Tests talk to services on 127.0.0.1: relax ONLY the guard, only inside the test."""
    monkeypatch.setattr(guard, "blocked_reason", lambda ip, allow_priv=None: None)


def make_cert(tmp_path, cn="localhost", days=365, bits=2048, hash_alg=hashes.SHA256()):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    start, end = (now - dt.timedelta(days=2), now + dt.timedelta(days=days)) if days > 0 else (now - dt.timedelta(days=60), now + dt.timedelta(days=days))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False).sign(key, hash_alg))
    crt, k = tmp_path / f"{cn}-{days}.crt", tmp_path / f"{cn}-{days}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(crt), str(k)


@pytest.fixture()
def tls_server(tmp_path):
    servers = []

    def start(days=365, min_version=ssl.TLSVersion.TLSv1_2):
        crt, key = make_cert(tmp_path, days=days)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = min_version
        ctx.load_cert_chain(crt, key)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        stop = threading.Event()

        def loop():
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass

        threading.Thread(target=loop, daemon=True).start()
        servers.append((sock, stop))
        return sock.getsockname()[1]

    yield start
    for sock, stop in servers:
        stop.set()
        sock.close()
