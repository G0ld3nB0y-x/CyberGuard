import ssl

from cg_scanner import guard, tls_checks


def test_self_signed_certificate_is_detected_and_parsed(allow_loopback, tls_server):
    port = tls_server()
    r = tls_checks.analyze("127.0.0.1", port, "localhost", full=False)
    assert r["reachable"] and r["verification"]["ok"] is False
    assert "self" in r["verification"]["error"].lower()
    c = r["cert"]
    assert c["self_signed"] and c["key_type"] == "RSA" and c["key_bits"] == 2048 and c["signature_hash"] == "sha256"
    assert 360 <= c["days_left"] <= 366 and "localhost" in c["san"] and len(c["sha256"]) == 64
    assert r["negotiated"]["version"] in ("TLSv1.2", "TLSv1.3")


def test_expired_certificate_has_negative_days_left(allow_loopback, tls_server):
    port = tls_server(days=-5)
    r = tls_checks.analyze("127.0.0.1", port, "localhost", full=False)
    assert r["reachable"] and r["cert"]["days_left"] < 0


def test_ip_target_without_sni_does_not_claim_verification(allow_loopback, tls_server):
    r = tls_checks.analyze("127.0.0.1", tls_server(), None, full=False)
    assert r["reachable"] and r["verification"]["ok"] is None  # unknown, not "valid"


def test_protocol_probe_distinguishes_accepted_from_unknown(allow_loopback, tls_server):
    port = tls_server(min_version=ssl.TLSVersion.TLSv1_2)
    r = tls_checks.analyze("127.0.0.1", port, "localhost", full=True)
    assert r["protocols"]["TLSv1.2"] is True
    assert r["protocols"]["TLSv1.1"] is not True and r["protocols"]["TLSv1"] is not True
    assert set(r["protocols"]) == {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}


def test_closed_port_is_unreachable_not_an_error(allow_loopback):
    r = tls_checks.analyze("127.0.0.1", 1, "localhost", full=False)
    assert r["reachable"] is False and r["error"]


def test_guard_blocks_loopback_by_default():
    r = tls_checks.analyze("127.0.0.1", 443, "localhost", full=False)
    assert r["reachable"] is False and r["error"].startswith("blocked")
    r = tls_checks.analyze("169.254.169.254", 443, None, full=False)
    assert r["error"].startswith("blocked")
    assert guard.blocked_reason(guard.parse_ip("10.0.0.1"), False)
