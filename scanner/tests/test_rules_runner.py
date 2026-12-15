import time

import pytest

from cg_scanner import dns_checks, rules
from cg_scanner.runner import execute


def fake_query(zone):
    def q(name, rtype):
        v = zone.get((name, rtype), [])
        if v == "FAIL":
            raise dns_checks.DnsFailure("Timeout")
        return v
    return q


def ids(findings):
    return {f["check_id"] for f in findings}


def test_domain_without_email_security_gets_findings():
    d = dns_checks.collect("exemple.sn", fake_query({("exemple.sn", "A"): ["8.8.8.8"], ("exemple.sn", "MX"): ["10 mail.exemple.sn"],
                                                      ("exemple.sn", "NS"): ["ns1.exemple.sn"]}), deep_dkim=False)
    f = rules.dns_findings("domain", "exemple.sn", d, [])
    assert {"dns.no_spf", "dns.no_dmarc", "dns.no_caa", "dns.single_ns", "dns.no_dnssec"} <= ids(f)
    assert next(x for x in f if x["check_id"] == "dns.no_spf")["severity"] == "medium"  # has MX


def test_good_configuration_is_quiet_and_permissive_spf_is_flagged():
    zone = {("a.sn", "TXT"): ["v=spf1 include:_spf.google.com -all"], ("_dmarc.a.sn", "TXT"): ["v=DMARC1; p=reject"],
            ("a.sn", "CAA"): ["0 issue letsencrypt.org"], ("a.sn", "NS"): ["ns1.a.sn", "ns2.a.sn"], ("a.sn", "DS"): ["1 13 2 abc"]}
    d = dns_checks.collect("a.sn", fake_query(zone), deep_dkim=False)
    assert rules.dns_findings("domain", "a.sn", d, []) == []
    zone[("a.sn", "TXT")] = ["v=spf1 +all"]
    d = dns_checks.collect("a.sn", fake_query(zone), deep_dkim=False)
    assert ids(rules.dns_findings("domain", "a.sn", d, [])) == {"dns.spf_permissive"}


def test_resolver_failure_is_unknown_never_a_finding():
    d = dns_checks.collect("a.sn", fake_query({("a.sn", "TXT"): "FAIL", ("_dmarc.a.sn", "TXT"): "FAIL"}), deep_dkim=False)
    assert "TXT" in d["failed"] and "DMARC" in d["failed"]
    assert not ({"dns.no_spf", "dns.no_dmarc"} & ids(rules.dns_findings("domain", "a.sn", d, [])))


def test_subdomains_skip_email_checks():
    d = dns_checks.collect("app.a.sn", fake_query({}), deep_dkim=False)
    assert rules.dns_findings("subdomain", "app.a.sn", d, []) == []


def tls(days=100, ok=True, err=None, sig="sha256", bits=2048, version="TLSv1.3", protocols=None):
    return {"ip": "8.8.8.8", "port": 443, "reachable": True, "verification": {"ok": ok, "error": err},
            "negotiated": {"version": version, "cipher": "TLS_AES_256_GCM_SHA384", "bits": 256},
            "cert": {"days_left": days, "not_after": "2026-12-31T00:00:00+00:00", "signature_hash": sig, "key_type": "RSA", "key_bits": bits, "san": []},
            **({"protocols": protocols} if protocols else {})}


@pytest.mark.parametrize("kwargs,expected,severity", [
    ({"days": -3, "ok": False, "err": "certificate has expired"}, "tls.cert_expired", "high"),
    ({"days": 5}, "tls.cert_expiring", "high"), ({"days": 20}, "tls.cert_expiring", "medium"),
    ({"ok": False, "err": "Hostname mismatch, certificate is not valid for 'x'"}, "tls.hostname_mismatch", "high"),
    ({"ok": False, "err": "self-signed certificate"}, "tls.self_signed", "medium"),
    ({"ok": False, "err": "unable to get local issuer certificate"}, "tls.untrusted_chain", "medium"),
    ({"sig": "sha1"}, "tls.weak_signature", "medium"), ({"bits": 1024}, "tls.weak_key", "high"),
    ({"version": "TLSv1"}, "tls.old_negotiated", "high"),
    ({"protocols": {"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True}}, "tls.legacy_protocol", "medium"),
])
def test_tls_rules(kwargs, expected, severity):
    f = [x for x in rules.tls_findings("a.sn", [tls(**kwargs)]) if x["check_id"] == expected]
    assert f and f[0]["severity"] == severity and f[0]["evidence"]


def test_unknown_probe_result_is_not_reported_as_legacy():
    f = rules.tls_findings("a.sn", [tls(protocols={"TLSv1": None, "TLSv1.1": None, "TLSv1.2": True, "TLSv1.3": True})])
    assert "tls.legacy_protocol" not in ids(f)
    assert next(x for x in rules.tls_findings("a.sn", [tls(ok=False, err="unable to get local issuer certificate")]) if x["check_id"] == "tls.untrusted_chain")["confidence"] == "likely"


def test_exposed_ports_are_exposure_findings_not_vulnerability_claims():
    f = rules.port_findings("8.8.8.8", {"open": [{"port": 3389, "proto": "tcp"}, {"port": 443, "proto": "tcp"}, {"port": 2375, "proto": "tcp"}]})
    assert ids(f) == {"port.exposed.3389", "port.exposed.2375"}
    assert "ne signifie pas" in f[0]["description"]
    assert {x["severity"] for x in f} == {"high", "critical"}


JOB = lambda **t: {"scan_id": "s1", "not_after": time.time() + 600, "targets": [{"target_id": "t1", "asset_type": "domain", "value": "exemple.sn", "profile": "standard", **t}]}  # noqa: E731
ZONE = {("exemple.sn", "A"): ["8.8.8.8", "10.0.0.7"], ("exemple.sn", "TXT"): ["v=spf1 -all"], ("_dmarc.exemple.sn", "TXT"): ["v=DMARC1; p=reject"]}


def test_expired_job_is_refused():
    j = JOB(); j["not_after"] = time.time() - 1
    with pytest.raises(RuntimeError):
        execute(j, query=fake_query(ZONE))


def test_runner_scans_ports_only_on_allowlisted_public_ips_and_flags_private_records():
    scanned = []
    res = execute(JOB(port_scan_ips=["8.8.8.8", "10.0.0.7", "1.1.1.1"]), query=fake_query(ZONE),
                  tls_fn=lambda ip, port, sni, full: {"ip": ip, "port": port, "reachable": False, "error": "x"},
                  ports_fn=lambda ip, conf: scanned.append(ip) or {"ip": ip, "scanned": "top-100", "open": [{"port": 3389, "proto": "tcp"}]})
    t = res["targets"][0]
    assert scanned == ["8.8.8.8"]                      # private + non-resolved allow-listed IPs are never touched
    assert "dns.private_ip_record" in ids(t["findings"]) and "port.exposed.3389" in ids(t["findings"])
    assert t["ran"] == ["dns", "ports"] and t["status"] == "partial"  # TLS unreachable -> partial, honest


def test_without_verified_ip_ports_are_skipped_with_a_hint_not_a_failure():
    called = []
    res = execute(JOB(port_scan_ips=[]), query=fake_query(ZONE), tls_fn=lambda ip, port, sni, full: {"ip": ip, "port": port, "reachable": True,
                  "verification": {"ok": True}, "negotiated": {"version": "TLSv1.3", "cipher": "X"}, "cert": {"days_left": 90, "not_after": "x", "signature_hash": "sha256", "key_type": "RSA", "key_bits": 2048, "san": []}},
                  ports_fn=lambda *a: called.append(1))
    t = res["targets"][0]
    assert called == [] and t["results"]["ports"] == {"skipped": "no_verified_ip"} and t["status"] == "completed"


def test_light_profile_never_port_scans_even_if_allowlisted():
    called = []
    execute(JOB(profile="light", port_scan_ips=["8.8.8.8"]), query=fake_query(ZONE), tls_fn=lambda *a, **k: {"reachable": False, "ip": a[0], "port": a[1]},
            ports_fn=lambda *a: called.append(1))
    assert called == []


def test_private_ip_asset_is_refused_and_unresolvable_domain_reported():
    res = execute({"scan_id": "s", "not_after": time.time() + 60, "targets": [
        {"target_id": "a", "asset_type": "ip", "value": "10.1.1.1", "profile": "advanced", "port_scan_ips": ["10.1.1.1"]},
        {"target_id": "b", "asset_type": "domain", "value": "inconnu.sn", "profile": "light"}]}, query=fake_query({}))
    a, b = res["targets"]
    assert a["status"] == "failed" and "refusée" in a["error"] and a["findings"] == []
    assert "résout pas" in b["error"]


def test_nonexistent_domain_produces_no_invented_findings():
    res = execute({"scan_id": "s", "not_after": time.time() + 60,
                   "targets": [{"target_id": "b", "asset_type": "domain", "value": "inexistant.sn", "profile": "standard", "port_scan_ips": []}]},
                  query=fake_query({}))
    t = res["targets"][0]
    assert t["status"] == "failed" and "résout pas" in t["error"] and t["findings"] == [] and t["ran"] == []


def test_domain_with_records_but_no_address_is_reported_precisely():
    zone = {("mail.sn", "TXT"): ["v=spf1 -all"], ("_dmarc.mail.sn", "TXT"): ["v=DMARC1; p=reject"]}
    t = execute({"scan_id": "s", "not_after": time.time() + 60, "targets": [
        {"target_id": "b", "asset_type": "domain", "value": "mail.sn", "profile": "light"}]}, query=fake_query(zone))["targets"][0]
    assert t["status"] == "completed" and "A/AAAA" in t["error"] and t["ran"] == ["dns"]
