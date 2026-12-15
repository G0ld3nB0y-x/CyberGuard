import uuid
from contextlib import contextmanager
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.db.base import utcnow
from app.models import Scan
from app.schemas.scanner import ScannerResult
from app.services import dispatch
from app.services.scan_results import finalize_scan
from tests.conftest import auth_headers
from tests.test_organizations import _invite_and_join, _org_id

MANUAL = {"signatory": "A. Diop", "reference": "CONTRAT-1", "attestation": True}


def F(check_id="dns.no_dmarc", category="dns", severity="medium", disc="", **kw):
    return {"check_id": check_id, "category": category, "severity": severity, "confidence": "confirmed", "title": f"T {check_id}",
            "description": "d", "impact": "i", "remediation": "r", "evidence": {"k": 1}, "discriminator": disc, "references": [], **kw}


class Final:
    def __init__(self, status_code, data):
        self.status_code, self._d = status_code, data

    def json(self):
        return self._d


class Env:
    def __init__(self, client, owner, org, base, jobs):
        self.client, self.h, self.org, self.base, self.jobs = client, owner, org, base, jobs
        self.spec: dict = {}

    def asset(self, typ, value, verified=True, scope=None):
        aid = self.client.post(f"{self.base}/assets", headers=self.h, json={"type": typ, "value": value}).json()["id"]
        if verified:
            r = self.client.post(f"{self.base}/assets/{aid}/authorizations", headers=self.h,
                                 json={"method": "manual", "manual": MANUAL, "scope": scope or {"max_profile": "advanced"}})
            assert r.status_code == 201, r.text
        return aid

    def scan(self, ids, profile="standard", h=None):
        """POST the scan, then read its final state (the 202 answers before the background run ends)."""
        r = self.client.post(f"{self.base}/scans", headers=h or self.h, json={"asset_ids": ids if isinstance(ids, list) else [ids], "profile": profile})
        if r.status_code != 202:
            return r
        return Final(202, self.client.get(f"{self.base}/scans/{r.json()['id']}", headers=h or self.h).json())

    def findings(self, **params):
        q = "&".join(f"{k}={v}" for k, v in params.items())
        return self.client.get(f"{self.base}/findings?{q}", headers=self.h).json()


@pytest.fixture()
def env(client, db_session, monkeypatch):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    jobs: list = []
    s = get_settings()
    monkeypatch.setattr(s, "scan_execution_mode", "inline")
    monkeypatch.setattr(s, "scan_cooldown_minutes", 0)

    @contextmanager
    def scope():
        yield db_session

    e = Env(client, owner, org, f"/api/v1/organizations/{org}", jobs)

    def executor(job):
        jobs.append(job)
        out = []
        for t in job["targets"]:
            sp = e.spec.get(t["value"], {})
            out.append({"target_id": t["target_id"], "status": sp.get("status", "completed"), "error": sp.get("error"), "ran": sp.get("ran", ["dns"]),
                        "results": sp.get("results", {}), "findings": sp.get("findings", []), "notes": []})
        return {"scan_id": job["scan_id"], "targets": out}

    monkeypatch.setattr(dispatch, "session_scope", scope)
    monkeypatch.setattr(dispatch, "inline_executor", executor)
    return e


def test_only_verified_assets_can_be_scanned(env):
    aid = env.asset("domain", "exemple.sn", verified=False)
    r = env.scan(aid)
    assert r.status_code == 422 and "non vérifiée" in r.json()["detail"]
    assert env.jobs == []  # nothing was ever dispatched


def test_profile_is_capped_by_the_authorization_scope(env):
    aid = env.asset("domain", "exemple.sn", scope={"max_profile": "light"})
    assert env.scan(aid, "standard").status_code == 422
    assert env.scan(aid, "advanced").status_code == 422
    assert env.scan(aid, "light").status_code == 202


def test_roles_and_tenant_isolation(env, client):
    viewer = _invite_and_join(client, env.h, env.org, "v@example.com", "viewer")
    analyst = _invite_and_join(client, env.h, env.org, "an@example.com", "analyst")
    aid = env.asset("domain", "exemple.sn")
    assert env.scan(aid, h=viewer).status_code == 403
    sid = env.scan(aid, h=analyst).json()["id"]
    assert client.get(f"{env.base}/scans/{sid}", headers=viewer).status_code == 200
    hb = auth_headers(client, "b@b.sn", "Org B")
    org_b = _org_id(client, hb)
    assert client.get(f"/api/v1/organizations/{env.org}/scans/{sid}", headers=hb).status_code == 404
    assert client.get(f"/api/v1/organizations/{org_b}/scans/{sid}", headers=hb).status_code == 404
    r = client.post(f"/api/v1/organizations/{org_b}/scans", headers=hb, json={"asset_ids": [aid], "profile": "light"})
    assert r.status_code == 404  # another tenant's asset id is simply unknown


def test_job_contains_no_secrets_and_only_the_orgs_verified_ips(env):
    dom = env.asset("domain", "exemple.sn")
    env.asset("ip", "8.8.8.8")                       # verified
    env.asset("ip", "8.8.4.4", verified=False)       # registered but NOT verified
    assert env.scan(dom).status_code == 202
    job = env.jobs[0]
    assert job["targets"][0]["port_scan_ips"] == ["8.8.8.8"]
    assert job["not_after"] > utcnow().timestamp()
    blob = str(job).lower()
    assert not any(w in blob for w in ("secret", "password", "database", "token", get_settings().secret_key))
    assert set(job) == {"scan_id", "not_after", "nameservers", "targets"}


def test_ip_asset_only_ever_lists_itself_for_port_scans(env):
    env.asset("ip", "8.8.4.4")
    ip = env.asset("ip", "8.8.8.8")
    env.scan(ip)
    assert env.jobs[0]["targets"][0]["port_scan_ips"] == ["8.8.8.8"]


def test_findings_lifecycle_dedup_autoresolve_reopen_and_human_decisions(env):
    aid = env.asset("domain", "exemple.sn")
    dns, port = F("dns.no_dmarc", "dns", "medium"), F("port.exposed.3389", "ports", "high", "8.8.8.8:3389")
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [dns, port]}
    s1 = env.scan(aid).json()
    assert s1["status"] == "completed" and s1["summary"]["high"] == 1 and s1["summary"]["medium"] == 1
    fs = env.findings()
    assert fs["total"] == 2 and [f["severity"] for f in fs["items"]] == ["high", "medium"]   # most severe first
    assert fs["items"][0]["ref"].startswith("CG-") and fs["items"][0]["confidence"] == "confirmed"

    # 2nd scan reproduces them: no duplicates, occurrences increment
    env.scan(aid)
    assert env.findings()["total"] == 2 and {f["occurrences"] for f in env.findings()["items"]} == {2}

    # 3rd scan only RE-CHECKED dns and found it fixed: ports finding must stay open (it was not re-checked)
    env.spec["exemple.sn"] = {"ran": ["dns"], "findings": []}
    env.scan(aid)
    by = {f["check_id"]: f for f in env.findings()["items"]}
    assert by["dns.no_dmarc"]["status"] == "resolved" and by["dns.no_dmarc"]["resolved_at"]
    assert by["port.exposed.3389"]["status"] == "open"

    # it comes back -> reopened
    env.spec["exemple.sn"] = {"ran": ["dns"], "findings": [dns]}
    env.scan(aid)
    assert {f["check_id"]: f["status"] for f in env.findings()["items"]}["dns.no_dmarc"] == "open"

    # a human accepts the risk: later scans never override that decision, even if the issue disappears
    fid = by["port.exposed.3389"]["id"]
    assert env.client.patch(f"{env.base}/findings/{fid}", headers=env.h, json={"status": "accepted_risk"}).status_code == 422
    r = env.client.patch(f"{env.base}/findings/{fid}", headers=env.h, json={"status": "accepted_risk", "status_note": "VPN en place, validé DSI"})
    assert r.status_code == 200 and r.json()["status"] == "accepted_risk"
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": []}
    env.scan(aid)
    assert env.client.get(f"{env.base}/findings/{fid}", headers=env.h).json()["status"] == "accepted_risk"


def test_finding_status_changes_are_audited_and_role_checked(env, client):
    viewer = _invite_and_join(client, env.h, env.org, "v@example.com", "viewer")
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"findings": [F()]}
    env.scan(aid)
    fid = env.findings()["items"][0]["id"]
    assert client.patch(f"{env.base}/findings/{fid}", headers=viewer, json={"status": "resolved"}).status_code == 403
    assert client.patch(f"{env.base}/findings/{fid}", headers=env.h, json={"status": "in_progress"}).json()["status"] == "in_progress"
    assert client.patch(f"{env.base}/findings/{fid}", headers=env.h, json={"status": "false_positive", "status_note": "Domaine sans e-mail"}).status_code == 200
    audit = client.get(f"/api/v1/organizations/{env.org}/audit-logs?limit=100", headers=env.h).json()
    assert {"scan.requested", "scan.completed", "finding.detected", "finding.status_changed"} <= {a["action"] for a in audit}


def test_hostile_or_malformed_scanner_output_is_rejected_or_ignored(env, db_session):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"findings": [F(severity="catastrophic")]}          # invalid enum
    assert env.scan(aid).json()["status"] == "failed"
    assert env.findings()["total"] == 0
    env.spec["exemple.sn"] = {"findings": [F(evidence={"x": "A" * 5000})]}        # oversized evidence
    assert env.scan(aid).json()["status"] == "failed"
    env.spec["exemple.sn"] = {"findings": [F(check_id="Robert'); DROP TABLE findings;--")]}   # injection-looking id
    assert env.scan(aid).json()["status"] == "failed"
    # direct calls: wrong scan id, unknown target ids, replay
    scan = db_session.scalar(select(Scan).order_by(Scan.created_at.desc()))
    scan.status = "running"
    db_session.commit()
    finalize_scan(db_session, str(scan.id), {"scan_id": str(uuid.uuid4()), "targets": []})
    assert db_session.get(Scan, scan.id).status == "failed"
    env.spec["exemple.sn"] = {"findings": [F()]}
    sid = env.scan(aid).json()["id"]
    before = env.findings()["total"]
    finalize_scan(db_session, sid, {"scan_id": sid, "targets": [{"target_id": str(uuid.uuid4()), "status": "completed", "ran": ["dns"], "findings": [F("dns.evil")]}]})
    assert env.findings()["total"] == before                                      # replay on a finished scan: ignored


def test_cooldown_active_limit_and_target_cap(env, monkeypatch):
    s = get_settings()
    aid = env.asset("domain", "exemple.sn")
    monkeypatch.setattr(s, "scan_cooldown_minutes", 5)
    assert env.scan(aid).status_code == 202
    r = env.scan(aid)
    assert r.status_code == 422 and "moins de 5 minutes" in r.json()["detail"]
    monkeypatch.setattr(s, "scan_cooldown_minutes", 0)
    monkeypatch.setattr(dispatch, "dispatch", lambda *a, **k: None)              # scans stay "running"
    monkeypatch.setattr(s, "max_active_scans_per_org", 1)
    assert env.scan(aid).status_code == 202
    assert env.scan(aid).status_code == 429
    monkeypatch.setattr(s, "max_targets_per_scan", 1)
    other = env.asset("domain", "autre.sn")
    assert env.scan([aid, other]).status_code == 422


def test_stuck_scans_are_reaped_and_cancel_ignores_late_results(env, db_session, monkeypatch):
    aid = env.asset("domain", "exemple.sn")
    monkeypatch.setattr(dispatch, "dispatch", lambda *a, **k: None)
    sid = env.scan(aid).json()["id"]
    assert env.client.post(f"{env.base}/scans/{sid}/cancel", headers=env.h).json()["status"] == "cancelled"
    env.spec["exemple.sn"] = {"findings": [F()]}
    finalize_scan(db_session, sid, {"scan_id": sid, "targets": []})
    assert env.findings()["total"] == 0 and env.client.get(f"{env.base}/scans/{sid}", headers=env.h).json()["status"] == "cancelled"
    sid2 = env.scan(aid).json()["id"]
    db_session.get(Scan, uuid.UUID(sid2)).created_at = utcnow() - timedelta(hours=3)
    db_session.commit()
    s = env.client.get(f"{env.base}/scans/{sid2}", headers=env.h).json()
    assert s["status"] == "failed" and "Délai" in s["error"]


def test_change_detection_between_scans(env):
    aid = env.asset("domain", "exemple.sn")
    ports = lambda *nums: {"ports": [{"ip": "8.8.8.8", "open": [{"port": n, "proto": "tcp"} for n in nums]}], "dns": {"a": ["8.8.8.8"], "ns": ["ns1.x"], "failed": []}}  # noqa: E731
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "results": ports(443)}
    first = env.scan(aid).json()
    assert first["targets"][0]["diff"] is None
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "results": {**ports(443, 3389), "dns": {"a": ["8.8.4.4"], "ns": ["ns1.x"], "failed": []}}}
    d = env.scan(aid).json()["targets"][0]["diff"]
    assert d["ports"]["opened"] == [{"ip": "8.8.8.8", "port": 3389}] and d["ports"]["closed"] == []
    assert d["dns"]["a"] == {"added": ["8.8.4.4"], "removed": ["8.8.8.8"]}


def test_findings_filters_summary_and_scan_history(env):
    a, b = env.asset("domain", "exemple.sn"), env.asset("domain", "autre.sn")
    env.spec["exemple.sn"] = {"findings": [F("dns.no_spf", "dns", "low"), F("port.exposed.23", "ports", "critical", "1:23")], "ran": ["dns"]}
    env.spec["autre.sn"] = {"findings": [F("tls.cert_expired", "tls", "high")], "ran": ["tls"]}
    env.scan([a, b])
    assert env.findings(severity="critical")["total"] == 1 and env.findings(category="tls")["total"] == 1
    assert env.findings(asset_id=a)["total"] == 2 and env.findings(q="AUTRE")["total"] == 1
    sm = env.client.get(f"{env.base}/security/summary", headers=env.h).json()
    assert sm["open_by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0} and sm["open_total"] == 3
    assert sm["scans_total"] == 1 and sm["active_scans"] == 0 and sm["last_scan_status"] == "completed"
    hist = env.client.get(f"{env.base}/scans?asset_id={b}", headers=env.h).json()
    assert hist["total"] == 1 and "autre.sn" in hist["items"][0]["asset_values"]


def test_celery_path_sends_job_to_the_scanner_queue_and_reports_outage(env, monkeypatch):
    monkeypatch.setattr(get_settings(), "scan_execution_mode", "celery")
    from app.worker import celery_app
    sent = {}
    monkeypatch.setattr(celery_app, "send_task", lambda name, **kw: sent.update(name=name, **kw))
    aid = env.asset("domain", "exemple.sn")
    sid = env.scan(aid).json()["id"]
    assert sent["name"] == "scanner.execute" and sent["queue"] == "scanner" and sent["args"][0]["scan_id"] == sid
    assert sent["link"].task == "scan.finalize" and sent["link"].options["queue"] == "app" and sent["expires"] > 0

    def boom(*a, **k):
        raise ConnectionError("redis down")

    monkeypatch.setattr(celery_app, "send_task", boom)
    r = env.scan(aid)
    assert r.status_code == 503
    assert env.client.get(f"{env.base}/scans?limit=1", headers=env.h).json()["items"][0]["status"] == "failed"


def test_real_scanner_engine_output_is_compatible_with_the_application(env):
    """Contract test: the REAL scanner runner (network faked) feeds the REAL ingestion pipeline."""
    from cg_scanner.runner import execute
    q = lambda name, rtype: {("exemple.sn", "A"): ["8.8.8.8"], ("exemple.sn", "MX"): ["10 mail.exemple.sn"]}.get((name, rtype), [])  # noqa: E731
    tls = lambda ip, port, sni, full: {"ip": ip, "port": port, "reachable": True, "verification": {"ok": False, "error": "self-signed certificate"},  # noqa: E731
            "negotiated": {"version": "TLSv1.2", "cipher": "ECDHE", "bits": 256},
            "cert": {"days_left": 3, "not_after": "2026-11-26T00:00:00+00:00", "signature_hash": "sha256", "key_type": "RSA", "key_bits": 2048, "san": [], "sha256": "ab" * 32}}
    prt = lambda ip, conf: {"ip": ip, "scanned": "top-100", "open": [{"port": 3389, "proto": "tcp", "service": "ms-wbt-server"}]}  # noqa: E731
    dispatch.inline_executor = lambda job: (env.jobs.append(job), execute(job, query=q, tls_fn=tls, ports_fn=prt))[1]
    dom = env.asset("domain", "exemple.sn")
    env.asset("ip", "8.8.8.8")
    s = env.scan(dom, "standard").json()
    ScannerResult.model_validate({"scan_id": s["id"], "targets": []})
    assert s["status"] == "completed", s
    found = {f["check_id"] for f in env.findings()["items"]}
    assert {"dns.no_spf", "dns.no_dmarc", "tls.self_signed", "tls.cert_expiring", "port.exposed.3389"} <= found
    assert s["targets"][0]["ran"] == ["dns", "tls", "ports"]
