import os
from datetime import timedelta

import dns.resolver
import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.netguard import BlockedTarget, HttpResult
from app.db.base import utcnow
from app.models import AssetAuthorization
from app.services import verification
from app.services.authz import is_scan_authorized
from tests.conftest import auth_headers
from tests.test_organizations import _invite_and_join, _org_id

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture()
def env(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    return client, owner, org, f"/api/v1/organizations/{org}"


def add(client, h, base, typ, value, **kw):
    return client.post(f"{base}/assets", headers=h, json={"type": typ, "value": value, **kw})


def request_proof(client, h, base, aid, method="dns_txt", **kw):
    r = client.post(f"{base}/assets/{aid}/authorizations", headers=h, json={"method": method, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def check(client, h, base, aid, auth_id):
    return client.post(f"{base}/assets/{aid}/authorizations/{auth_id}/check", headers=h)


def fake_txt(values):
    def fn(name):
        assert name.startswith("_cyberguard-challenge.")
        return values
    return fn


def test_create_list_filter_and_normalize(env):
    client, h, _, base = env
    r = add(client, h, base, "domain", "Exemple.SN.", label="Site", group_name="Prod")
    assert r.status_code == 201 and r.json()["value"] == "exemple.sn"
    assert r.json()["authorization"]["state"] == "unverified"
    add(client, h, base, "subdomain", "app.exemple.sn", group_name="Prod")
    add(client, h, base, "ip", "8.8.8.8")
    add(client, h, base, "web_app", "https://app.exemple.sn:443/portal/")
    assert client.get(f"{base}/assets", headers=h).json()["total"] == 4
    assert client.get(f"{base}/assets?type=domain", headers=h).json()["total"] == 1
    assert client.get(f"{base}/assets?group=Prod", headers=h).json()["total"] == 2
    assert client.get(f"{base}/assets?q=PORTAL", headers=h).json()["items"][0]["value"] == "https://app.exemple.sn/portal"
    page = client.get(f"{base}/assets?limit=2&offset=3", headers=h).json()
    assert page["total"] == 4 and len(page["items"]) == 1


@pytest.mark.parametrize("typ,value", [
    ("domain", "localhost"), ("ip", "127.0.0.1"), ("ip", "10.0.0.8"), ("ip", "169.254.169.254"),
    ("web_app", "http://localhost:8000"), ("web_app", "http://[::1]/"), ("ip", "::ffff:127.0.0.1"),
])
def test_internal_targets_are_refused_via_api(env, typ, value):
    client, h, _, base = env
    assert add(client, h, base, typ, value).status_code == 422


def test_duplicates_and_quota(env, monkeypatch):
    client, h, _, base = env
    assert add(client, h, base, "domain", "exemple.sn").status_code == 201
    assert add(client, h, base, "domain", "EXEMPLE.sn").status_code == 409
    monkeypatch.setattr(get_settings(), "max_assets_per_org", 1)
    assert add(client, h, base, "domain", "autre.sn").status_code == 409


def test_roles_on_assets(env):
    client, owner, org, base = env
    viewer = _invite_and_join(client, owner, org, "v@example.com", "viewer")
    analyst = _invite_and_join(client, owner, org, "an@example.com", "analyst")
    assert add(client, viewer, base, "domain", "exemple.sn").status_code == 403
    aid = add(client, analyst, base, "domain", "exemple.sn").json()["id"]
    assert client.get(f"{base}/assets/{aid}", headers=viewer).status_code == 200
    assert client.patch(f"{base}/assets/{aid}", headers=analyst, json={"label": "Mon site"}).json()["label"] == "Mon site"
    assert client.patch(f"{base}/assets/{aid}", headers=viewer, json={"label": "x"}).status_code == 403
    assert client.delete(f"{base}/assets/{aid}", headers=analyst).status_code == 403
    assert client.delete(f"{base}/assets/{aid}", headers=owner).status_code == 204
    assert client.get(f"{base}/assets/{aid}", headers=owner).status_code == 404


def test_tenant_isolation_on_assets(client):
    ha = auth_headers(client, "a@example.com", "Org A")
    hb = auth_headers(client, "b@example.com", "Org B")
    org_a, org_b = _org_id(client, ha), _org_id(client, hb)
    aid = add(client, ha, f"/api/v1/organizations/{org_a}", "domain", "secret-a.sn").json()["id"]
    # B cannot reach A's org at all...
    assert client.get(f"/api/v1/organizations/{org_a}/assets", headers=hb).status_code == 404
    # ...nor A's asset id through B's own org path
    base_b = f"/api/v1/organizations/{org_b}"
    for method, path in [("get", f"/assets/{aid}"), ("delete", f"/assets/{aid}"),
                         ("get", f"/assets/{aid}/authorizations"), ("get", f"/assets/{aid}/history")]:
        assert getattr(client, method)(base_b + path, headers=hb).status_code == 404, path
    assert client.get(f"{base_b}/assets", headers=hb).json()["total"] == 0
    # same value in another org is independent
    assert add(client, hb, base_b, "domain", "secret-a.sn").status_code == 201


def test_dns_verification_flow(env, monkeypatch):
    client, h, _, base = env
    aid = add(client, h, base, "domain", "exemple.sn").json()["id"]
    auth = request_proof(client, h, base, aid, "dns_txt")
    ins = auth["instructions"]
    assert ins["record_name"] == "_cyberguard-challenge.exemple.sn" and ins["record_value"].startswith("cyberguard-verification=")
    assert client.get(f"{base}/assets/{aid}", headers=h).json()["authorization"]["state"] == "pending"

    monkeypatch.setattr(verification, "lookup_txt", fake_txt(["cyberguard-verification=wrong"]))
    r = check(client, h, base, aid, auth["id"]).json()
    assert r["state"] == "pending" and "ne correspond pas" in r["last_error"]

    def nxdomain(name): raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(verification, "lookup_txt", nxdomain)
    assert "introuvable" in check(client, h, base, aid, auth["id"]).json()["last_error"]

    monkeypatch.setattr(verification, "lookup_txt", fake_txt(["unrelated", ins["record_value"]]))
    r = check(client, h, base, aid, auth["id"]).json()
    assert r["state"] == "verified" and r["expires_at"] and r["last_error"] is None
    a = client.get(f"{base}/assets/{aid}", headers=h).json()["authorization"]
    assert a["state"] == "verified" and a["source"] == "direct" and a["method"] == "dns_txt"


def test_http_verification_uses_safe_fetch(env, monkeypatch):
    client, h, _, base = env
    aid = add(client, h, base, "domain", "exemple.sn").json()["id"]
    auth = request_proof(client, h, base, aid, "http_file")
    token = auth["instructions"]["content"]
    assert auth["instructions"]["url"] == "http://exemple.sn/.well-known/cyberguard-verification.txt"
    calls = []

    def fake(host, port, tls, path, **kw):
        calls.append((host, port, tls, path))
        if tls:
            raise BlockedTarget("Connexion impossible (TimeoutError).")
        return HttpResult(200, f"{token}\n")

    monkeypatch.setattr(verification, "safe_http_get", fake)
    assert check(client, h, base, aid, auth["id"]).json()["state"] == "verified"
    assert calls == [("exemple.sn", 443, True, "/.well-known/cyberguard-verification.txt"),
                     ("exemple.sn", 80, False, "/.well-known/cyberguard-verification.txt")]


def test_http_verification_blocked_for_domain_pointing_inside(env, monkeypatch):
    """A domain whose DNS points at 127.0.0.1 / metadata cannot be used to make the server call itself."""
    import socket
    client, h, _, base = env
    aid = add(client, h, base, "domain", "evil-rebind.example.org").json()["id"]
    auth = request_proof(client, h, base, aid, "http_file")
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))])
    r = check(client, h, base, aid, auth["id"]).json()
    assert r["state"] == "pending" and "refusée" in r["last_error"]


def test_ip_assets_cannot_use_dns_and_web_app_checks_its_own_origin(env, monkeypatch):
    client, h, _, base = env
    ip = add(client, h, base, "ip", "8.8.8.8").json()["id"]
    assert client.post(f"{base}/assets/{ip}/authorizations", headers=h, json={"method": "dns_txt"}).status_code == 422
    wa = add(client, h, base, "web_app", "https://app.exemple.sn:8443/portal").json()["id"]
    auth = request_proof(client, h, base, wa, "http_file")
    assert auth["instructions"]["url"] == "https://app.exemple.sn:8443/.well-known/cyberguard-verification.txt"
    seen = []
    monkeypatch.setattr(verification, "safe_http_get", lambda host, port, tls, path, **kw: seen.append((host, port, tls)) or HttpResult(404, ""))
    assert check(client, h, base, wa, auth["id"]).json()["state"] == "pending"
    assert seen == [("app.exemple.sn", 8443, True)]


def test_subdomain_inherits_only_when_parent_opts_in(env, monkeypatch):
    client, h, _, base = env
    dom = add(client, h, base, "domain", "exemple.sn").json()["id"]
    sub = add(client, h, base, "subdomain", "app.exemple.sn").json()["id"]
    other = add(client, h, base, "subdomain", "app.autre.sn").json()["id"]
    auth = request_proof(client, h, base, dom, "dns_txt", scope={"max_profile": "light", "include_subdomains": False})
    monkeypatch.setattr(verification, "lookup_txt", fake_txt([auth["instructions"]["record_value"]]))
    check(client, h, base, dom, auth["id"])
    assert client.get(f"{base}/assets/{sub}", headers=h).json()["authorization"]["state"] == "unverified"

    auth2 = request_proof(client, h, base, dom, "dns_txt", scope={"max_profile": "light", "include_subdomains": True})
    monkeypatch.setattr(verification, "lookup_txt", fake_txt([auth2["instructions"]["record_value"]]))
    check(client, h, base, dom, auth2["id"])
    s = client.get(f"{base}/assets/{sub}", headers=h).json()["authorization"]
    assert s["state"] == "verified" and s["source"] == "inherited" and s["parent"] == "exemple.sn"
    assert s["scope"]["max_profile"] == "light"
    assert client.get(f"{base}/assets/{other}", headers=h).json()["authorization"]["state"] == "unverified"
    # a sub-domain can never cover others
    assert client.post(f"{base}/assets/{sub}/authorizations", headers=h,
                       json={"method": "manual", "scope": {"include_subdomains": True}}).status_code == 422


def test_manual_authorization_rules(env):
    client, owner, org, base = env
    analyst = _invite_and_join(client, owner, org, "an@example.com", "analyst")
    aid = add(client, owner, base, "ip", "8.8.4.4").json()["id"]
    body = {"method": "manual", "valid_days": 30, "manual": {"signatory": "A. Diop", "reference": "CONTRAT-2026-14", "attestation": True}}
    assert client.post(f"{base}/assets/{aid}/authorizations", headers=analyst, json=body).status_code == 403
    no_att = {**body, "manual": {**body["manual"], "attestation": False}}
    assert client.post(f"{base}/assets/{aid}/authorizations", headers=owner, json=no_att).status_code == 422
    r = client.post(f"{base}/assets/{aid}/authorizations", headers=owner, json=body)
    assert r.status_code == 201 and r.json()["state"] == "verified" and r.json()["manual_reference"] == "CONTRAT-2026-14"
    assert client.get(f"{base}/assets/{aid}", headers=owner).json()["authorization"]["method"] == "manual"


def test_expiry_revocation_and_scan_gate(env, db_session):
    client, h, org, base = env
    aid = add(client, h, base, "ip", "8.8.4.4").json()["id"]
    body = {"method": "manual", "manual": {"signatory": "A. Diop", "reference": "REF-1", "attestation": True}}
    auth = client.post(f"{base}/assets/{aid}/authorizations", headers=h, json=body).json()
    from app.models import Asset
    asset = db_session.scalar(select(Asset))
    assert is_scan_authorized(db_session, asset)["state"] == "verified"
    # expiry
    row = db_session.scalar(select(AssetAuthorization))
    row.expires_at = utcnow() - timedelta(days=1)
    db_session.commit()
    assert is_scan_authorized(db_session, asset) is None
    assert client.get(f"{base}/assets/{aid}", headers=h).json()["authorization"]["state"] == "expired"
    # renew then revoke
    auth = client.post(f"{base}/assets/{aid}/authorizations", headers=h, json=body).json()
    assert is_scan_authorized(db_session, asset) is not None
    r = client.post(f"{base}/assets/{aid}/authorizations/{auth['id']}/revoke", headers=h)
    assert r.json()["state"] == "revoked"
    assert client.get(f"{base}/assets/{aid}", headers=h).json()["authorization"]["state"] == "expired"  # older, expired proof remains


def test_history_and_summary(env, monkeypatch):
    client, h, _, base = env
    aid = add(client, h, base, "domain", "exemple.sn", group_name="Prod").json()["id"]
    add(client, h, base, "ip", "8.8.8.8")
    client.patch(f"{base}/assets/{aid}", headers=h, json={"label": "Principal"})
    auth = request_proof(client, h, base, aid)
    monkeypatch.setattr(verification, "lookup_txt", fake_txt([auth["instructions"]["record_value"]]))
    check(client, h, base, aid, auth["id"])
    actions = [e["action"] for e in client.get(f"{base}/assets/{aid}/history", headers=h).json()]
    assert actions[0] == "asset.verified" and {"asset.created", "asset.updated", "asset.verification_requested"} <= set(actions)
    s = client.get(f"{base}/assets/summary", headers=h).json()
    assert s["total"] == 2 and s["by_type"]["domain"] == 1 and s["by_type"]["ip"] == 1
    assert s["verified"] == 1 and s["unverified"] == 1 and s["groups"] == ["Prod"]
    assert client.get(f"{base}/assets?state=verified", headers=h).json()["total"] == 1


def test_challenge_expiry(env, db_session):
    client, h, _, base = env
    aid = add(client, h, base, "domain", "exemple.sn").json()["id"]
    auth = request_proof(client, h, base, aid)
    row = db_session.scalar(select(AssetAuthorization))
    row.challenge_expires_at = utcnow() - timedelta(hours=1)
    db_session.commit()
    assert client.get(f"{base}/assets/{aid}", headers=h).json()["authorization"]["state"] == "unverified"
    assert check(client, h, base, aid, auth["id"]).status_code == 409


@pytest.mark.skipif(not os.environ["DATABASE_URL"].startswith("postgresql"), reason="row-level security is PostgreSQL-only")
def test_postgres_rls_enforces_isolation_even_without_where_clause(client, db_session):
    ha = auth_headers(client, "a@example.com", "Org A")
    hb = auth_headers(client, "b@example.com", "Org B")
    org_a, org_b = _org_id(client, ha), _org_id(client, hb)
    add(client, ha, f"/api/v1/organizations/{org_a}", "domain", "a-only.sn")
    add(client, hb, f"/api/v1/organizations/{org_b}", "domain", "b-only.sn")
    db_session.rollback()
    db_session.info.pop("tenant_org", None)
    db_session.execute(text("RESET ROLE"))

    def visible(org):
        db_session.rollback()
        db_session.execute(text("SET LOCAL ROLE cyberguard_tenant"))
        if org:
            db_session.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": org})
        rows = [r[0] for r in db_session.execute(text("SELECT value FROM assets"))]  # NO WHERE clause on purpose
        db_session.rollback()
        return rows

    assert visible(org_a) == ["a-only.sn"]
    assert visible(org_b) == ["b-only.sn"]
    assert visible(None) == []                       # no tenant bound: fail closed
    db_session.rollback()
    db_session.execute(text("SET LOCAL ROLE cyberguard_tenant"))
    db_session.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": org_a})
    with pytest.raises(Exception, match="row-level security"):
        db_session.execute(text("INSERT INTO assets (id, organization_id, type, value, created_at, updated_at) "
                                "VALUES (gen_random_uuid(), :o, 'domain', 'x.sn', now(), now())"), {"o": org_b})
    db_session.rollback()
