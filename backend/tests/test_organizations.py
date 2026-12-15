from tests.conftest import auth_headers, last_token, login, make_user


def _org_id(client, h):
    return client.get("/api/v1/organizations", headers=h).json()[0]["id"]


def test_create_and_list_organizations(client):
    h = auth_headers(client, "a@example.com", "Acme")
    r = client.post("/api/v1/organizations", headers=h, json={"name": "Second Org", "currency": "EUR"})
    assert r.status_code == 201 and r.json()["role"] == "owner"
    assert len(client.get("/api/v1/organizations", headers=h).json()) == 2


def test_invalid_timezone_rejected(client):
    h = auth_headers(client, "a@example.com")
    assert client.post("/api/v1/organizations", headers=h, json={"name": "X Org", "timezone": "Mars/Base"}).status_code == 422


def test_tenant_isolation(client):
    ha = auth_headers(client, "a@example.com", "Org A")
    hb = auth_headers(client, "b@example.com", "Org B")
    org_a = _org_id(client, ha)
    for method, path, kw in [
        ("get", f"/api/v1/organizations/{org_a}", {}),
        ("patch", f"/api/v1/organizations/{org_a}", {"json": {"name": "Hacked"}}),
        ("get", f"/api/v1/organizations/{org_a}/members", {}),
        ("get", f"/api/v1/organizations/{org_a}/audit-logs", {}),
        ("post", f"/api/v1/organizations/{org_a}/members", {"json": {"email": "x@example.com", "role": "viewer"}}),
    ]:
        r = getattr(client, method)(path, headers=hb, **kw)
        assert r.status_code == 404, (method, path, r.status_code)  # existence not even revealed
    assert [o["name"] for o in client.get("/api/v1/organizations", headers=hb).json()] == ["Org B"]


def _invite_and_join(client, owner_h, org_id, email, role):
    r = client.post(f"/api/v1/organizations/{org_id}/members", headers=owner_h, json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    token = last_token("invitations/accept")
    make_user(client, email)
    h = {"Authorization": f"Bearer {login(client, email).json()['access_token']}"}
    assert client.post("/api/v1/invitations/accept", headers=h, json={"token": token}).status_code == 200
    return h


def test_invitation_flow_and_roles(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    viewer = _invite_and_join(client, owner, org, "viewer@example.com", "viewer")
    members = client.get(f"/api/v1/organizations/{org}/members", headers=viewer)
    assert members.status_code == 200 and len(members.json()) == 2
    # viewer: read-only
    assert client.patch(f"/api/v1/organizations/{org}", headers=viewer, json={"name": "Nope"}).status_code == 403
    assert client.post(f"/api/v1/organizations/{org}/members", headers=viewer,
                       json={"email": "z@example.com", "role": "viewer"}).status_code == 403
    assert client.get(f"/api/v1/organizations/{org}/audit-logs", headers=viewer).status_code == 403


def test_invitation_bound_to_email(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    client.post(f"/api/v1/organizations/{org}/members", headers=owner, json={"email": "friend@example.com", "role": "viewer"})
    token = last_token("invitations/accept")
    intruder = auth_headers(client, "intruder@example.com")
    assert client.post("/api/v1/invitations/accept", headers=intruder, json={"token": token}).status_code == 400


def test_admin_cannot_escalate_or_touch_owner(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    admin = _invite_and_join(client, owner, org, "admin@example.com", "admin")
    me = client.get("/api/v1/users/me", headers=owner).json()["id"]
    # cannot invite an owner / admin
    assert client.post(f"/api/v1/organizations/{org}/members", headers=admin,
                       json={"email": "n@example.com", "role": "owner"}).status_code == 403
    # cannot demote or remove the owner
    assert client.patch(f"/api/v1/organizations/{org}/members/{me}", headers=admin, json={"role": "viewer"}).status_code == 403
    assert client.delete(f"/api/v1/organizations/{org}/members/{me}", headers=admin).status_code == 403
    # may manage lower roles
    assert client.post(f"/api/v1/organizations/{org}/members", headers=admin,
                       json={"email": "n@example.com", "role": "analyst"}).status_code == 201


def test_last_owner_protected(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    uid = client.get("/api/v1/users/me", headers=owner).json()["id"]
    assert client.patch(f"/api/v1/organizations/{org}/members/{uid}", headers=owner, json={"role": "viewer"}).status_code == 409
    assert client.delete(f"/api/v1/organizations/{org}/members/{uid}", headers=owner).status_code == 409


def test_remove_member_and_audit_trail(client):
    owner = auth_headers(client, "owner@example.com", "Acme")
    org = _org_id(client, owner)
    viewer = _invite_and_join(client, owner, org, "v@example.com", "viewer")
    vid = client.get("/api/v1/users/me", headers=viewer).json()["id"]
    assert client.delete(f"/api/v1/organizations/{org}/members/{vid}", headers=owner).status_code == 204
    assert client.get(f"/api/v1/organizations/{org}", headers=viewer).status_code == 404  # access gone immediately
    actions = [a["action"] for a in client.get(f"/api/v1/organizations/{org}/audit-logs", headers=owner).json()]
    assert {"member.invited", "member.joined", "member.removed", "organization.created"} <= set(actions)
