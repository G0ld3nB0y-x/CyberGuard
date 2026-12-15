from sqlalchemy import select

from app.models import User
from tests.conftest import PASSWORD, auth_headers, last_token, login, make_user


def test_health(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}
    assert client.get("/api/v1/health/ready").status_code == 200


def test_register_login_me(client):
    h = auth_headers(client, "Alice@Example.com", "Acme SARL")
    me = client.get("/api/v1/users/me", headers=h)
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com" and me.json()["email_verified"] is True
    assert "password" not in me.text


def test_password_is_argon2id_and_never_exposed(client, db_session):
    make_user(client, "a@example.com")
    u = db_session.scalar(select(User))
    assert u.password_hash.startswith("$argon2id$")


def test_weak_password_rejected(client):
    r = client.post("/api/v1/auth/register", json={"email": "a@b.co", "password": "short", "full_name": "A"})
    assert r.status_code == 422


def test_register_does_not_reveal_existing_email(client):
    make_user(client, "a@example.com")
    r = client.post("/api/v1/auth/register", json={
        "email": "a@example.com", "password": PASSWORD, "full_name": "X"})
    assert r.status_code == 202


def test_login_requires_verified_email(client):
    make_user(client, "a@example.com", verify=False)
    assert login(client, "a@example.com").status_code == 403


def test_wrong_password_and_unknown_user_same_error(client):
    make_user(client, "a@example.com")
    r1 = login(client, "a@example.com", "WrongPassword123")
    r2 = login(client, "nobody@example.com", "WrongPassword123")
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_account_lockout(client):
    make_user(client, "a@example.com")
    for _ in range(5):
        login(client, "a@example.com", "WrongPassword123")
    assert login(client, "a@example.com").status_code == 401  # correct password, but locked


def test_login_rate_limit(client):
    codes = [login(client, "x@example.com", "WrongPassword123").status_code for _ in range(12)]
    assert 429 in codes


def test_protected_endpoint_needs_token(client):
    assert client.get("/api/v1/users/me").status_code == 401
    assert client.get("/api/v1/organizations", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_refresh_rotation_and_reuse_detection(client):
    make_user(client, "a@example.com")
    assert login(client, "a@example.com").status_code == 200
    old = client.cookies.get("cg_refresh")
    assert client.post("/api/v1/auth/refresh").status_code == 200
    new = client.cookies.get("cg_refresh")
    assert old != new
    client.cookies.set("cg_refresh", old, path="/api/v1/auth")  # replay a rotated token
    assert client.post("/api/v1/auth/refresh").status_code == 401
    client.cookies.set("cg_refresh", new, path="/api/v1/auth")  # whole family now revoked
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_logout_revokes_session(client):
    make_user(client, "a@example.com")
    login(client, "a@example.com")
    assert client.post("/api/v1/auth/logout").status_code == 204
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_password_reset_flow(client):
    make_user(client, "a@example.com")
    client.post("/api/v1/auth/forgot-password", json={"email": "a@example.com"})
    tok = last_token("reset-password")
    new_pw = "BrandNewPassw0rd!"
    assert client.post("/api/v1/auth/reset-password", json={"token": tok, "new_password": new_pw}).status_code == 200
    assert client.post("/api/v1/auth/reset-password", json={"token": tok, "new_password": new_pw}).status_code == 400  # one-time
    assert login(client, "a@example.com").status_code == 401
    assert login(client, "a@example.com", new_pw).status_code == 200


def test_forgot_password_unknown_email_is_silent(client):
    assert client.post("/api/v1/auth/forgot-password", json={"email": "ghost@example.com"}).status_code == 202


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
