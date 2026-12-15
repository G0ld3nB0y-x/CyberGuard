import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scanner"))  # dev/test: real scanner engine

os.environ.update({
    "SECRET_KEY": "test-secret-key-test-secret-key-0123456789",
    "ENVIRONMENT": "test",
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL", "sqlite://"),
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.rate_limit import reset_rate_limits  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.rls import rls_statements  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.services import email as email_service  # noqa: E402

PASSWORD = "Sup3rSecretPass!"


@pytest.fixture()
def db_session():
    url = os.environ["DATABASE_URL"]
    kwargs = {"connect_args": {"check_same_thread": False}, "poolclass": StaticPool} if url.startswith("sqlite") else {}
    engine = create_engine(url, **kwargs)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:  # the whole API suite runs UNDER row-level security
            for stmt in rls_statements():
                conn.exec_driver_sql(stmt)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    yield session
    session.close()
    Base.metadata.drop_all(engine)


@pytest.fixture()
def client(db_session):
    def _db():
        yield db_session

    app.dependency_overrides[get_db] = _db
    email_service.outbox.clear()
    reset_rate_limits()
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def last_token(kind: str) -> str:
    for mail in reversed(email_service.outbox):
        m = re.search(rf"{kind}\?token=([\w-]+)", mail["body"])
        if m:
            return m.group(1)
    raise AssertionError(f"no {kind} email found")


def make_user(client, email, org_name=None, verify=True, name="Test User"):
    body = {"email": email, "password": PASSWORD, "full_name": name}
    if org_name:
        body["organization_name"] = org_name
    r = client.post("/api/v1/auth/register", json=body)
    assert r.status_code == 202, r.text
    if verify:
        assert client.post("/api/v1/auth/verify-email", json={"token": last_token("verify-email")}).status_code == 200


def login(client, email, password=PASSWORD):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    return r


def auth_headers(client, email, org_name=None):
    make_user(client, email, org_name)
    r = login(client, email)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
