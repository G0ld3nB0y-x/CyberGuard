import hashlib
import io
import re

import pypdf
import pytest

from app.core.config import get_settings
from tests.conftest import auth_headers
from tests.test_organizations import _invite_and_join, _org_id
from tests.test_scans import Env, F, env  # noqa: F401


def text_of(pdf: bytes) -> str:
    r = pypdf.PdfReader(io.BytesIO(pdf))
    return re.sub(r"\s+", " ", " ".join(p.extract_text() or "" for p in r.pages))


def pages_of(pdf: bytes) -> int:
    return len(pypdf.PdfReader(io.BytesIO(pdf)).pages)


def seed(env: Env, n_scans=2):
    aid = env.asset("domain", "exemple.sn")
    ip = env.asset("ip", "8.8.8.8")
    for i in range(n_scans):
        fs = [F("port.exposed.3389", "ports", "high", "8.8.8.8:3389", title="Port 3389 (RDP) accessible depuis Internet",
                evidence={"ip": "8.8.8.8", "port": 3389, "service": "ms-wbt-server"}),
              F("port.exposed.2375", "ports", "critical", "8.8.8.8:2375", title="API Docker exposée", evidence={"ip": "8.8.8.8", "port": 2375}),
              F("dns.no_dmarc", "dns", "medium")]
        if i == 1:
            fs = fs[:2]                       # DMARC fixed between the two scans -> history shows a change
        env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": fs}
        env.scan(aid)
    return aid, ip


def create(env: Env, h=None, **body):
    return env.client.post(f"{env.base}/reports", headers=h or env.h, json=body)


def download(env: Env, rid, h=None):
    return env.client.get(f"{env.base}/reports/{rid}/download", headers=h or env.h)


def test_report_contains_every_required_section_and_real_data(env):
    seed(env)
    r = create(env, title="Rapport T4")
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["status"] == "ready" and rep["score"] is not None and rep["size_bytes"] > 5000 and rep["language"] == "fr"
    d = download(env, rep["id"])
    assert d.status_code == 200 and d.headers["content-type"] == "application/pdf" and d.content.startswith(b"%PDF")
    assert "attachment" in d.headers["content-disposition"] and ".pdf" in d.headers["content-disposition"]
    assert hashlib.sha256(d.content).hexdigest() == rep["sha256"] and len(d.content) == rep["size_bytes"]
    txt = text_of(d.content)
    for heading in ["1. Périmètre de l'évaluation", "2. Synthèse", "3. Score de sécurité", "4. Inventaire des actifs", "5. Répartition des vulnérabilités",
                    "6. Vulnérabilités critiques et élevées", "7. Preuves techniques", "8. Recommandations de remédiation",
                    "9. Comparaison historique", "10. Avertissement et méthodologie"]:
        assert heading in txt, heading
    assert "Acme" in txt and f"{rep['score']}/100" in txt                            # org name + the same score as the dashboard
    assert "exemple.sn" in txt and "8.8.8.8" in txt and "API Docker exposée" in txt
    assert "ms-wbt-server" in txt                                                    # technical evidence
    assert "Autorisation manuelle" in txt                                            # how each asset was authorised
    assert "gain estimé" in txt and "Comparaison historique" in txt and "Dernières mesures" in txt
    assert pages_of(d.content) >= 6


def test_report_score_matches_the_dashboard_exactly(env):
    seed(env)
    dash = env.client.get(f"{env.base}/security/overview", headers=env.h).json()["score"]["score"]
    rep = create(env).json()
    assert rep["score"] == dash


def test_report_never_claims_certification_or_compliance_and_states_limits(env):
    seed(env)
    txt = text_of(download(env, create(env).json()["id"]).content)
    assert "ne constitue ni une certification" in txt and "attestation de conformité" in txt
    assert "ne détectent pas les versions logicielles vulnérables" in txt and "version v1" in txt
    for claim in ["est certifié", "est conforme", "entièrement sécurisé", "100 % sécurisé", "garantit la sécurité", "fully secure", "is certified", "is compliant"]:
        assert claim not in txt.lower(), claim


def test_english_report(env):
    seed(env)
    txt = text_of(download(env, create(env, language="en").json()["id"]).content)
    assert "1. Assessment scope" in txt and "10. Disclaimer and methodology" in txt and "Security report" in txt
    assert "not a certification" in txt and "Périmètre" not in txt


def test_markup_in_user_controlled_text_is_inert(env):
    """Paragraph markup like <img src=file> must be shown as text, never executed (local file read)."""
    seed(env, n_scans=1)
    evil = '<img src="/etc/passwd" width="40" height="40"/> <b>Acme</b> & Co "SA" <font size=99>'
    assert env.client.patch(f"/api/v1/organizations/{env.org}", headers=env.h, json={"name": evil}).status_code == 200
    env.spec["exemple.sn"] = {"ran": ["ports"], "findings": [F("port.exposed.2375", "ports", "critical", "z", title='<a href="file:///etc/passwd">x</a><img src="/etc/shadow"/> 日本語 😀',
                                                                evidence={"banner": '<img src="/etc/hostname"/>', "note": "é à ç – “quotes” — ok"})]}
    from app.core.config import get_settings as gs
    gs().scan_cooldown_minutes = 0
    aid = env.client.get(f"{env.base}/assets", headers=env.h).json()["items"][-1]["id"]
    env.scan(aid)
    r = create(env, title='Titre <b>gras</b> & "x"')
    assert r.status_code == 201, r.text
    pdf = download(env, r.json()["id"]).content
    txt = text_of(pdf)
    assert '<img src="/etc/passwd"' in txt and "<b>Acme</b>" in txt          # displayed literally
    assert "root:" not in txt                                                # no local file content leaked into the document
    assert "é à ç" in txt                                                    # accents survive
    assert pages_of(pdf) >= 3


def test_preconditions_and_scope(env):
    assert create(env).status_code == 422                                    # no asset at all
    aid = env.asset("domain", "exemple.sn")
    r = create(env)
    assert r.status_code == 422 and "lancez une analyse" in r.json()["detail"]      # assets but nothing measured: no empty "all good" report
    env.spec["exemple.sn"] = {"ran": ["dns"], "findings": [F()]}
    env.scan(aid)
    other = env.asset("domain", "autre.sn")                                  # verified, never scanned
    assert create(env, asset_ids=[other]).status_code == 422                 # that scope has no measurement
    r = create(env, asset_ids=[aid])
    assert r.status_code == 201
    txt = text_of(download(env, r.json()["id"]).content)
    assert "autre.sn" not in txt and "périmètre partiel" in txt
    assert create(env, asset_ids=["00000000-0000-0000-0000-000000000001"]).status_code == 404


def test_evidence_can_be_left_out_and_long_lists_are_capped(env, monkeypatch):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"ran": ["ports"], "findings": [F(f"port.exposed.{n}", "ports", "high", str(n)) for n in range(30)]}
    env.scan(aid)
    monkeypatch.setattr(get_settings(), "report_max_findings", 5)
    txt = text_of(download(env, create(env, include_evidence=False).json()["id"]).content)
    assert "option désactivée" in txt and "25 autre(s) vulnérabilité(s) non détaillée(s)" in txt


def test_roles_tenant_isolation_and_audit(env, client):
    seed(env)
    viewer = _invite_and_join(client, env.h, env.org, "v@example.com", "viewer")
    analyst = _invite_and_join(client, env.h, env.org, "an@example.com", "analyst")
    assert create(env, h=viewer).status_code == 403
    rid = create(env, h=analyst).json()["id"]
    assert client.get(f"{env.base}/reports", headers=viewer).json()["total"] == 1
    assert download(env, rid, h=viewer).status_code == 200                   # read-only role may read
    assert client.delete(f"{env.base}/reports/{rid}", headers=analyst).status_code == 403
    hb = auth_headers(client, "b@b.sn", "Org B")
    org_b = _org_id(client, hb)
    assert client.get(f"/api/v1/organizations/{env.org}/reports", headers=hb).status_code == 404
    assert client.get(f"/api/v1/organizations/{org_b}/reports/{rid}", headers=hb).status_code == 404
    assert client.get(f"/api/v1/organizations/{org_b}/reports/{rid}/download", headers=hb).status_code == 404
    assert client.get(f"/api/v1/organizations/{org_b}/reports", headers=hb).json()["total"] == 0
    actions = {a["action"] for a in client.get(f"/api/v1/organizations/{env.org}/audit-logs?limit=100", headers=env.h).json()}
    assert {"report.generated", "report.downloaded"} <= actions
    assert client.delete(f"{env.base}/reports/{rid}", headers=env.h).status_code == 204
    assert download(env, rid).status_code == 404


def test_list_never_ships_the_pdf_and_quota(env, monkeypatch):
    seed(env, n_scans=1)
    monkeypatch.setattr(get_settings(), "max_reports_per_org", 1)
    assert create(env).status_code == 201
    assert create(env).status_code == 409
    item = env.client.get(f"{env.base}/reports", headers=env.h).json()["items"][0]
    assert "content" not in item and item["size_bytes"] > 0


@pytest.mark.parametrize("name", ["ok", "sans-accent"])
def test_download_filename_is_safe(env, name):
    seed(env, n_scans=1)
    rid = create(env, title=f'../../{name}"; evil').json()["id"]
    cd = download(env, rid).headers["content-disposition"]
    assert re.fullmatch(r'attachment; filename="[a-z0-9-]+\.pdf"', cd)
