import random
import uuid

import pytest

from app.services import scoring
from app.services.scoring import Inputs, Lite, asset_scores, level_for, org_score
from tests.conftest import auth_headers
from tests.test_organizations import _invite_and_join, _org_id
from tests.test_scans import Env, F, env  # noqa: F401  (env is a pytest fixture)


def overview(env: Env):
    r = env.client.get(f"{env.base}/security/overview", headers=env.h)
    assert r.status_code == 200, r.text
    return r.json()


def test_nothing_measured_means_no_score_not_100(env):
    env.asset("domain", "exemple.sn")              # verified but never scanned
    o = overview(env)
    assert o["score"]["score"] is None and o["score"]["level"] == "unmeasured"
    assert o["score"]["assets_verified"] == 1 and o["score"]["assets_measured"] == 0
    assert o["actions"] == [] and o["history"] == []


def test_single_asset_penalties_and_confidence(env):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [F("port.exposed.3389", "ports", "high", "1:3389")]}
    env.scan(aid)
    s = overview(env)["score"]
    assert s["score"] == 85 and s["level"] == "good" and s["open_by_severity"]["high"] == 1
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [F("port.exposed.3389", "ports", "high", "1:3389", confidence="likely")]}
    env.scan(aid)
    assert overview(env)["score"]["score"] == 93   # a "likely" finding weighs half: 100 - 7.5


def test_weakest_asset_cannot_hide_in_the_average(env):
    clean, weak = env.asset("domain", "propre.sn"), env.asset("domain", "faible.sn")
    env.spec["propre.sn"] = {"ran": ["dns"], "findings": []}
    env.spec["faible.sn"] = {"ran": ["dns", "ports"], "findings": [F("port.exposed.3389", "ports", "high", "a"), F("port.exposed.445", "ports", "high", "b")]}
    env.scan([clean, weak])
    s = overview(env)["score"]
    by = {a["value"]: a["score"] for a in s["per_asset"]}
    assert by == {"faible.sn": 70, "propre.sn": 100}
    assert s["score"] == 78 and s["level"] == "fair"      # 0.5 * 85 + 0.5 * 70, not 85
    assert [a["value"] for a in s["per_asset"]][0] == "faible.sn"   # worst first


def test_unscanned_assets_and_empty_scans_are_not_counted_as_secure(env):
    scanned, never, empty = env.asset("domain", "mesure.sn"), env.asset("domain", "jamais.sn"), env.asset("domain", "vide.sn")
    env.spec["mesure.sn"] = {"ran": ["dns"], "findings": []}
    env.spec["vide.sn"] = {"ran": [], "findings": [], "status": "completed"}    # nothing actually ran
    env.scan([scanned, empty])
    s = overview(env)["score"]
    assert s["assets_measured"] == 1 and s["assets_verified"] == 3 and [a["value"] for a in s["per_asset"]] == ["mesure.sn"]
    assert never  # registered, verified, not measured


def test_resolved_and_accepted_findings_do_not_penalise_but_accepted_is_disclosed(env):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [F("dns.no_dmarc", "dns", "medium"), F("port.exposed.3389", "ports", "high", "x")]}
    env.scan(aid)
    assert overview(env)["score"]["score"] == 79
    fid = next(f["id"] for f in env.findings()["items"] if f["check_id"] == "port.exposed.3389")
    env.client.patch(f"{env.base}/findings/{fid}", headers=env.h, json={"status": "accepted_risk", "status_note": "VPN en place"})
    s = overview(env)["score"]
    assert s["score"] == 94 and s["accepted_risk_count"] == 1       # raised by a human decision, and disclosed as such
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": []}
    env.scan(aid)
    assert overview(env)["score"]["score"] == 100


def test_score_never_goes_below_zero(env):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"ran": ["ports"], "findings": [F(f"port.exposed.{n}", "ports", "critical", str(n)) for n in range(5)]}
    env.scan(aid)
    s = overview(env)["score"]
    assert s["score"] == 0 and s["level"] == "critical"


def test_recommended_actions_are_ranked_by_real_score_gain(env, db_session):
    a, b = env.asset("domain", "a.sn"), env.asset("domain", "b.sn")
    env.spec["a.sn"] = {"ran": ["dns", "ports"], "findings": [F("dns.no_dmarc", "dns", "medium"), F("port.exposed.3389", "ports", "high", "a")]}
    env.spec["b.sn"] = {"ran": ["dns"], "findings": [F("dns.no_dmarc", "dns", "medium")]}
    env.scan([a, b])
    o = overview(env)
    base, actions = o["score"]["score"], o["actions"]
    assert base == 83                                                   # a=79, b=94 -> 0.5*86.5 + 0.5*79
    assert [(x["check_id"], x["score_gain"]) for x in actions] == [("port.exposed.3389", 11), ("dns.no_dmarc", 6)]
    dmarc = actions[1]
    assert dmarc["count"] == 2 and dmarc["assets"] == ["a.sn", "b.sn"] and dmarc["remediation"]
    inp = scoring.load_inputs(db_session, uuid.UUID(env.org))
    for act in actions:       # the promised gain is exactly what the formula yields once that problem is fixed
        assert scoring.org_score(inp, exclude_check=act["check_id"]) - base == act["score_gain"]


def test_history_snapshots_and_weekly_trend(env):
    aid = env.asset("domain", "exemple.sn")
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [F("dns.no_dmarc", "dns", "medium"), F("port.exposed.3389", "ports", "high", "x")]}
    env.scan(aid)
    env.spec["exemple.sn"] = {"ran": ["dns", "ports"], "findings": [F("port.exposed.3389", "ports", "high", "x")]}   # DMARC fixed
    env.scan(aid)
    env.spec["exemple.sn"] = {"status": "failed", "error": "x", "ran": [], "findings": []}
    env.scan(aid)                                                                                  # failed scan: no snapshot
    o = overview(env)
    assert [h["score"] for h in o["history"]] == [79, 85] and [h["open_total"] for h in o["history"]] == [2, 1]
    assert len(o["weekly"]) == 12 and o["weekly"][-1]["new"] == 2 and o["weekly"][-1]["resolved"] == 1


def test_overview_roles_and_tenant_isolation(env, client):
    viewer = _invite_and_join(client, env.h, env.org, "v@example.com", "viewer")
    assert client.get(f"{env.base}/security/overview", headers=viewer).status_code == 200
    hb = auth_headers(client, "b@b.sn", "Org B")
    assert client.get(f"/api/v1/organizations/{env.org}/security/overview", headers=hb).status_code == 404
    org_b = _org_id(client, hb)
    assert client.get(f"/api/v1/organizations/{org_b}/security/overview", headers=hb).json()["score"]["score"] is None
    assert overview(env)["score"]["weights"] == scoring.WEIGHTS and overview(env)["score"]["method_version"] == "v1"


@pytest.mark.parametrize("seed", range(5))
def test_score_is_bounded_and_monotone(seed):
    """Property: score is always in [0,100] and adding a finding can never raise it."""
    rnd = random.Random(seed)  # noqa: S311
    ids = [uuid.uuid4() for _ in range(4)]
    inp = Inputs(measured={i: (f"{n}.sn", "domain", None) for n, i in enumerate(ids)})
    last = org_score(inp)
    assert last == 100
    for _ in range(40):
        inp.findings.append(Lite(rnd.choice(ids), f"c{rnd.randint(0, 9)}", rnd.choice(list(scoring.WEIGHTS)),
                                 rnd.choice(["confirmed", "likely"]), "t", "r"))
        now = org_score(inp)
        assert 0 <= now <= 100 and now <= last
        assert all(0 <= v <= 100 for v in asset_scores(inp).values())
        last = now


def test_levels():
    assert [level_for(x) for x in (None, 100, 80, 79, 60, 59, 40, 39, 0)] == ["unmeasured", "good", "good", "fair", "fair", "poor", "poor", "critical", "critical"]
