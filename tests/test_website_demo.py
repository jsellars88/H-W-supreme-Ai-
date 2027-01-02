"""The /demo page: a visitor drives the Agent Gateway and checks the signed ledger."""

import pytest

from app import demo
from app.main import app
from hws_ledger import verify_document


@pytest.fixture()
def client():
    demo._sessions.clear()
    return app.test_client()


def post(client, url, body=None):
    return client.post(url, json=body if body is not None else {})


def run(client, scenario):
    res = post(client, "/api/demo/run", {"scenario": scenario})
    assert res.status_code == 200, res.get_json()
    return res.get_json()


def test_demo_page_is_phone_ready_and_linked_from_home(client):
    page = client.get("/demo")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert 'name="viewport"' in html and "width=device-width" in html
    assert "See what an AI agent is allowed to do" in html
    assert 'href="/"' in html
    assert "nothing real happens" in html
    home = client.get("/").get_data(as_text=True)
    assert 'href="/demo"' in home


def test_state_starts_empty_and_sets_a_private_cookie(client):
    res = client.get("/api/demo/state")
    data = res.get_json()
    assert [s["id"] for s in data["scenarios"]] == ["lookup", "refund", "close", "email"]
    assert data["ledger"]["entry_count"] == 0 and data["pending"] == []
    cookie = res.headers["Set-Cookie"]
    assert demo.COOKIE in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert res.headers["Cache-Control"] == "no-store"


def test_lookup_runs_and_is_recorded(client):
    data = run(client, "lookup")
    assert data["last_result"]["status"] == "executed"
    assert data["last_result"]["output"]["order_id"] == "A17"
    kinds = [r["kind"] for r in reversed(data["ledger"]["records"])]
    assert kinds == ["request", "decision", "result"]
    assert data["ledger"]["valid"] is True


def test_close_account_is_refused_by_policy(client):
    data = run(client, "close")
    assert data["last_result"]["status"] == "refused"
    assert data["last_result"]["reason"] == "humans only"


def test_refund_waits_for_two_signoffs_then_runs(client):
    data = run(client, "refund")
    assert data["last_result"]["status"] == "held"
    (held,) = data["pending"]
    rid = held["request_id"]
    assert held["approvals_needed"] == 2

    data = post(client, "/api/demo/approve", {"request_id": rid, "approver": "ops_lead"}).get_json()
    assert data["last_result"]["status"] == "held" and data["pending"][0]["approved_by"] == ["ops_lead"]

    again = post(client, "/api/demo/approve", {"request_id": rid, "approver": "ops_lead"})
    assert again.status_code == 409  # one person counts once

    data = post(client, "/api/demo/approve", {"request_id": rid, "approver": "finance_lead"}).get_json()
    assert data["last_result"]["status"] == "executed"
    assert data["pending"] == []
    assert data["ledger"]["valid"] is True


def test_unlisted_tool_holds_for_one_signoff_and_a_no_refuses_it(client):
    data = run(client, "email")
    assert data["last_result"]["status"] == "held"
    assert data["last_result"]["approvals_needed"] == 1
    rid = data["pending"][0]["request_id"]
    data = post(
        client, "/api/demo/approve", {"request_id": rid, "approver": "finance_lead", "approve": False}
    ).get_json()
    assert data["last_result"]["status"] == "refused"
    assert data["last_result"]["reason"] == "denied by finance_lead"


def test_safe_arrest_refuses_everything_and_is_recorded(client):
    held = run(client, "refund")["pending"][0]["request_id"]
    data = post(client, "/api/demo/safe-arrest", {"active": True}).get_json()
    assert data["safe_arrest"] is True
    assert data["ledger"]["records"][0]["kind"] == "safe_arrest"

    assert run(client, "lookup")["last_result"]["reason"] == "Safe Arrest State is active"

    post(client, "/api/demo/approve", {"request_id": held, "approver": "ops_lead"})
    data = post(client, "/api/demo/approve", {"request_id": held, "approver": "finance_lead"}).get_json()
    assert data["last_result"]["status"] == "refused"

    data = post(client, "/api/demo/safe-arrest", {"active": False}).get_json()
    assert run(client, "lookup")["last_result"]["status"] == "executed"
    assert data["ledger"]["valid"] is True


def test_tampering_with_a_copy_is_caught_and_the_real_record_stays_valid(client):
    assert post(client, "/api/demo/tamper").status_code == 400  # nothing to edit yet
    run(client, "close")
    data = post(client, "/api/demo/tamper").get_json()
    t = data["tamper"]
    assert t["copy_valid"] is False
    assert t["real_valid"] is True
    assert "refuse -> allow" in t["changed"]


def test_downloaded_evidence_checks_out_on_its_own(client):
    run(client, "lookup")
    run(client, "close")
    res = client.get("/api/demo/evidence")
    assert "attachment" in res.headers["Content-Disposition"]
    ok, message = verify_document(res.get_json())
    assert ok, message
    assert res.get_json()["entry_count"] == 5  # 3 for the lookup, 2 for the refusal


def test_visitors_do_not_see_each_others_records(client):
    run(client, "lookup")
    other = app.test_client()
    assert other.get("/api/demo/state").get_json()["ledger"]["entry_count"] == 0


def test_reset_starts_a_fresh_ledger(client):
    run(client, "lookup")
    data = post(client, "/api/demo/reset").get_json()
    assert data["ledger"]["entry_count"] == 0


def test_bad_input_is_rejected(client):
    assert client.post("/api/demo/run", data="scenario=lookup").status_code == 415
    assert post(client, "/api/demo/run", {"scenario": "drop_tables"}).status_code == 400
    assert post(client, "/api/demo/approve", {"request_id": "x", "approver": "ceo"}).status_code == 400
    assert post(client, "/api/demo/approve", {"request_id": "x", "approver": "ops_lead"}).status_code == 409


def test_each_visit_has_an_action_budget(client, monkeypatch):
    monkeypatch.setattr(demo, "MAX_ACTIONS", 2)
    run(client, "lookup")
    run(client, "lookup")
    assert post(client, "/api/demo/run", {"scenario": "lookup"}).status_code == 429


def test_sessions_are_capped(client, monkeypatch):
    monkeypatch.setattr(demo, "MAX_SESSIONS", 3)
    for _ in range(5):
        app.test_client().get("/api/demo/state")
    assert len(demo._sessions) <= 3
