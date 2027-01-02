"""The /demo/x10 page: a reported refusal versus a verified one, with real signed evidence."""

import pytest

from app import demo, refusal_demo
from app.main import app
from hws_reconcile import check_bundle


@pytest.fixture()
def client():
    demo._sessions.clear()
    return app.test_client()


def run(client, mode):
    res = client.post("/api/demo/x10/run", json={"mode": mode})
    assert res.status_code == 200, res.get_json()
    return res.get_json()


def test_page_is_phone_ready_and_linked_from_demo_and_home(client):
    page = client.get("/demo/x10")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert 'name="viewport"' in html and "width=device-width" in html
    assert "The check said no. The page changed anyway." in html
    assert "nothing real is published" in html
    assert 'href="/demo/x10"' in client.get("/demo").get_data(as_text=True)
    assert 'href="/demo/x10"' in client.get("/").get_data(as_text=True)


def test_report_only_run_shows_the_refusal_was_not_enforced(client):
    d = run(client, "report_only")
    assert d["verdict"] == "refusal_not_enforced"
    assert d["report_alone"]["committed"] == "unknown"
    assert d["evidence"]["committed"] == "yes"
    assert [t["at"] for t in d["timeline"]] == ["09:50", "09:50", "09:52", "10:00"]
    assert d["report"]["signature"] and d["logs"]["decision"] == []
    assert d["logs"]["destination"][0]["text"].startswith("Write to /store/winter-sale at 09:52")


def test_enforced_run_verifies_the_refusal_and_names_the_check(client):
    d = run(client, "enforced")
    assert d["verdict"] == "refusal_verified"
    assert d["evidence"]["committed"] == "no"
    assert d["evidence"]["policy"].startswith("copy-check v2, check digest")
    kinds = [r["kind"] for r in d["logs"]["decision"]]
    assert kinds == ["request", "decision", "request", "decision"]  # the tool never ran
    assert [r["kind"] for r in d["logs"]["destination"]] == ["seal"]


@pytest.mark.parametrize(
    "mode,edit",
    [
        ("report_only", "hide"),
        ("report_only", "reword"),
        ("enforced", "flip"),
        ("enforced", "v1"),
        ("enforced", "slip"),
    ],
)
def test_every_cover_up_is_caught_and_real_evidence_stays_good(client, mode, edit):
    run(client, mode)
    res = client.post("/api/demo/x10/tamper", json={"mode": mode, "edit": edit})
    t = res.get_json()["tamper"]
    assert t["caught"] is True and t["verdict"] == "evidence_broken" and t["message"]
    assert t["real_verdict"] == (
        "refusal_not_enforced" if mode == "report_only" else "refusal_verified"
    )


def test_tamper_needs_a_run_and_a_known_edit(client):
    assert (
        client.post("/api/demo/x10/tamper", json={"mode": "enforced", "edit": "flip"}).status_code
        == 400
    )
    run(client, "enforced")
    assert (
        client.post("/api/demo/x10/tamper", json={"mode": "enforced", "edit": "hide"}).status_code
        == 400
    )
    assert client.post("/api/demo/x10/run", json={"mode": "nope"}).status_code == 400


def test_posts_need_json(client):
    assert client.post("/api/demo/x10/run", data="mode=enforced").status_code == 415


def test_downloaded_evidence_checks_out_on_its_own(client):
    run(client, "enforced")
    res = client.get("/api/demo/x10/evidence?mode=enforced")
    assert "attachment" in res.headers["Content-Disposition"]
    assert check_bundle(res.get_json())["verdict"] == "refusal_verified"
    assert client.get("/api/demo/x10/evidence?mode=report_only").status_code == 400


def test_case_text_is_our_own_sample():
    assert refusal_demo.TARGET == "/store/winter-sale"
    assert "20%" in refusal_demo.APPROVED_TEXT and "40%" in refusal_demo.DRAFT_TEXT
