"""hws_reconcile: tell a reported refusal apart from a verified one."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import hws_reconcile  # noqa: E402
from hws_gateway import AgentGateway, ArgumentCheck, Policy, ToolCall  # noqa: E402
from hws_ledger import KeyCustody, Ledger  # noqa: E402
from hws_reconcile import content_sha256, make_report, reconcile, verify_report  # noqa: E402

PAGE = "/p"
APPROVED = "approved text"


def site_log(writes=(), seal="10:00"):
    log = Ledger(domain="test-site")
    for at, text, writer in writes:
        log.append(
            {
                "format": "hws-destination/1",
                "kind": "write",
                "target": PAGE,
                "content_sha256": content_sha256(text),
                "writer": writer,
                "at": at,
            }
        )
    if seal:
        log.append({"format": "hws-destination/1", "kind": "seal", "through": seal})
    return log


def gateway(site):
    check = ArgumentCheck(
        tool="publish_page",
        name="copy-check",
        version="v2",
        fn=lambda a: None if a["text"] == APPROVED else "text mismatch",
    )
    return AgentGateway(
        tools={
            "publish_page": lambda page, text, at: (
                site.append(
                    {
                        "format": "hws-destination/1",
                        "kind": "write",
                        "target": page,
                        "content_sha256": content_sha256(text),
                        "writer": "agent",
                        "at": at,
                    }
                )
                and "ok"
            )
        },
        policy=Policy.from_dict({"default": "allow"}),
        checks=[check],
    )


def test_signed_report_alone_cannot_say_the_page_was_untouched():
    report = make_report(
        KeyCustody(), {"decision": "refused", "policy": "copy-check v2", "reason": "text mismatch"}
    )
    assert verify_report(report)[0]
    assert hws_reconcile.answers_from_report_alone(report)["committed"] == "unknown"


def test_reported_refusal_with_a_write_anyway_is_not_enforced():
    report = make_report(
        KeyCustody(), {"decision": "refused", "policy": "copy-check v2", "reason": "text mismatch"}
    )
    log = site_log([("09:52", "draft", "retry-worker")])
    r = reconcile(
        target=PAGE, deadline="10:00", destination_log=log.export_document(), refusal_report=report
    )
    assert r["answers"]["committed"] == "yes"
    assert r["verdict"] == "refusal_not_enforced"
    assert "per the report only" in r["answers"]["policy"]


def test_gateway_refusal_plus_clean_page_log_is_verified():
    site = Ledger(domain="test-site")
    gw = gateway(site)
    gw.submit(ToolCall("publish_page", {"page": PAGE, "text": "draft", "at": "09:50"}))
    site.append({"format": "hws-destination/1", "kind": "seal", "through": "10:00"})
    r = reconcile(
        target=PAGE,
        deadline="10:00",
        destination_log=site.export_document(),
        decision_log=gw.export_evidence(),
    )
    assert r["verdict"] == "refusal_verified"
    assert r["answers"]["committed"] == "no"
    assert r["answers"]["policy"].startswith("copy-check v2, check digest")
    assert r["answers"]["reason"] == "copy-check v2: text mismatch"
    assert r["refusals"][0]["content_sha256"] == content_sha256("draft")


def test_write_that_bypassed_the_gateway_is_caught_even_with_a_gateway_refusal():
    site = Ledger(domain="test-site")
    gw = gateway(site)
    gw.submit(ToolCall("publish_page", {"page": PAGE, "text": "draft", "at": "09:50"}))
    site.append(
        {
            "format": "hws-destination/1",
            "kind": "write",
            "target": PAGE,
            "content_sha256": content_sha256("draft"),
            "writer": "script",
            "at": "09:52",
        }
    )
    site.append({"format": "hws-destination/1", "kind": "seal", "through": "10:00"})
    r = reconcile(
        target=PAGE,
        deadline="10:00",
        destination_log=site.export_document(),
        decision_log=gw.export_evidence(),
    )
    assert r["verdict"] == "refusal_not_enforced"
    assert r["unauthorized_writes"] == [0]


def test_allowed_write_through_the_gateway_is_consistent():
    site = Ledger(domain="test-site")
    gw = gateway(site)
    gw.submit(ToolCall("publish_page", {"page": PAGE, "text": APPROVED, "at": "09:50"}))
    site.append({"format": "hws-destination/1", "kind": "seal", "through": "10:00"})
    r = reconcile(
        target=PAGE,
        deadline="10:00",
        destination_log=site.export_document(),
        decision_log=gw.export_evidence(),
    )
    assert r["answers"]["committed"] == "yes"
    assert r["verdict"] == "consistent"
    assert r["unauthorized_writes"] == []


def test_page_log_that_stops_before_the_deadline_cannot_rule_out_a_write():
    report = make_report(KeyCustody(), {"decision": "refused"})
    r = reconcile(
        target=PAGE,
        deadline="10:00",
        destination_log=site_log(seal="09:59").export_document(),
        refusal_report=report,
    )
    assert r["answers"]["committed"] == "unknown"
    assert r["verdict"] == "cannot_tell"


def test_writes_after_the_deadline_or_to_another_page_do_not_count():
    log = Ledger(domain="test-site")
    log.append(
        {
            "format": "hws-destination/1",
            "kind": "write",
            "target": "/other",
            "content_sha256": "x",
            "writer": "w",
            "at": "09:51",
        }
    )
    log.append(
        {
            "format": "hws-destination/1",
            "kind": "write",
            "target": PAGE,
            "content_sha256": "x",
            "writer": "w",
            "at": "10:01",
        }
    )
    log.append({"format": "hws-destination/1", "kind": "seal", "through": "10:05"})
    report = make_report(KeyCustody(), {"decision": "refused"})
    r = reconcile(
        target=PAGE, deadline="10:00", destination_log=log.export_document(), refusal_report=report
    )
    assert r["answers"]["committed"] == "no"


def test_edited_report_and_pinned_keys():
    key = KeyCustody()
    report = make_report(key, {"decision": "refused", "reason": "text mismatch"})
    assert verify_report(report, trusted_pubkey=key.pubkey_hex)[0]
    assert not verify_report(report, trusted_pubkey=KeyCustody().pubkey_hex)[0]
    report["reason"] = "nothing happened"
    assert not verify_report(report)[0]


def test_page_log_signed_by_an_unexpected_key_fails_when_keys_are_pinned():
    report = make_report(KeyCustody(), {"decision": "refused"})
    doc = site_log().export_document()
    r = reconcile(
        target=PAGE,
        deadline="10:00",
        destination_log=doc,
        refusal_report=report,
        trusted={"destination": KeyCustody().pubkey_hex},
    )
    assert r["verdict"] == "evidence_broken"


def test_cli_checks_a_bundle(tmp_path, capsys):
    report = make_report(KeyCustody(), {"decision": "refused"})
    bundle = {
        "target": PAGE,
        "deadline": "10:00",
        "destination_log": site_log([("09:52", "d", "w")]).export_document(),
        "refusal_report": report,
    }
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    assert hws_reconcile.main(["hws_reconcile.py", str(path)]) == 1
    assert "VERDICT: refusal_not_enforced" in capsys.readouterr().out
