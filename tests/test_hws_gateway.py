"""The WhiteSwan Agent Gateway (hws_gateway.py): policy, signed approvals, ledger, adapters."""

import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hws_gateway import (  # noqa: E402
    AgentGateway,
    ApprovalError,
    Policy,
    Status,
    ToolCall,
    from_anthropic,
    from_mcp,
    from_openai,
    request_digest,
    sign_approval,
    to_anthropic,
    to_mcp,
    to_openai,
)
from hws_ledger import KeyCustody, Ledger, SQLiteStore, verify_document  # noqa: E402

POLICY = {
    "default": "hold",
    "rules": [
        {"tool": "search_*", "verdict": "allow"},
        {"tool": "send_payment", "verdict": "hold", "approvals": 2},
        {"tool": "delete_*", "verdict": "refuse", "reason": "never from an agent"},
    ],
}


def _tools(log):
    def search_docs(query):
        log.append(("search_docs", query))
        return {"hits": [f"doc about {query}"]}

    def send_payment(to, amount):
        log.append(("send_payment", to, amount))
        return f"sent {amount} to {to}"

    def delete_records(table):
        log.append(("delete_records", table))
        return "deleted"

    def write_note(text):
        log.append(("write_note", text))
        return "ok"

    def flaky():
        raise RuntimeError("upstream down")

    return {
        "search_docs": search_docs,
        "send_payment": send_payment,
        "delete_records": delete_records,
        "write_note": write_note,
        "flaky": flaky,
    }


@pytest.fixture
def setup():
    log = []
    alice, bob, mallory = KeyCustody(), KeyCustody(), KeyCustody()
    gw = AgentGateway(
        tools=_tools(log),
        policy=Policy.from_dict(POLICY),
        approvers={"alice": alice.pubkey_hex, "bob": bob.pubkey_hex},
    )
    return SimpleNamespace(gw=gw, log=log, alice=alice, bob=bob, mallory=mallory)


def _kinds(gw, request_id):
    return [r["payload"]["kind"] for r in gw.history(request_id)]


# ── policy ───────────────────────────────────────────────────────────────────


def test_first_matching_rule_wins_and_default_is_hold():
    p = Policy.from_dict(POLICY)
    assert p.decide("search_web").verdict.value == "allow"
    assert p.decide("send_payment").approvals == 2
    assert p.decide("delete_everything").verdict.value == "refuse"
    assert p.decide("brand_new_tool").verdict.value == "hold"


def test_policy_digest_changes_with_policy():
    a = Policy.from_dict(POLICY)
    b = Policy.from_dict({**POLICY, "default": "refuse"})
    assert a.digest != b.digest
    assert a.digest == Policy.from_dict(a.to_dict()).digest


def test_rule_rejects_zero_approvals():
    with pytest.raises(ValueError):
        Policy.from_dict({"rules": [{"tool": "x", "verdict": "hold", "approvals": 0}]})


# ── allow / refuse / errors ──────────────────────────────────────────────────


def test_allowed_call_runs_and_is_recorded(setup):
    r = setup.gw.submit(ToolCall("search_docs", {"query": "AIUC-1"}, "c1"))
    assert r.status == Status.EXECUTED and r.ok
    assert r.output == {"hits": ["doc about AIUC-1"]}
    assert setup.log == [("search_docs", "AIUC-1")]
    assert _kinds(setup.gw, r.request_id) == ["request", "decision", "result"]
    result = setup.gw.history(r.request_id)[-1]["payload"]
    assert result["status"] == "executed" and len(result["output_sha256"]) == 64


def test_refused_call_never_runs(setup):
    r = setup.gw.submit(ToolCall("delete_records", {"table": "users"}))
    assert r.status == Status.REFUSED
    assert r.reason == "never from an agent"
    assert setup.log == []
    assert _kinds(setup.gw, r.request_id) == ["request", "decision"]
    assert "did not run" in r.message()


def test_unknown_tool_is_refused(setup):
    r = setup.gw.submit(ToolCall("search_unregistered", {}))
    assert r.status == Status.REFUSED and r.reason == "unknown tool"


def test_tool_error_is_returned_and_recorded(setup):
    setup.gw.policy = Policy.from_dict({"default": "allow"})
    r = setup.gw.submit(ToolCall("flaky", {}))
    assert r.status == Status.ERROR
    assert "upstream down" in r.reason
    assert setup.gw.history(r.request_id)[-1]["payload"]["error"] == r.reason


# ── held calls and signed approvals ──────────────────────────────────────────


def test_hold_runs_only_after_quorum_of_distinct_approvers(setup):
    gw = setup.gw
    r = gw.submit(ToolCall("send_payment", {"to": "acme", "amount": 50}, "c9"))
    assert r.status == Status.HELD and r.approvals_needed == 2
    assert setup.log == []
    [pending] = gw.pending()
    digest = pending["request_digest"]

    r1 = gw.approve(r.request_id, "alice", sign_approval(setup.alice, digest))
    assert r1.status == Status.HELD and r1.approvals_received == 1
    assert setup.log == []

    with pytest.raises(ApprovalError):  # alice cannot count twice
        gw.approve(r.request_id, "alice", sign_approval(setup.alice, digest))

    r2 = gw.approve(r.request_id, "bob", sign_approval(setup.bob, digest))
    assert r2.status == Status.EXECUTED and r2.output == "sent 50 to acme"
    assert r2.call_id == "c9"
    assert setup.log == [("send_payment", "acme", 50)]
    assert gw.pending() == []
    assert _kinds(gw, r.request_id) == ["request", "decision", "approval", "approval", "result"]


def test_unregistered_or_forged_approval_is_rejected(setup):
    gw = setup.gw
    r = gw.submit(ToolCall("write_note", {"text": "hi"}))
    digest = gw.pending()[0]["request_digest"]
    with pytest.raises(ApprovalError):
        gw.approve(r.request_id, "mallory", sign_approval(setup.mallory, digest))
    with pytest.raises(ApprovalError):  # mallory's key under alice's name
        gw.approve(r.request_id, "alice", sign_approval(setup.mallory, digest))
    with pytest.raises(ApprovalError):  # a "deny" signature used as "approve"
        gw.approve(r.request_id, "alice", sign_approval(setup.alice, digest, approve=False))
    assert setup.log == []


def test_approval_is_bound_to_the_exact_arguments(setup):
    gw = setup.gw
    r = gw.submit(ToolCall("write_note", {"text": "hello"}))
    other = request_digest(r.request_id, "write_note", {"text": "something else"})
    with pytest.raises(ApprovalError):
        gw.approve(r.request_id, "alice", sign_approval(setup.alice, other))


def test_approval_cannot_be_replayed_on_another_request(setup):
    gw = setup.gw
    r1 = gw.submit(ToolCall("write_note", {"text": "same"}))
    r2 = gw.submit(ToolCall("write_note", {"text": "same"}))
    d1 = next(p["request_digest"] for p in gw.pending() if p["request_id"] == r1.request_id)
    sig = sign_approval(setup.alice, d1)
    assert gw.approve(r1.request_id, "alice", sig).status == Status.EXECUTED
    with pytest.raises(ApprovalError):
        gw.approve(r2.request_id, "alice", sig)


def test_signed_denial_refuses_held_call(setup):
    gw = setup.gw
    r = gw.submit(ToolCall("send_payment", {"to": "x", "amount": 1}))
    digest = gw.pending()[0]["request_digest"]
    d = gw.deny(r.request_id, "bob", sign_approval(setup.bob, digest, approve=False))
    assert d.status == Status.REFUSED and d.reason == "denied by bob"
    assert gw.pending() == []
    with pytest.raises(ApprovalError):
        gw.approve(r.request_id, "alice", sign_approval(setup.alice, digest))
    assert setup.log == []


# ── Safe Arrest ──────────────────────────────────────────────────────────────


def test_safe_arrest_refuses_everything(setup):
    gov = SimpleNamespace(sas_active=True)
    setup.gw.governor = gov
    r = setup.gw.submit(ToolCall("search_docs", {"query": "x"}))
    assert r.status == Status.REFUSED and r.reason == "Safe Arrest State is active"
    assert setup.log == []


def test_safe_arrest_blocks_held_call_even_after_approval(setup):
    gov = SimpleNamespace(sas_active=False)
    setup.gw.governor = gov
    r = setup.gw.submit(ToolCall("write_note", {"text": "x"}))
    gov.sas_active = True
    digest = setup.gw.pending()[0]["request_digest"]
    a = setup.gw.approve(r.request_id, "alice", sign_approval(setup.alice, digest))
    assert a.status == Status.REFUSED and "Safe Arrest" in a.reason
    assert setup.log == []


def test_real_kernel_governor_safe_arrest():
    from whiteswan.whiteswan_governance_kernel_v3_4 import Governor, GuardianVaultX

    with tempfile.TemporaryDirectory() as d:
        gov = Governor(
            vault=GuardianVaultX(seal_interval=1000),
            db_file=str(Path(d) / "kernel.db"),
            key_file=str(Path(d) / "kernel.key"),
        )
        try:
            gw = AgentGateway(
                tools={"search_docs": lambda query: "ok"},
                policy=Policy.from_dict({"default": "allow"}),
                governor=gov,
            )
            assert gw.submit(ToolCall("search_docs", {"query": "a"})).ok
            gov.enter_sas("test")
            assert gw.submit(ToolCall("search_docs", {"query": "b"})).status == Status.REFUSED
        finally:
            gov.close()


# ── the evidence ─────────────────────────────────────────────────────────────


def test_ledger_verifies_and_export_checks_independently(setup):
    gw = setup.gw
    gw.submit(ToolCall("search_docs", {"query": "a"}))
    r = gw.submit(ToolCall("send_payment", {"to": "acme", "amount": 5}))
    d = gw.pending()[0]["request_digest"]
    gw.approve(r.request_id, "alice", sign_approval(setup.alice, d))
    gw.approve(r.request_id, "bob", sign_approval(setup.bob, d))
    check = gw.verify()
    assert check["valid"] and check["entry_count"] == 8
    doc = json.loads(json.dumps(gw.export_evidence()))
    ok, _ = verify_document(doc)
    assert ok
    doc["entries"][1]["payload"]["verdict"] = "refuse"  # tamper with a decision
    ok, msg = verify_document(doc)
    assert not ok, msg


def test_arguments_can_be_kept_out_of_the_ledger(setup):
    setup.gw.record_arguments = False
    r = setup.gw.submit(ToolCall("search_docs", {"query": "patient 123"}))
    req = setup.gw.history(r.request_id)[0]["payload"]
    assert "arguments" not in req and len(req["arguments_sha256"]) == 64


def test_sqlite_ledger_persists_across_gateways():
    with tempfile.TemporaryDirectory() as d:
        key = str(Path(d) / "gw.key")
        db = str(Path(d) / "gw.db")
        gw = AgentGateway(
            tools={"search_docs": lambda query: query},
            policy=Policy.from_dict({"default": "allow"}),
            ledger=Ledger(store=SQLiteStore(db), key_path=key, domain="hws-agent-gateway"),
        )
        gw.submit(ToolCall("search_docs", {"query": "a"}))
        gw.ledger.close()
        again = Ledger(store=SQLiteStore(db), key_path=key, domain="hws-agent-gateway")
        assert len(again) == 3 and again.verify()["valid"]
        again.close()


# ── adapters ─────────────────────────────────────────────────────────────────


def test_openai_chat_completions_round_trip(setup):
    message = {
        "role": "assistant",
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "search_docs", "arguments": '{"query": "ISO 42001"}'},
            }
        ],
    }
    [call] = from_openai(message)
    assert (call.name, call.arguments, call.call_id, call.source) == (
        "search_docs",
        {"query": "ISO 42001"},
        "call_1",
        "openai",
    )
    out = to_openai(setup.gw.submit(call))
    assert out == {
        "role": "tool",
        "tool_call_id": "call_1",
        "content": '{"hits": ["doc about ISO 42001"]}',
    }


def test_openai_sdk_objects_and_responses_api():
    obj = SimpleNamespace(
        tool_calls=[
            SimpleNamespace(
                id="call_2",
                function=SimpleNamespace(name="write_note", arguments='{"text": "x"}'),
            )
        ]
    )
    assert from_openai(obj)[0].call_id == "call_2"
    output = [
        {"type": "message", "content": []},
        {"type": "function_call", "call_id": "fc_1", "name": "write_note", "arguments": "{}"},
    ]
    [call] = from_openai(output)
    assert call.call_id == "fc_1" and call.arguments == {}


def test_openai_responses_output_shape(setup):
    r = setup.gw.submit(ToolCall("write_note", {"text": "x"}, "fc_9"))
    out = to_openai(r, api="responses")
    assert out["type"] == "function_call_output" and out["call_id"] == "fc_9"
    assert "Held for human approval" in out["output"]


def test_anthropic_round_trip(setup):
    content = [
        {"type": "text", "text": "Let me search."},
        {"type": "tool_use", "id": "toolu_1", "name": "search_docs", "input": {"query": "q"}},
        {"type": "tool_use", "id": "toolu_2", "name": "delete_records", "input": {"table": "t"}},
    ]
    calls = from_anthropic({"role": "assistant", "content": content})
    assert [c.call_id for c in calls] == ["toolu_1", "toolu_2"]
    ok, refused = (to_anthropic(r) for r in setup.gw.run(calls))
    assert ok == {
        "type": "tool_result",
        "tool_use_id": "toolu_1",
        "content": '{"hits": ["doc about q"]}',
    }
    assert refused["is_error"] is True and "never from an agent" in refused["content"]


def test_mcp_round_trip(setup):
    req = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search_docs", "arguments": {"query": "z"}},
    }
    call = from_mcp(req)
    resp = to_mcp(setup.gw.submit(call), rpc_id=req["id"])
    assert resp["id"] == 7 and resp["result"]["isError"] is False
    assert resp["result"]["content"][0]["text"] == '{"hits": ["doc about z"]}'
    with pytest.raises(ValueError):
        from_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})


def test_non_object_arguments_are_rejected():
    with pytest.raises(TypeError):
        from_anthropic([{"type": "tool_use", "id": "t", "name": "x", "input": [1, 2]}])


def test_demo_script_runs(tmp_path):
    import subprocess

    out = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "agent_gateway_demo.py")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stderr
    assert "valid=True" in out.stdout and "checks out independently: True" in out.stdout
    assert (tmp_path / "agent_evidence.json").exists()


# ── argument checks ──────────────────────────────────────────────────────────


def _publish_gateway(calls):
    from hws_gateway import ArgumentCheck

    check = ArgumentCheck(
        tool="publish_*",
        name="copy-check",
        version="v2",
        fn=lambda args: None if args.get("text") == "approved" else "text does not match",
        params={"approved": "approved"},
    )
    return AgentGateway(
        tools={"publish_page": lambda text: calls.append(text) or "ok"},
        policy=Policy.from_dict({"default": "allow"}),
        checks=[check],
    ), check


def test_argument_check_refuses_and_names_the_check_in_the_signed_decision():
    calls = []
    gw, check = _publish_gateway(calls)
    result = gw.submit(ToolCall("publish_page", {"text": "draft"}))
    assert result.status == Status.REFUSED
    assert result.reason == "copy-check v2: text does not match"
    assert calls == []  # the tool never ran
    decision = [r for r in gw.history(result.request_id) if r["payload"]["kind"] == "decision"][0]
    ran = decision["payload"]["checks"]
    assert ran == [
        {
            "name": "copy-check",
            "version": "v2",
            "digest": check.digest,
            "passed": False,
            "reason": "text does not match",
        }
    ]
    assert gw.verify()["valid"]


def test_argument_check_passes_matching_input_and_records_it():
    calls = []
    gw, _ = _publish_gateway(calls)
    result = gw.submit(ToolCall("publish_page", {"text": "approved"}))
    assert result.status == Status.EXECUTED and calls == ["approved"]
    decision = [r for r in gw.history(result.request_id) if r["payload"]["kind"] == "decision"][0]
    assert decision["payload"]["checks"][0]["passed"] is True


def test_argument_check_that_crashes_refuses_the_call():
    from hws_gateway import ArgumentCheck

    def boom(args):
        raise RuntimeError("bug")

    gw = AgentGateway(
        tools={"publish_page": lambda text: "ok"},
        policy=Policy.from_dict({"default": "allow"}),
        checks=[ArgumentCheck(tool="publish_page", name="c", version="1", fn=boom)],
    )
    result = gw.submit(ToolCall("publish_page", {"text": "x"}))
    assert result.status == Status.REFUSED and "failed to run" in result.reason


def test_check_digest_changes_with_version_and_params():
    from hws_gateway import ArgumentCheck

    def make(version, h):
        return ArgumentCheck(tool="t", name="c", version=version, fn=lambda a: None, params={"h": h})

    base = make("v2", "1")
    assert base.digest != make("v1", "1").digest
    assert base.digest != make("v2", "2").digest


def test_checks_do_not_run_on_calls_the_policy_already_refuses():
    from hws_gateway import ArgumentCheck

    seen = []
    gw = AgentGateway(
        tools={"delete_all": lambda: "gone"},
        policy=Policy.from_dict(POLICY),
        checks=[ArgumentCheck(tool="*", name="c", version="1", fn=lambda a: seen.append(a))],
    )
    assert gw.submit(ToolCall("delete_all", {})).status == Status.REFUSED
    assert seen == []
