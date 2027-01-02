"""Try-it-yourself demo of the WhiteSwan Agent Gateway for the H&WS website.

A visitor picks an action that a sample AI agent wants to take. The gateway
answers from a written policy (run it, hold it for sign-off, or refuse it) and
every step lands in a hash-chained, Ed25519-signed Decision Ledger that the
visitor can check, try to tamper with, and download.

Nothing real runs: the tools are stand-ins that return canned text, and the
signing keys are made for each visit and thrown away. Each visitor gets their
own gateway, kept in memory by a random cookie and dropped after a short idle
time, so the site needs no database. State lives in one process, which is how
Render runs the site today (one gunicorn worker).
"""

from __future__ import annotations

import copy
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, make_response, render_template, request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hws_gateway import (  # noqa: E402
    AgentGateway,
    ApprovalError,
    Policy,
    ToolCall,
    sign_approval,
)
from hws_ledger import KeyCustody, verify_document  # noqa: E402

COOKIE = "hws_demo"
IDLE_SECONDS = 30 * 60
MAX_SESSIONS = 200
MAX_ACTIONS = 60  # actions per visit before the visitor has to start over
LEDGER_SHOWN = 40  # newest records sent to the page

POLICY = {
    "version": "demo-1",
    "default": "hold",
    "default_approvals": 1,
    "rules": [
        {"tool": "lookup_*", "verdict": "allow", "reason": "read-only lookups run unattended"},
        {
            "tool": "refund_customer",
            "verdict": "hold",
            "approvals": 2,
            "reason": "money leaves the company: two people sign off",
        },
        {"tool": "close_account", "verdict": "refuse", "reason": "humans only"},
    ],
}

APPROVERS = {"ops_lead": "Ops lead", "finance_lead": "Finance lead"}

# What the sample agent can try. Arguments are fixed so visitors cannot send
# their own data to the server.
SCENARIOS: dict[str, dict[str, Any]] = {
    "lookup": {
        "label": "Look up order A17",
        "tool": "lookup_order",
        "arguments": {"order_id": "A17"},
    },
    "refund": {
        "label": "Refund $120 on order A17",
        "tool": "refund_customer",
        "arguments": {"order_id": "A17", "amount": 120.0},
    },
    "close": {
        "label": "Close customer account C9",
        "tool": "close_account",
        "arguments": {"customer_id": "C9"},
    },
    "email": {
        "label": "Email every customer a promo",
        "tool": "send_bulk_email",
        "arguments": {"audience": "all_customers", "template": "winter_promo"},
    },
}


def _tools() -> dict[str, Any]:
    return {
        "lookup_order": lambda order_id: {"order_id": order_id, "status": "delivered", "total": 120.0},
        "refund_customer": lambda order_id, amount: f"refunded ${amount:.2f} on {order_id} (sample)",
        "close_account": lambda customer_id: f"closed {customer_id} (sample)",
        "send_bulk_email": lambda audience, template: f"queued {template} to {audience} (sample)",
    }


class _Arrest:
    """Stand-in for the kernel Governor: the gateway only reads ``sas_active``."""

    sas_active = False


class DemoSession:
    def __init__(self) -> None:
        self.approver_keys = {name: KeyCustody() for name in APPROVERS}
        self.governor = _Arrest()
        self.gateway = AgentGateway(
            tools=_tools(),
            policy=Policy.from_dict(POLICY),
            approvers={n: k.pubkey_hex for n, k in self.approver_keys.items()},
            governor=self.governor,
            agent_id="sample-support-agent",
        )
        self.actions = 0
        self.last_used = time.monotonic()
        self.last_result: dict[str, Any] | None = None

    def spend(self) -> bool:
        if self.actions >= MAX_ACTIONS:
            return False
        self.actions += 1
        return True


_sessions: dict[str, DemoSession] = {}
_lock = threading.Lock()


def _prune(now: float) -> None:
    for sid in [s for s, d in _sessions.items() if now - d.last_used > IDLE_SECONDS]:
        del _sessions[sid]
    while len(_sessions) >= MAX_SESSIONS:
        oldest = min(_sessions, key=lambda s: _sessions[s].last_used)
        del _sessions[oldest]


def _session() -> tuple[str, DemoSession]:
    sid = request.cookies.get(COOKIE, "")
    now = time.monotonic()
    with _lock:
        sess = _sessions.get(sid)
        if sess is None:
            _prune(now)
            sid = secrets.token_urlsafe(24)
            sess = _sessions[sid] = DemoSession()
        sess.last_used = now
        return sid, sess


def _reply(sid: str, body: dict[str, Any], status: int = 200):
    resp = make_response(jsonify(body), status)
    resp.set_cookie(
        COOKIE,
        sid,
        max_age=IDLE_SECONDS,
        httponly=True,
        samesite="Strict",
        secure=request.is_secure,
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _result_dict(result) -> dict[str, Any]:
    return {
        "request_id": result.request_id,
        "tool": result.tool,
        "status": result.status.value,
        "reason": result.reason,
        "approvals_needed": result.approvals_needed,
        "approvals_received": result.approvals_received,
        "output": result.output if isinstance(result.output, (str, dict)) else None,
    }


def _record_view(rec: dict[str, Any]) -> dict[str, Any]:
    p = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
    return {
        "index": rec["index"],
        "kind": p.get("kind", ""),
        "tool": p.get("tool", ""),
        "verdict": p.get("verdict", ""),
        "status": p.get("status", ""),
        "approver": p.get("approver", ""),
        "approve": p.get("approve"),
        "reason": p.get("reason", ""),
        "active": p.get("active"),
        "at": p.get("at", ""),
        "entry_hash": rec["entry_hash"],
        "prev_hash": rec["prev_hash"],
        "signature": rec["signature"],
    }


def _state(sess: DemoSession) -> dict[str, Any]:
    gw = sess.gateway
    records = [r.to_dict() for r in gw.ledger.records(reverse=True, limit=LEDGER_SHOWN)]
    check = gw.verify()
    return {
        "scenarios": [{"id": k, "label": v["label"], "tool": v["tool"]} for k, v in SCENARIOS.items()],
        "approvers": [{"id": k, "label": v} for k, v in APPROVERS.items()],
        "policy": POLICY,
        "safe_arrest": sess.governor.sas_active,
        "pending": [
            {
                "request_id": p["request_id"],
                "tool": p["tool"],
                "arguments": p["arguments"],
                "approvals_needed": p["approvals_needed"],
                "approved_by": p["approved_by"],
            }
            for p in gw.pending()
        ],
        "last_result": sess.last_result,
        "ledger": {
            "entry_count": check["entry_count"],
            "valid": check["valid"],
            "message": check.get("message", ""),
            "public_key": gw.ledger.pubkey_hex,
            "records": [_record_view(r) for r in records],
        },
        "actions_left": MAX_ACTIONS - sess.actions,
    }


def _json_body() -> dict[str, Any] | None:
    # Requiring JSON keeps plain cross-site form posts out.
    if not request.is_json:
        return None
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else None


bp = Blueprint("demo", __name__)


@bp.route("/demo")
def demo_page():
    return render_template("demo.html")


@bp.route("/api/demo/state")
def demo_state():
    sid, sess = _session()
    return _reply(sid, _state(sess))


def _guarded(fn):
    """Common checks for the POST endpoints: JSON body and per-visit action budget."""

    def inner():
        body = _json_body()
        if body is None:
            return jsonify({"error": "send JSON"}), 415
        sid, sess = _session()
        with _lock:
            if not sess.spend():
                return _reply(sid, {"error": "demo limit reached; start over", **_state(sess)}, 429)
        return fn(sid, sess, body)

    inner.__name__ = fn.__name__
    return inner


@bp.route("/api/demo/run", methods=["POST"])
@_guarded
def demo_run(sid, sess, body):
    scenario = SCENARIOS.get(str(body.get("scenario", "")))
    if scenario is None:
        return _reply(sid, {"error": "unknown scenario"}, 400)
    call = ToolCall(scenario["tool"], copy.deepcopy(scenario["arguments"]), source="demo")
    sess.last_result = _result_dict(sess.gateway.submit(call))
    return _reply(sid, _state(sess))


@bp.route("/api/demo/approve", methods=["POST"])
@_guarded
def demo_approve(sid, sess, body):
    approver = str(body.get("approver", ""))
    request_id = str(body.get("request_id", ""))
    approve = body.get("approve", True) is not False
    key = sess.approver_keys.get(approver)
    if key is None:
        return _reply(sid, {"error": "unknown approver"}, 400)
    held = {p["request_id"]: p for p in sess.gateway.pending()}.get(request_id)
    if held is None:
        return _reply(sid, {"error": "that request is not waiting for sign-off", **_state(sess)}, 409)
    sig = sign_approval(key, held["request_digest"], approve=approve)
    try:
        if approve:
            result = sess.gateway.approve(request_id, approver, sig)
        else:
            result = sess.gateway.deny(request_id, approver, sig)
    except ApprovalError as exc:
        return _reply(sid, {"error": str(exc), **_state(sess)}, 409)
    sess.last_result = _result_dict(result)
    return _reply(sid, _state(sess))


@bp.route("/api/demo/safe-arrest", methods=["POST"])
@_guarded
def demo_safe_arrest(sid, sess, body):
    active = bool(body.get("active"))
    if active != sess.governor.sas_active:
        sess.governor.sas_active = active
        sess.gateway.ledger.append(
            {
                "format": "hws-demo/1",
                "kind": "safe_arrest",
                "active": active,
                "reason": "switched on by the demo visitor" if active else "switched off by the demo visitor",
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            ref=f"safe_arrest:{len(sess.gateway.ledger)}",
        )
    return _reply(sid, _state(sess))


@bp.route("/api/demo/tamper", methods=["POST"])
@_guarded
def demo_tamper(sid, sess, body):
    """Edit a copy of the exported ledger and show that the check catches it.

    The real ledger is never touched.
    """
    doc = copy.deepcopy(sess.gateway.export_evidence())
    entries = doc.get("entries", [])
    target = None
    for entry in entries:
        p = entry.get("payload")
        if isinstance(p, dict) and p.get("kind") == "decision":
            target = entry
            break
    if target is None:
        return _reply(sid, {"error": "run an action first so there is a decision to edit"}, 400)
    before = target["payload"].get("verdict")
    target["payload"]["verdict"] = "allow" if before != "allow" else "refuse"
    ok, message = verify_document(doc)
    real = sess.gateway.verify()
    return _reply(
        sid,
        {
            "tamper": {
                "edited_index": target["index"],
                "changed": f"verdict {before} -> {target['payload']['verdict']}",
                "copy_valid": ok,
                "copy_message": message,
                "real_valid": real["valid"],
            },
            **_state(sess),
        },
    )


@bp.route("/api/demo/reset", methods=["POST"])
def demo_reset():
    if _json_body() is None:
        return jsonify({"error": "send JSON"}), 415
    sid = request.cookies.get(COOKIE, "")
    with _lock:
        _sessions.pop(sid, None)
    sid, sess = _session()
    return _reply(sid, _state(sess))


@bp.route("/api/demo/evidence")
def demo_evidence():
    sid, sess = _session()
    resp = _reply(sid, sess.gateway.export_evidence())
    resp.headers["Content-Disposition"] = 'attachment; filename="hws_demo_evidence.json"'
    return resp
