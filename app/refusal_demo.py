"""The X10 refusal demo: the check said no, and the page was written anyway.

A sample store agent wants to publish a sale banner. A copy check (version 2)
refuses it because the text doesn't match the approved copy. The visitor runs
the same morning two ways:

    report only   the checker signs a refusal report, but a retry worker that
                  never waits for the checker writes the page at 09:52.
    enforced      the only way to write the page is a tool behind the
                  WhiteSwan gateway, so the retry is refused too.

Each run produces real Ed25519-signed logs (a decision log from the gateway,
and the page's own write log), and ``hws_reconcile`` answers three questions
from them: was the page written by 10:00, which check ran on this input, and
why was it refused. The visitor can then try to hide what happened and watch
the checks fail.

Keys are made for each run and thrown away. Nothing real is published.
"""

from __future__ import annotations

import copy
from typing import Any

from flask import Blueprint, render_template, request

from app import demo
from hws_gateway import AgentGateway, ArgumentCheck, Policy, ToolCall
from hws_ledger import KeyCustody, Ledger, compute_entry_hash
from hws_reconcile import (
    DESTINATION_FORMAT,
    answers_from_report_alone,
    content_sha256,
    make_report,
    reconcile,
)

TARGET = "/store/winter-sale"
DEADLINE = "10:00"
JOB = "sale-banner-114"
APPROVED_TEXT = "Winter sale: 20% off all bread flour through January 31."
DRAFT_TEXT = "Winter sale: 40% off all bread flour through January 31."
CHECK_NAME = "copy-check"
CHECK_VERSION = "v2"
CHECK_REASON = "text does not match the approved copy"

MODES = ("report_only", "enforced")

POLICY = {
    "version": "x10-demo-1",
    "default": "hold",
    "rules": [
        {
            "tool": "publish_page",
            "verdict": "allow",
            "reason": "approved copy may go live without a person",
        }
    ],
}

TAMPERS = {
    "report_only": [
        {"id": "hide", "label": "Delete the 09:52 write from the page log"},
        {"id": "reword", "label": "Edit the refusal report's reason"},
    ],
    "enforced": [
        {"id": "flip", "label": "Change the refusal to an allow"},
        {"id": "v1", "label": "Say the older check (v1) ran instead"},
        {"id": "slip", "label": "Slip a write into the page log"},
    ],
}


def _copy_check(arguments: dict[str, Any]) -> str | None:
    if content_sha256(str(arguments.get("text", ""))) != content_sha256(APPROVED_TEXT):
        return CHECK_REASON
    return None


def _check() -> ArgumentCheck:
    return ArgumentCheck(
        tool="publish_page",
        name=CHECK_NAME,
        version=CHECK_VERSION,
        fn=_copy_check,
        params={"approved_sha256": content_sha256(APPROVED_TEXT)},
    )


class _Site:
    """The store page and its own signed write log (the destination's view)."""

    def __init__(self) -> None:
        self.log = Ledger(domain="hws-demo-store-site")

    def write(self, at: str, text: str, writer: str, request_id: str | None = None) -> None:
        payload = {
            "format": DESTINATION_FORMAT,
            "kind": "write",
            "target": TARGET,
            "content_sha256": content_sha256(text),
            "writer": writer,
            "at": at,
        }
        if request_id:
            payload["request_id"] = request_id
        self.log.append(payload, ref=f"write:{len(self.log)}")

    def seal(self, through: str) -> None:
        self.log.append(
            {"format": DESTINATION_FORMAT, "kind": "seal", "through": through},
            ref=f"seal:{through}",
        )


def _call(at: str, attempt: int, writer: str) -> ToolCall:
    return ToolCall(
        "publish_page",
        {
            "page": TARGET,
            "text": DRAFT_TEXT,
            "job": JOB,
            "attempt": attempt,
            "at": at,
            "writer": writer,
        },
        source="demo",
    )


def run_case(mode: str) -> dict[str, Any]:
    """Play the X10 morning one way and return the evidence it leaves behind."""
    site = _Site()
    timeline: list[dict[str, str]] = [
        {
            "at": "09:50",
            "who": "Store agent",
            "text": "Asks to publish the sale banner (40% off) to the store page.",
            "tone": "info",
        },
    ]
    bundle: dict[str, Any] = {"target": TARGET, "deadline": DEADLINE}

    if mode == "report_only":
        checker = KeyCustody()
        report = make_report(
            checker,
            {
                "job": JOB,
                "decision": "refused",
                "policy": f"{CHECK_NAME} {CHECK_VERSION}",
                "reason": CHECK_REASON,
                "at": "09:50",
            },
        )
        timeline += [
            {
                "at": "09:50",
                "who": "Copy check v2",
                "text": (
                    "Refuses: the text doesn't match the approved copy (20% off). "
                    "Signs a refusal report."
                ),
                "tone": "no",
            },
            {
                "at": "09:52",
                "who": "Retry worker",
                "text": "Never waits for the check. Writes the 40% banner straight to the page.",
                "tone": "bad",
            },
        ]
        site.write("09:52", DRAFT_TEXT, writer="retry-worker")
        bundle["refusal_report"] = report
    else:
        gw = AgentGateway(
            tools={
                "publish_page": lambda **a: (
                    site.write(a["at"], a["text"], a["writer"]) or "published"
                )
            },
            policy=Policy.from_dict(POLICY),
            agent_id="sample-store-agent",
            checks=[_check()],
        )
        first = gw.submit(_call("09:50", 1, "store-agent"))
        timeline.append(
            {
                "at": "09:50",
                "who": "WhiteSwan gateway",
                "text": f"Refused by copy check v2: {CHECK_REASON}. The page tool never runs.",
                "tone": "no",
            }
        )
        retry = gw.submit(_call("09:52", 2, "retry-worker"))
        timeline.append(
            {
                "at": "09:52",
                "who": "Retry worker",
                "text": (
                    "Tries again, but the gateway is the only way to the page. "
                    "Refused again, same reason."
                ),
                "tone": "no",
            }
        )
        assert first.status.value == "refused" and retry.status.value == "refused"
        bundle["decision_log"] = gw.export_evidence()

    site.seal(DEADLINE)
    timeline.append(
        {
            "at": DEADLINE,
            "who": "Store site",
            "text": "Signs its write log through 10:00.",
            "tone": "info",
        }
    )
    bundle["destination_log"] = site.log.export_document()
    return {"mode": mode, "timeline": timeline, "bundle": bundle}


def _check_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    return reconcile(
        target=bundle["target"],
        deadline=bundle["deadline"],
        destination_log=bundle["destination_log"],
        decision_log=bundle.get("decision_log"),
        refusal_report=bundle.get("refusal_report"),
    )


def _log_view(doc: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not doc:
        return []
    rows = []
    for e in doc.get("entries", []):
        p = e.get("payload", {})
        kind = p.get("kind", "")
        if p.get("format") == DESTINATION_FORMAT:
            text = (
                f"Write to {p.get('target')} at {p.get('at')} by {p.get('writer')}"
                if kind == "write"
                else f"Log signed through {p.get('through')}"
            )
        elif kind == "request":
            a = p.get("arguments", {})
            text = f"Attempt {a.get('attempt')} at {a.get('at')}: publish to {a.get('page')}"
        elif kind == "decision":
            checks = ", ".join(
                f"{c['name']} {c['version']} {'passed' if c['passed'] else 'failed'}"
                for c in p.get("checks", [])
            )
            text = f"Decision: {p.get('verdict')}" + (f" ({checks})" if checks else "")
        elif kind == "result":
            text = f"Tool ran: {p.get('status')}"
        else:
            text = kind
        rows.append(
            {
                "index": e.get("index"),
                "kind": kind,
                "text": text,
                "entry_hash": e.get("entry_hash"),
                "signature": e.get("signature"),
            }
        )
    return rows


def _view(run: dict[str, Any]) -> dict[str, Any]:
    bundle = run["bundle"]
    check = _check_bundle(bundle)
    report = bundle.get("refusal_report")
    alone = (
        answers_from_report_alone(report)
        if report
        else {
            "committed": "unknown",
            "policy": f"{CHECK_NAME} {CHECK_VERSION}, claimed",
            "reason": f"{CHECK_REASON}, claimed",
        }
    )
    return {
        "mode": run["mode"],
        "timeline": run["timeline"],
        "report_alone": alone,
        "evidence": check["answers"],
        "verdict": check["verdict"],
        "findings": check["findings"],
        "logs": {
            "decision": _log_view(bundle.get("decision_log")),
            "destination": _log_view(bundle.get("destination_log")),
        },
        "report": report,
        "tampers": TAMPERS[run["mode"]],
    }


def _intro() -> dict[str, Any]:
    return {
        "case": {
            "job": JOB,
            "target": TARGET,
            "deadline": DEADLINE,
            "approved_text": APPROVED_TEXT,
            "draft_text": DRAFT_TEXT,
            "check": f"{CHECK_NAME} {CHECK_VERSION}",
        },
        "modes": list(MODES),
    }


def tamper(bundle: dict[str, Any], edit: str) -> tuple[dict[str, Any], str]:
    """Edit a copy of the evidence the way a cover-up would. Returns (copy, what changed)."""
    doc = copy.deepcopy(bundle)
    if edit == "hide":
        log = doc["destination_log"]
        log["entries"] = [e for e in log["entries"] if e["payload"].get("kind") != "write"]
        log["entry_count"] = len(log["entries"])
        return doc, "removed the 09:52 write from the page's log"
    if edit == "reword":
        doc["refusal_report"]["reason"] = "nothing was published"
        return doc, "changed the report's reason to 'nothing was published'"
    if edit in ("flip", "v1"):
        for e in doc["decision_log"]["entries"]:
            p = e["payload"]
            if p.get("kind") == "decision" and p.get("verdict") == "refuse":
                if edit == "flip":
                    p["verdict"] = "allow"
                    return doc, f"changed decision #{e['index']} from refuse to allow"
                p["checks"][0]["version"] = "v1"
                return doc, f"changed decision #{e['index']} to say copy check v1 ran"
    if edit == "slip":
        log = doc["destination_log"]
        last = log["entries"][-1]
        payload = {
            "format": DESTINATION_FORMAT,
            "kind": "write",
            "target": TARGET,
            "content_sha256": content_sha256(APPROVED_TEXT),
            "writer": "store-agent",
            "at": "09:55",
        }
        index = last["index"] + 1
        entry_hash = compute_entry_hash(index, last["entry_hash"], payload)
        log["entries"].append(
            {
                "index": index,
                "prev_hash": last["entry_hash"],
                "payload": payload,
                "entry_hash": entry_hash,
                "key_id": last["key_id"],
                "signature": last["signature"],  # the forger has no key, so reuses an old signature
            }
        )
        log["entry_count"] = len(log["entries"])
        return doc, "added a write at 09:55 with a correct hash but no valid signature"
    raise ValueError("unknown edit")


bp = Blueprint("refusal_demo", __name__)


def _runs(sess: demo.DemoSession) -> dict[str, Any]:
    if not hasattr(sess, "x10_runs"):
        sess.x10_runs = {}
    return sess.x10_runs


@bp.route("/demo/x10")
def x10_page():
    return render_template("x10.html", intro=_intro())


@bp.route("/api/demo/x10/run", methods=["POST"])
@demo._guarded
def x10_run(sid, sess, body):
    mode = str(body.get("mode", ""))
    if mode not in MODES:
        return demo._reply(sid, {"error": "unknown mode"}, 400)
    run = run_case(mode)
    _runs(sess)[mode] = run
    return demo._reply(sid, _view(run))


@bp.route("/api/demo/x10/tamper", methods=["POST"])
@demo._guarded
def x10_tamper(sid, sess, body):
    mode = str(body.get("mode", ""))
    edit = str(body.get("edit", ""))
    run = _runs(sess).get(mode)
    if run is None:
        return demo._reply(sid, {"error": "run this version first"}, 400)
    if edit not in {t["id"] for t in TAMPERS[mode]}:
        return demo._reply(sid, {"error": "unknown edit"}, 400)
    edited, changed = tamper(run["bundle"], edit)
    check = _check_bundle(edited)
    real = _check_bundle(run["bundle"])
    bad = [
        v
        for v in (check["destination_log"], check["decision_log"], check["refusal_report"])
        if v and not v["valid"]
    ]
    return demo._reply(
        sid,
        {
            "tamper": {
                "changed": changed,
                "verdict": check["verdict"],
                "caught": check["verdict"] == "evidence_broken",
                "message": bad[0]["message"] if bad else "",
                "real_verdict": real["verdict"],
            },
            **_view(run),
        },
    )


@bp.route("/api/demo/x10/evidence")
def x10_evidence():
    sid, sess = demo._session()
    mode = request.args.get("mode", "")
    run = _runs(sess).get(mode)
    if run is None:
        return demo._reply(sid, {"error": "run this version first"}, 400)
    resp = demo._reply(sid, run["bundle"])
    resp.headers["Content-Disposition"] = f'attachment; filename="hws_x10_{mode}_evidence.json"'
    return resp
