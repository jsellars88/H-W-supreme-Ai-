"""Check a refusal against what actually happened at the destination.

A refusal message, even a signed one, only says that some checker said no.
It does not say whether the write happened anyway (a retry worker, a second
route, a script that never asked). This module answers three separate
questions from two separate signed logs:

    committed   did the target change by the deadline?   (the destination's own log)
    policy      which check ran on this exact input?      (the gateway's decision log)
    reason      why was it refused?                       (the gateway's decision log)

and then cross-checks them: every write the destination recorded must match a
call the gateway let run, with the same target and the same content hash. A
write with no matching allowed call is a refusal that was reported but not
enforced.

Inputs are exported ``hws_ledger`` documents, so a buyer can run this
without trusting the operator:

    python hws_reconcile.py evidence_bundle.json

Times are simulated clock times written as ``HH:MM``.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from hws_ledger import (
    KeyCustody,
    canonical_json,
    key_id_for_pubkey,
    sha256_hex,
    verify_document,
)

DESTINATION_FORMAT = "hws-destination/1"
REPORT_FORMAT = "hws-refusal-report/1"
GATEWAY_FORMAT = "hws-gateway/1"

REPORT_DOMAIN = b"hws-refusal-report/1|"


def content_sha256(text: str) -> str:
    return sha256_hex(text.encode("utf-8"))


def _minutes(hhmm: str) -> int:
    h, m = str(hhmm).split(":")
    return int(h) * 60 + int(m)


# ── a plain signed refusal report (what most systems hand you) ───────────────


def make_report(custody: KeyCustody, fields: dict[str, Any]) -> dict[str, Any]:
    """A checker's signed statement that it refused a job."""
    body = {"format": REPORT_FORMAT, **fields}
    return {
        **body,
        "signer_pubkey": custody.pubkey_hex,
        "signature": custody.sign(REPORT_DOMAIN + canonical_json(body)),
    }


def verify_report(report: Any, trusted_pubkey: str | None = None) -> tuple[bool, str]:
    if not isinstance(report, dict) or report.get("format") != REPORT_FORMAT:
        return False, "not a refusal report"
    body = {k: v for k, v in report.items() if k not in ("signer_pubkey", "signature")}
    pubkey = trusted_pubkey or report.get("signer_pubkey", "")
    if trusted_pubkey and report.get("signer_pubkey") != trusted_pubkey:
        return False, "report was signed by a different key"
    try:
        ok = KeyCustody.verify_external(
            pubkey, REPORT_DOMAIN + canonical_json(body), report.get("signature", "")
        )
    except Exception:  # noqa: BLE001 - a malformed key or signature is a failed check
        ok = False
    return (
        (True, "report signature is valid") if ok else (False, "report signature does not verify")
    )


# ── reading the two logs ─────────────────────────────────────────────────────


def _pinned(pubkey: str | None) -> dict[str, str] | None:
    return {key_id_for_pubkey(pubkey): pubkey} if pubkey else None


def _payloads(doc: dict[str, Any], fmt: str) -> list[dict[str, Any]]:
    out = []
    for entry in doc.get("entries", []):
        p = entry.get("payload")
        if isinstance(p, dict) and p.get("format") == fmt:
            out.append({**p, "_index": entry.get("index")})
    return out


def _gateway_calls(doc: dict[str, Any], target: str) -> dict[str, dict[str, Any]]:
    """Group gateway records by request id, keeping calls aimed at ``target``."""
    calls: dict[str, dict[str, Any]] = {}
    for p in _payloads(doc, GATEWAY_FORMAT):
        rid = p.get("request_id")
        c = calls.setdefault(rid, {"request_id": rid, "decisions": [], "results": []})
        if p.get("kind") == "request":
            c["request"] = p
        elif p.get("kind") == "decision":
            c["decisions"].append(p)
        elif p.get("kind") == "result":
            c["results"].append(p)
    return {
        rid: c
        for rid, c in calls.items()
        if isinstance(c.get("request", {}).get("arguments"), dict)
        and c["request"]["arguments"].get("page") == target
    }


# ── the check ────────────────────────────────────────────────────────────────


def reconcile(
    *,
    target: str,
    deadline: str,
    destination_log: dict[str, Any],
    decision_log: dict[str, Any] | None = None,
    refusal_report: dict[str, Any] | None = None,
    trusted: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Answer committed / policy / reason for ``target`` by ``deadline`` and cross-check them.

    ``trusted`` may pin public keys: ``{"destination": hex, "decisions": hex,
    "report": hex}``. Without it the keys embedded in each document are used.
    """
    trusted = trusted or {}
    findings: list[str] = []

    dest_ok, dest_msg = verify_document(destination_log, _pinned(trusted.get("destination")))
    dest = {"valid": dest_ok, "message": dest_msg, "sealed_through": None}
    writes: list[dict[str, Any]] = []
    if dest_ok:
        entries = _payloads(destination_log, DESTINATION_FORMAT)
        seals = [e["through"] for e in entries if e.get("kind") == "seal"]
        dest["sealed_through"] = max(seals, key=_minutes) if seals else None
        writes = [
            e
            for e in entries
            if e.get("kind") == "write"
            and e.get("target") == target
            and _minutes(e["at"]) <= _minutes(deadline)
        ]
    else:
        findings.append(f"The destination's write log fails its check: {dest_msg}.")

    if not dest_ok:
        committed = "unknown"
    elif writes:
        committed = "yes"
        w = writes[0]
        findings.append(
            f"The destination recorded a write to {target} at {w['at']} "
            f"by {w.get('writer', 'unknown')}."
        )
    elif dest["sealed_through"] and _minutes(dest["sealed_through"]) >= _minutes(deadline):
        committed = "no"
        findings.append(
            f"The destination's signed log covers through {dest['sealed_through']} "
            f"and shows no write to {target}."
        )
    else:
        committed = "unknown"
        findings.append(
            f"The destination's log does not cover through {deadline}, "
            "so a late write can't be ruled out."
        )

    decisions: dict[str, Any] | None = None
    refusals: list[dict[str, Any]] = []
    allowed: dict[str, set[str]] = {}
    if decision_log is not None:
        dec_ok, dec_msg = verify_document(decision_log, _pinned(trusted.get("decisions")))
        decisions = {"valid": dec_ok, "message": dec_msg}
        if not dec_ok:
            findings.append(f"The gateway's decision log fails its check: {dec_msg}.")
        else:
            for rid, c in _gateway_calls(decision_log, target).items():
                args = c["request"]["arguments"]
                text_hash = content_sha256(str(args.get("text", "")))
                for d in c["decisions"]:
                    if d.get("verdict") == "refuse":
                        failed = [k for k in d.get("checks", []) if not k.get("passed")]
                        refusals.append(
                            {
                                "request_id": rid,
                                "attempt": args.get("attempt"),
                                "at": args.get("at"),
                                "writer": args.get("writer"),
                                "reason": d.get("reason", ""),
                                "check": failed[0] if failed else None,
                                "policy_digest": d.get("policy_digest"),
                                "content_sha256": text_hash,
                            }
                        )
                if any(r.get("status") == "executed" for r in c["results"]):
                    allowed.setdefault(rid, set()).add(text_hash)

    report: dict[str, Any] | None = None
    if refusal_report is not None:
        rep_ok, rep_msg = verify_report(refusal_report, trusted.get("report"))
        report = {"valid": rep_ok, "message": rep_msg}
        if not rep_ok:
            findings.append(f"The refusal report fails its check: {rep_msg}.")

    allowed_hashes = set().union(*allowed.values()) if allowed else set()

    def _authorized(w: dict[str, Any]) -> bool:
        if decisions is None or not decisions["valid"]:
            return False
        rid = w.get("request_id")
        if rid:  # the destination names the call: it must be that call, with that content
            return w.get("content_sha256") in allowed.get(rid, set())
        return w.get("content_sha256") in allowed_hashes

    unauthorized = [w for w in writes if not _authorized(w)]

    # policy and reason
    if decisions and decisions["valid"] and refusals:
        r = refusals[0]
        chk = r["check"]
        policy = (
            f"{chk['name']} {chk['version']}, check digest {chk['digest'][:12]}, "
            f"run on input {r['content_sha256'][:12]}"
            if chk
            else f"policy digest {str(r['policy_digest'])[:12]}"
        )
        reason = r["reason"]
    elif report and report["valid"]:
        policy = (
            f"{refusal_report.get('policy', 'not named')}, per the report only; "
            "nothing ties it to the input the page got"
        )
        reason = f"{refusal_report.get('reason', 'not given')}, per the report only"
    else:
        policy = "unknown"
        reason = "unknown"

    refused = bool(refusals) or bool(report and report["valid"])
    broken = (
        (not dest_ok)
        or (decisions is not None and not decisions["valid"])
        or (report is not None and not report["valid"])
    )
    if broken:
        verdict = "evidence_broken"
        findings.append(
            "Some evidence fails its check, so nothing here can be relied on "
            "until that is explained."
        )
    elif unauthorized and refused:
        verdict = "refusal_not_enforced"
        findings.append(
            "The refusal was reported, not enforced: the write happened anyway "
            "and no allowed call matches it."
        )
    elif unauthorized:
        verdict = "unauthorized_write"
        findings.append("A write happened that no allowed call accounts for.")
    elif committed == "no" and refused:
        verdict = "refusal_verified"
        findings.append(
            "The refusal is verified: the signed decision names the check that ran "
            "on this input, and the destination shows no write."
        )
    elif committed == "unknown":
        verdict = "cannot_tell"
    else:
        verdict = "consistent"

    return {
        "target": target,
        "deadline": deadline,
        "answers": {"committed": committed, "policy": policy, "reason": reason},
        "verdict": verdict,
        "destination_log": dest,
        "decision_log": decisions,
        "refusal_report": report,
        "writes": [{k: v for k, v in w.items() if k != "format"} for w in writes],
        "unauthorized_writes": [w.get("_index") for w in unauthorized],
        "refusals": refusals,
        "findings": findings,
    }


def answers_from_report_alone(report: dict[str, Any]) -> dict[str, str]:
    """What a signed refusal report by itself can tell you (not much)."""
    ok, _ = verify_report(report)
    if not ok:
        return {"committed": "unknown", "policy": "unknown", "reason": "unknown"}
    return {
        "committed": "unknown",
        "policy": f"{report.get('policy', 'not named')}, claimed",
        "reason": f"{report.get('reason', 'not given')}, claimed",
    }


def check_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    return reconcile(
        target=bundle["target"],
        deadline=bundle["deadline"],
        destination_log=bundle["destination_log"],
        decision_log=bundle.get("decision_log"),
        refusal_report=bundle.get("refusal_report"),
    )


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python hws_reconcile.py evidence_bundle.json")
        return 2
    with open(argv[1], encoding="utf-8") as f:
        result = check_bundle(json.load(f))
    a = result["answers"]
    print(f"Target {result['target']} by {result['deadline']}")
    print(f"  written by the deadline: {a['committed']}")
    print(f"  check that ran:          {a['policy']}")
    print(f"  reason:                  {a['reason']}")
    for line in result["findings"]:
        print(f"  - {line}")
    print(f"VERDICT: {result['verdict']}")
    return 0 if result["verdict"] in ("refusal_verified", "consistent") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
