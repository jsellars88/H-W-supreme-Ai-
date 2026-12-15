"""Benchmark cases for the Decision Ledger (decision_ledger.py on hws_ledger.py).

Each round writes to a fresh SQLite file in a new temp folder, with a new
Ed25519 key, the way a service would use the ledger.
"""

from __future__ import annotations

import random
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from decision_ledger import DecisionLedger, DecisionRecord

from .harness import Case

VERIFY_SIZE = 1_000


@dataclass
class LedgerState:
    tmp: Path
    ledger: DecisionLedger
    ids: list[str] = field(default_factory=list)


def _record(ledger: DecisionLedger, i: int) -> DecisionRecord:
    return ledger.record(
        decision_input={"request": i, "patient": f"p-{i % 97}", "features": [i, i * 2, i * 3]},
        model_version="bench-model-1",
        model_fingerprint="0" * 64,
        policy_version="policy-1",
        operator_id=f"operator-{i % 20:04d}",
        risk_tier="T2_ESCALATION",
    )


def new_ledger(prefill: int = 0) -> LedgerState:
    tmp = Path(tempfile.mkdtemp(prefix="ws-ledger-bench-"))
    ledger = DecisionLedger(db_path=str(tmp / "decisions.db"), key_path=str(tmp / "ledger.key"))
    state = LedgerState(tmp=tmp, ledger=ledger)
    for i in range(prefill):
        state.ids.append(_record(ledger, i).decision_id)
    return state


def close_ledger(state: LedgerState) -> None:
    state.ledger.close()
    shutil.rmtree(state.tmp, ignore_errors=True)


def _expect_valid(result: dict) -> None:
    if not result.get("valid") or result.get("record_count") != VERIFY_SIZE:
        raise AssertionError(f"verification did not pass: {result}")


def _expect_signed(record: DecisionRecord) -> None:
    if not record.signature or not record.record_hash:
        raise AssertionError("record was not signed")


def _expect_proof(proof: dict) -> None:
    if "error" in proof:
        raise AssertionError(f"proof export failed: {proof}")


def cases() -> list[Case]:
    rng = random.Random(1234)  # fixed seed so proof lookups are the same every run
    return [
        Case(
            name="ledger.record",
            description="DecisionLedger.record(): hash, Ed25519-sign and commit one decision",
            setup=new_ledger,
            op=lambda s, i: _record(s.ledger, i),
            prepare=lambda s, i: i,
            teardown=close_ledger,
            check=_expect_signed,
        ),
        Case(
            name=f"ledger.verify_chain.{VERIFY_SIZE}",
            description=f"DecisionLedger.verify_chain() over {VERIFY_SIZE:,} records (whole pass)",
            setup=lambda: new_ledger(VERIFY_SIZE),
            op=lambda s, _: s.ledger.verify_chain(),
            teardown=close_ledger,
            check=_expect_valid,
            heavy=True,
        ),
        Case(
            name=f"ledger.verify_chain.{VERIFY_SIZE}.pinned",
            description=f"verify_chain() over {VERIFY_SIZE:,} records against a pinned key",
            setup=lambda: new_ledger(VERIFY_SIZE),
            op=lambda s, _: s.ledger.verify_chain({s.ledger.key_id: s.ledger.pubkey_hex}),
            teardown=close_ledger,
            check=_expect_valid,
            heavy=True,
        ),
        Case(
            name="ledger.export_proof",
            description=f"DecisionLedger.export_proof() for one decision in {VERIFY_SIZE:,}",
            setup=lambda: new_ledger(VERIFY_SIZE),
            prepare=lambda s, i: s.ids[rng.randrange(len(s.ids))],
            op=lambda s, decision_id: s.ledger.export_proof(decision_id),
            teardown=close_ledger,
            check=_expect_proof,
        ),
    ]
