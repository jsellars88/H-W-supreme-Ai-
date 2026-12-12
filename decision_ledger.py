#!/usr/bin/env python3
"""decision_ledger.py — Forensic AI Decision Ledger (v0.4 API on the unified ledger).

``DecisionLedger`` keeps the v0.4 interface (``record``, ``verify_chain``,
``export_proof``, ``list_keys``), but records now live in the single Decision
Ledger in ``hws_ledger.py``: one hash chain, an Ed25519 signature on every
record, a key registry in the same database, and optional pinned keys.

Each decision is stored as one ledger record whose payload is the v0.4
decision fields (see ``record_canonical_fields``) and whose lookup id is the
``decision_id``. ``DecisionRecord.record_hash`` is the ledger's ``entry_hash``.

Databases written by the old v0.4 code are not reused for new records; verify
them with ``hws_ledger.verify_legacy_v04_db``.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any

from hws_ledger import (  # noqa: F401 - re-exported for existing callers
    GENESIS_HASH,
    KeyCustody,
    Ledger,
    LedgerRecord,
    SQLiteStore,
    canonical_json,
    has_legacy_v04_table,
    key_id_for_pubkey,
    verify_legacy_v04_db,
)

SCHEMA_VERSION = "v0.5"
TABLE_PREFIX = "decision_ledger"


@dataclass
class DecisionRecord:
    """Atomic unit of governance proof."""

    decision_id: str
    key_id: str
    input_hash: str
    model_version: str
    model_fingerprint: str
    policy_version: str
    operator_id: str
    risk_tier: str
    timestamp: str
    nonce: str
    nonce_scope: str
    prev_hash: str
    record_hash: str
    signature: str
    schema_version: str = SCHEMA_VERSION


@dataclass
class KeyRecord:
    """Tracks signing key lifecycle for rotation."""

    key_id: str
    pubkey_hex: str
    created_at: str
    retired_at: str | None = None
    notes: str = ""


def record_canonical_fields(r: DecisionRecord) -> dict[str, Any]:
    """The decision fields stored (and so hashed and signed) as the record's payload.

    ``key_id``, ``prev_hash``, ``record_hash`` and ``signature`` belong to the
    ledger record itself, so they are not repeated in the payload.
    """

    return {
        "decision_id": r.decision_id,
        "input_hash": r.input_hash,
        "model_version": r.model_version,
        "model_fingerprint": r.model_fingerprint,
        "policy_version": r.policy_version,
        "operator_id": r.operator_id,
        "risk_tier": r.risk_tier,
        "timestamp": r.timestamp,
        "nonce": r.nonce,
        "nonce_scope": r.nonce_scope,
        "schema_version": r.schema_version,
    }


def _decision_from_record(rec: LedgerRecord) -> DecisionRecord:
    p = rec.payload
    return DecisionRecord(
        decision_id=p["decision_id"],
        key_id=rec.key_id,
        input_hash=p["input_hash"],
        model_version=p["model_version"],
        model_fingerprint=p["model_fingerprint"],
        policy_version=p["policy_version"],
        operator_id=p["operator_id"],
        risk_tier=p["risk_tier"],
        timestamp=p["timestamp"],
        nonce=p["nonce"],
        nonce_scope=p["nonce_scope"],
        prev_hash=rec.prev_hash,
        record_hash=rec.entry_hash,
        signature=rec.signature,
        schema_version=p.get("schema_version", SCHEMA_VERSION),
    )


class DecisionLedger:
    """Single-writer forensic decision ledger.

    ``record()`` must be called from the thread that created the ledger; use
    ``ledger_writer.LedgerWriter`` to write from many threads.
    """

    def __init__(
        self,
        db_path: str = "decisions.db",
        key_path: str | None = None,
        key_custody: KeyCustody | None = None,
    ):
        self._owner_thread_id = threading.get_ident()
        self.db_path = db_path
        self._store = SQLiteStore(db_path, prefix=TABLE_PREFIX)
        if has_legacy_v04_table(self._store.db):
            self._store.close()
            raise RuntimeError(
                f"{db_path} holds a ledger written by decision_ledger.py v0.4. Verify it with "
                "hws_ledger.verify_legacy_v04_db() and write new decisions to a new database."
            )
        self._ledger = Ledger(store=self._store, custody=key_custody or KeyCustody(key_path))

    @property
    def db(self):
        """The underlying SQLite connection (tables ``decision_ledger_entries/_head/_keys``)."""
        return self._store.db

    @property
    def ledger(self) -> Ledger:
        return self._ledger

    @property
    def pubkey_hex(self) -> str:
        return self._ledger.pubkey_hex

    @property
    def key_id(self) -> str:
        return self._ledger.key_id

    def _assert_owner_thread(self):
        if threading.get_ident() != self._owner_thread_id:
            raise RuntimeError(
                "DecisionLedger.record() called from a non-owner thread. "
                "This ledger is single-writer by design. Use LedgerWriter.submit()."
            )

    def record(
        self,
        decision_input: dict[str, Any],
        model_version: str,
        model_fingerprint: str,
        policy_version: str,
        operator_id: str,
        risk_tier: str,
        nonce_scope: str = "authorization",
    ) -> DecisionRecord:
        self._assert_owner_thread()
        draft = DecisionRecord(
            decision_id=secrets.token_hex(16),
            key_id=self.key_id,
            input_hash=hashlib.sha256(canonical_json(decision_input)).hexdigest(),
            model_version=model_version,
            model_fingerprint=model_fingerprint,
            policy_version=policy_version,
            operator_id=operator_id,
            risk_tier=risk_tier,
            timestamp=_now_z(),
            nonce=secrets.token_hex(16),
            nonce_scope=nonce_scope,
            prev_hash="",
            record_hash="",
            signature="",
        )
        try:
            rec = self._ledger.append(record_canonical_fields(draft), ref=draft.decision_id)
        except Exception as e:
            raise RuntimeError(f"DecisionLedger.record() failed: {e}") from e
        return _decision_from_record(rec)

    def verify_chain(self, trusted_pubkeys: dict[str, str] | None = None) -> dict[str, Any]:
        """Verify every record: chain links, hashes, Ed25519 signatures and the stored head.

        By default each signature is checked against the key stored for its
        key_id in this database's key registry. Someone who can rewrite the
        database could also swap in their own key and re-sign, so pass
        ``trusted_pubkeys`` ({key_id: pubkey_hex}, obtained out of band) to
        verify against pinned keys instead.
        """

        result = self._ledger.verify(trusted_pubkeys)
        result["record_count"] = result["entry_count"]
        if "broken_at_index" in result:
            result["broken_at_seq"] = result["broken_at_index"] + 1
            result["broken_at_id"] = result.get("broken_at_ref")
        return result

    def export_proof(self, decision_id: str) -> dict[str, Any]:
        proof = self._ledger.proof(ref=decision_id)
        if "error" in proof:
            return {"error": "decision_not_found", "decision_id": decision_id}
        rec = self._ledger.get(decision_id)
        proof["seq"] = rec.index + 1
        proof["decision"] = asdict(_decision_from_record(rec))
        proof["verification"]["pubkey_hex"] = proof["pubkey_hex"]
        return proof

    def list_keys(self) -> list[dict[str, Any]]:
        return self._ledger.list_keys()

    def close(self):
        self._store.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _now_z() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
