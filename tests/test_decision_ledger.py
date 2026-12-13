"""DecisionLedger (v0.4 API): chain verification must check every record's signature.

The DecisionLedger now stores its records in the unified ledger (hws_ledger.py).
These tests keep the guarantees added in PR 59: a corrupted signature, a
history rewritten without the key, a swapped registry key or an unknown key
all fail verification, and pinned keys catch a re-keyed forgery.
"""

import json
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from decision_ledger import (  # noqa: E402
    DecisionLedger,
    DecisionRecord,
    KeyCustody,
    key_id_for_pubkey,
)
from hws_ledger import (  # noqa: E402
    GENESIS_HASH,
    canonical_json,
    compute_entry_hash,
    entry_signing_bytes,
    sha256_hex,
    verify_legacy_v04_db,
    verify_proof,
)
from ledger_writer import LedgerWriter  # noqa: E402

ENTRIES = "decision_ledger_entries"
KEYS = "decision_ledger_keys"
HEAD = "decision_ledger_head"


def _record(ledger: DecisionLedger, i: int) -> DecisionRecord:
    return ledger.record(
        decision_input={"request": i},
        model_version="m-1",
        model_fingerprint="fp-1",
        policy_version="p-1",
        operator_id=f"operator-{i}",
        risk_tier="T2_ESCALATION",
    )


@pytest.fixture
def ledger(tmp_path):
    led = DecisionLedger(db_path=str(tmp_path / "decisions.db"))
    for i in range(3):
        _record(led, i)
    yield led
    led.close()


def _rewrite_history(ledger: DecisionLedger, seq: int, operator_id: str, signer=None):
    """Change one record's operator, then recompute every hash after it.

    With ``signer`` (a KeyCustody), also re-sign each record and switch it to
    the signer's key_id, as an attacker holding their own key would.
    """

    rows = ledger.db.execute(f"SELECT idx, payload_json FROM {ENTRIES} ORDER BY idx").fetchall()
    prev = GENESIS_HASH
    for idx, payload_json in rows:
        payload = json.loads(payload_json)
        if idx + 1 == seq:
            payload["operator_id"] = operator_id
        entry_hash = compute_entry_hash(idx, prev, payload)
        sets = "payload_json=?, prev_hash=?, entry_hash=?"
        params = [canonical_json(payload).decode(), prev, entry_hash]
        if signer is not None:
            sets += ", key_id=?, signature=?"
            params += [signer.key_id, signer.sign(entry_signing_bytes(entry_hash))]
        ledger.db.execute(f"UPDATE {ENTRIES} SET {sets} WHERE idx=?", (*params, idx))
        prev = entry_hash
    ledger.db.execute(f"UPDATE {HEAD} SET chain_head=?", (prev,))


def test_clean_chain_verifies_every_signature(ledger):
    result = ledger.verify_chain()
    assert result["valid"] is True
    assert result["record_count"] == 3
    assert result["signatures_verified"] == 3
    assert result["key_source"] == "registry"
    assert result["key_ids_seen"] == [ledger.key_id]


def test_records_link_and_carry_their_own_signature(ledger):
    first = _record(ledger, 10)
    second = _record(ledger, 11)
    assert second.prev_hash == first.record_hash
    assert first.key_id == ledger.key_id
    assert KeyCustody.verify_external(
        ledger.pubkey_hex, entry_signing_bytes(first.record_hash), first.signature
    )


def test_corrupted_signature_is_detected(ledger):
    ledger.db.execute(f"UPDATE {ENTRIES} SET signature=? WHERE idx=1", ("00" * 64,))
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 2
    assert "signature invalid" in result["message"]


def test_malformed_signature_is_detected_not_raised(ledger):
    ledger.db.execute(f"UPDATE {ENTRIES} SET signature=? WHERE idx=0", ("not-hex",))
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 1


def test_edited_payload_is_detected(ledger):
    row = ledger.db.execute(f"SELECT payload_json FROM {ENTRIES} WHERE idx=1").fetchone()
    payload = json.loads(row[0])
    payload["risk_tier"] = "T0_SAFE"
    ledger.db.execute(
        f"UPDATE {ENTRIES} SET payload_json=? WHERE idx=1", (canonical_json(payload).decode(),)
    )
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 2
    assert "entry_hash mismatch" in result["message"]


def test_rewritten_history_without_the_key_is_detected(ledger):
    _rewrite_history(ledger, seq=1, operator_id="forged-operator")
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 1
    assert "signature invalid" in result["message"]


def test_swapped_registry_key_under_same_key_id_is_detected(ledger):
    attacker = KeyCustody()
    ledger.db.execute(
        f"UPDATE {KEYS} SET pubkey_hex=? WHERE key_id=?", (attacker.pubkey_hex, ledger.key_id)
    )
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "does not match its public key" in result["message"]


def test_unknown_key_id_is_detected(ledger):
    ledger.db.execute(f"DELETE FROM {KEYS}")
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "unknown key_id" in result["message"]


def test_rekeyed_forgery_needs_pinned_keys(ledger):
    """An attacker who re-signs with their own key and registers it passes the
    registry-only check (the registry is in the same database). Pinning the
    ledger's real public key out of band catches it."""

    real = {ledger.key_id: ledger.pubkey_hex}
    attacker = KeyCustody()
    _rewrite_history(ledger, seq=2, operator_id="forged-operator", signer=attacker)
    ledger.db.execute(
        f"INSERT INTO {KEYS} VALUES (?,?,?,NULL,?)",
        (attacker.key_id, attacker.pubkey_hex, "2026-01-01T00:00:00Z", ""),
    )

    assert ledger.verify_chain()["valid"] is True  # documented limitation

    pinned = ledger.verify_chain(trusted_pubkeys=real)
    assert pinned["valid"] is False
    assert pinned["key_source"] == "trusted"
    assert pinned["broken_at_seq"] == 1
    assert "unknown key_id" in pinned["message"]


def test_pinned_keys_accept_genuine_chain(ledger):
    result = ledger.verify_chain(trusted_pubkeys={ledger.key_id: ledger.pubkey_hex})
    assert result["valid"] is True
    assert result["key_source"] == "trusted"


def test_chain_head_hash_mismatch_is_detected(ledger):
    ledger.db.execute(f"UPDATE {HEAD} SET chain_head=?", ("ab" * 32,))
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "chain head" in result["message"]


def test_truncated_chain_is_detected(ledger):
    ledger.db.execute(f"DELETE FROM {ENTRIES} WHERE idx=2")
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "stored head says 3" in result["message"]


def test_rotated_keys_verify_and_can_be_pinned(tmp_path):
    db = str(tmp_path / "rotated.db")
    first = KeyCustody()
    second = KeyCustody()
    with DecisionLedger(db_path=db, key_custody=first) as led:
        _record(led, 0)
    with DecisionLedger(db_path=db, key_custody=second) as led:
        _record(led, 1)
        result = led.verify_chain()
        assert result["valid"] is True
        assert result["key_ids_seen"] == sorted([first.key_id, second.key_id])

        only_first = led.verify_chain(trusted_pubkeys={first.key_id: first.pubkey_hex})
        assert only_first["valid"] is False
        assert only_first["broken_at_seq"] == 2


def test_export_proof_does_not_fall_back_to_current_key(ledger):
    rec_id = json.loads(
        ledger.db.execute(f"SELECT payload_json FROM {ENTRIES} WHERE idx=0").fetchone()[0]
    )["decision_id"]
    proof = ledger.export_proof(rec_id)
    assert proof["verification"]["signature_valid"] is True
    assert proof["decision"]["decision_id"] == rec_id
    assert verify_proof(proof, ledger.pubkey_hex) == (True, "record hash and signature valid")

    ledger.db.execute(f"DELETE FROM {KEYS}")
    proof = ledger.export_proof(rec_id)
    assert proof["verification"]["key_registered"] is False
    assert proof["verification"]["pubkey_hex"] is None
    assert proof["verification"]["signature_valid"] is False


def test_export_proof_unknown_decision(ledger):
    assert ledger.export_proof("nope") == {"error": "decision_not_found", "decision_id": "nope"}


def test_key_id_matches_custody(ledger):
    assert key_id_for_pubkey(ledger.pubkey_hex) == ledger.key_id
    assert key_id_for_pubkey("not-hex") == ""


def test_record_from_another_thread_is_refused(ledger):
    errors = []

    def write():
        try:
            _record(ledger, 99)
        except RuntimeError as e:
            errors.append(str(e))

    t = threading.Thread(target=write)
    t.start()
    t.join()
    assert errors and "non-owner thread" in errors[0]


def test_key_file_is_created_private_and_reused(tmp_path):
    key_path = tmp_path / "ledger.key"
    first = KeyCustody(str(key_path))
    assert oct(key_path.stat().st_mode)[-3:] == "600"
    assert KeyCustody(str(key_path)).key_id == first.key_id
    key_path.chmod(0o644)
    with pytest.raises(PermissionError):
        KeyCustody(str(key_path))


def test_writer_passes_pinned_keys_through(tmp_path):
    writer = LedgerWriter(db_path=str(tmp_path / "writer.db"))
    try:
        rec = writer.submit(
            decision_input={"request": 1},
            model_version="m-1",
            model_fingerprint="fp-1",
            policy_version="p-1",
            operator_id="operator-1",
            risk_tier="T1_SAFE",
        )
        assert writer.verify_chain()["valid"] is True
        good = writer.verify_chain(trusted_pubkeys={writer.key_id: writer.pubkey_hex})
        assert good["valid"] is True
        other = KeyCustody()
        bad = writer.verify_chain(trusted_pubkeys={other.key_id: other.pubkey_hex})
        assert bad["valid"] is False
        assert writer.export_proof(rec.decision_id)["verification"]["signature_valid"] is True
    finally:
        writer.close()


# ── databases written by the old v0.4 code ──────────────────────────────────

_V04_SCHEMA = """
CREATE TABLE decisions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, decision_id TEXT UNIQUE NOT NULL,
    key_id TEXT NOT NULL, input_hash TEXT NOT NULL, model_version TEXT NOT NULL,
    model_fingerprint TEXT NOT NULL, policy_version TEXT NOT NULL, operator_id TEXT NOT NULL,
    risk_tier TEXT NOT NULL, timestamp TEXT NOT NULL, nonce TEXT UNIQUE NOT NULL,
    nonce_scope TEXT NOT NULL, prev_hash TEXT NOT NULL, record_hash TEXT UNIQUE NOT NULL,
    signature TEXT NOT NULL, schema_version TEXT NOT NULL);
CREATE TABLE chain_head (id INTEGER PRIMARY KEY CHECK (id = 1), last_record_hash TEXT NOT NULL,
    record_count INTEGER NOT NULL, key_id TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE key_registry (key_id TEXT PRIMARY KEY, pubkey_hex TEXT NOT NULL,
    created_at TEXT NOT NULL, retired_at TEXT, notes TEXT DEFAULT '');
"""


def _write_v04_db(path: str, custody: KeyCustody, n: int = 3) -> None:
    """Write a database exactly as decision_ledger.py v0.4 did."""

    conn = sqlite3.connect(path)
    conn.executescript(_V04_SCHEMA)
    conn.execute(
        "INSERT INTO key_registry VALUES (?,?,?,NULL,?)",
        (custody.key_id, custody.pubkey_hex, "2026-01-01T00:00:00Z", ""),
    )
    prev = GENESIS_HASH
    for i in range(n):
        fields = {
            "decision_id": f"d{i}",
            "key_id": custody.key_id,
            "input_hash": "ab" * 32,
            "model_version": "m",
            "model_fingerprint": "fp",
            "policy_version": "p",
            "operator_id": f"op{i}",
            "risk_tier": "T1",
            "timestamp": "2026-01-01T00:00:00Z",
            "nonce": f"n{i}",
            "nonce_scope": "authorization",
            "prev_hash": prev,
            "schema_version": "v0.4",
        }
        signed = canonical_json(fields)
        record_hash = sha256_hex(signed)
        conn.execute(
            "INSERT INTO decisions VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                *[fields[k] for k in list(fields)[:12]],
                record_hash,
                custody.sign(signed),
                fields["schema_version"],
            ),
        )
        prev = record_hash
    conn.execute(
        "INSERT INTO chain_head VALUES (1,?,?,?,?)",
        (prev, n, custody.key_id, "2026-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()


def test_legacy_v04_database_still_verifies(tmp_path):
    path = str(tmp_path / "old.db")
    custody = KeyCustody()
    _write_v04_db(path, custody)
    result = verify_legacy_v04_db(path)
    assert result["valid"] is True
    assert result["signatures_verified"] == 3
    assert verify_legacy_v04_db(path, {custody.key_id: custody.pubkey_hex})["valid"] is True

    other = KeyCustody()
    assert verify_legacy_v04_db(path, {other.key_id: other.pubkey_hex})["valid"] is False

    conn = sqlite3.connect(path)
    conn.execute("UPDATE decisions SET operator_id='forged' WHERE seq=2")
    conn.commit()
    conn.close()
    tampered = verify_legacy_v04_db(path)
    assert tampered["valid"] is False
    assert tampered["broken_at_seq"] == 2


def test_new_records_are_not_mixed_into_a_v04_database(tmp_path):
    path = str(tmp_path / "old.db")
    _write_v04_db(path, KeyCustody())
    with pytest.raises(RuntimeError, match="v0.4"):
        DecisionLedger(db_path=path)
