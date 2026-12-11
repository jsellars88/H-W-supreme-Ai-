"""DecisionLedger v0.4: chain verification must check every record's signature.

Before this change verify_chain() only re-hashed records and followed
prev_hash links, so a corrupted signature or a history rewritten by someone
without the signing key still verified as valid.
"""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from decision_ledger import (  # noqa: E402
    GENESIS_HASH,
    DecisionLedger,
    DecisionRecord,
    KeyCustody,
    canonical_json,
    key_id_for_pubkey,
    record_canonical_fields,
)
from ledger_writer import LedgerWriter  # noqa: E402

COLUMNS = (
    "decision_id, key_id, input_hash, model_version, model_fingerprint, "
    "policy_version, operator_id, risk_tier, timestamp, nonce, nonce_scope, "
    "prev_hash, record_hash, signature, schema_version"
)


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

    rows = ledger.db.execute(f"SELECT seq, {COLUMNS} FROM decisions ORDER BY seq").fetchall()
    prev = GENESIS_HASH
    for row in rows:
        fields = dict(zip([c.strip() for c in COLUMNS.split(",")], row[1:]))
        if row[0] == seq:
            fields["operator_id"] = operator_id
        if signer is not None:
            fields["key_id"] = signer.key_id
        fields["prev_hash"] = prev
        fields["record_hash"] = ""
        fields["signature"] = ""
        rec = DecisionRecord(**fields)
        payload = canonical_json(record_canonical_fields(rec))
        rec.record_hash = hashlib.sha256(payload).hexdigest()
        if signer is not None:
            rec.signature = signer.sign(payload)
        ledger.db.execute(
            "UPDATE decisions SET operator_id=?, key_id=?, prev_hash=?, record_hash=?"
            + (", signature=?" if signer is not None else "")
            + " WHERE seq=?",
            (rec.operator_id, rec.key_id, rec.prev_hash, rec.record_hash)
            + ((rec.signature,) if signer is not None else ())
            + (row[0],),
        )
        prev = rec.record_hash
    ledger.db.execute("UPDATE chain_head SET last_record_hash=?", (prev,))
    ledger.db.commit()


def test_clean_chain_verifies_every_signature(ledger):
    result = ledger.verify_chain()
    assert result["valid"] is True
    assert result["signatures_verified"] == 3
    assert result["key_source"] == "registry"
    assert result["key_ids_seen"] == [ledger.key_id]


def test_corrupted_signature_is_detected(ledger):
    ledger.db.execute("UPDATE decisions SET signature=? WHERE seq=2", ("00" * 64,))
    ledger.db.commit()
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 2
    assert "signature invalid" in result["message"]


def test_malformed_signature_is_detected_not_raised(ledger):
    ledger.db.execute("UPDATE decisions SET signature=? WHERE seq=1", ("not-hex",))
    ledger.db.commit()
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 1


def test_rewritten_history_without_the_key_is_detected(ledger):
    _rewrite_history(ledger, seq=1, operator_id="forged-operator")
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert result["broken_at_seq"] == 1
    assert "signature invalid" in result["message"]


def test_swapped_registry_key_under_same_key_id_is_detected(ledger):
    attacker = KeyCustody()
    ledger.db.execute(
        "UPDATE key_registry SET pubkey_hex=? WHERE key_id=?",
        (attacker.pubkey_hex, ledger.key_id),
    )
    ledger.db.commit()
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "does not match its public key" in result["message"]


def test_unknown_key_id_is_detected(ledger):
    ledger.db.execute("DELETE FROM key_registry")
    ledger.db.commit()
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
        "INSERT INTO key_registry VALUES (?,?,?,NULL,?)",
        (attacker.key_id, attacker.pubkey_hex, "2026-01-01T00:00:00Z", ""),
    )
    ledger.db.commit()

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
    ledger.db.execute("UPDATE chain_head SET last_record_hash=?", ("ab" * 32,))
    ledger.db.commit()
    result = ledger.verify_chain()
    assert result["valid"] is False
    assert "last_record_hash" in result["message"]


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
    rec_id = ledger.db.execute("SELECT decision_id FROM decisions WHERE seq=1").fetchone()[0]
    assert ledger.export_proof(rec_id)["verification"]["signature_valid"] is True

    ledger.db.execute("DELETE FROM key_registry")
    ledger.db.commit()
    proof = ledger.export_proof(rec_id)
    assert proof["verification"]["key_registered"] is False
    assert proof["verification"]["pubkey_hex"] is None
    assert proof["verification"]["signature_valid"] is False


def test_key_id_matches_custody(ledger):
    assert key_id_for_pubkey(ledger.pubkey_hex) == ledger.key_id
    assert key_id_for_pubkey("not-hex") == ""


def test_writer_passes_pinned_keys_through(tmp_path):
    writer = LedgerWriter(db_path=str(tmp_path / "writer.db"))
    try:
        writer.submit(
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
    finally:
        writer.close()
