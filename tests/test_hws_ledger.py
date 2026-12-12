"""The unified Decision Ledger (hws_ledger.py) and the modules that now use it."""

import importlib
import json
import os
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import hws_ledger  # noqa: E402
from hws_ledger import (  # noqa: E402
    GENESIS_HASH,
    KeyCustody,
    Ledger,
    MemoryStore,
    SQLiteStore,
    compute_entry_hash,
    domain_genesis,
    entry_signing_bytes,
    verify_document,
    verify_file,
    verify_proof,
)


def _filled(n=4, **kwargs) -> Ledger:
    led = Ledger(**kwargs)
    for i in range(n):
        led.append({"step": i, "decision": "AUTHORIZE" if i % 2 == 0 else "REFUSE"}, ref=f"r{i}")
    return led


# ── core chain ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("store_kind", ["memory", "sqlite"])
def test_append_links_hashes_and_signs_every_record(tmp_path, store_kind):
    store = MemoryStore() if store_kind == "memory" else SQLiteStore(str(tmp_path / "l.db"))
    led = _filled(store=store, domain="TEST/CORE")
    recs = led.records()
    assert recs[0].prev_hash == domain_genesis("TEST/CORE")
    for prev, rec in zip(recs, recs[1:]):
        assert rec.prev_hash == prev.entry_hash
    for rec in recs:
        assert rec.entry_hash == compute_entry_hash(rec.index, rec.prev_hash, rec.payload)
        assert KeyCustody.verify_external(
            led.pubkey_hex, entry_signing_bytes(rec.entry_hash), rec.signature
        )
    result = led.verify()
    assert result["valid"] is True
    assert result["signatures_verified"] == 4
    assert result["chain_head"] == led.chain_head == recs[-1].entry_hash
    assert led.get("r2").payload["step"] == 2


def test_no_domain_starts_from_zero_genesis():
    led = _filled(n=1)
    assert led.genesis == GENESIS_HASH
    assert led.records()[0].prev_hash == GENESIS_HASH


def test_chain_head_is_the_same_for_the_same_decisions_with_different_keys():
    a = _filled(domain="TEST/DET")
    b = _filled(domain="TEST/DET")
    assert a.key_id != b.key_id
    assert a.chain_head == b.chain_head


def test_payload_must_be_json(tmp_path):
    led = Ledger(store=SQLiteStore(str(tmp_path / "l.db")))
    with pytest.raises(TypeError):
        led.append({"when": object()})
    assert len(led) == 0


def test_duplicate_ref_is_refused_and_leaves_chain_intact(tmp_path):
    led = Ledger(store=SQLiteStore(str(tmp_path / "l.db")))
    led.append({"a": 1}, ref="same")
    with pytest.raises(Exception):
        led.append({"a": 2}, ref="same")
    assert len(led) == 1
    assert led.verify()["valid"] is True


def test_store_refuses_a_different_domain(tmp_path):
    path = str(tmp_path / "l.db")
    Ledger(store=SQLiteStore(path), domain="ONE")
    with pytest.raises(ValueError, match="domain"):
        Ledger(store=SQLiteStore(path), domain="TWO")


def test_concurrent_appends_from_many_threads_keep_one_chain(tmp_path):
    led = Ledger(store=SQLiteStore(str(tmp_path / "l.db")))
    errors = []

    def worker(t):
        try:
            for i in range(25):
                led.append({"thread": t, "i": i})
        except Exception as e:  # pragma: no cover - reported below
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    result = led.verify()
    assert result["valid"] is True
    assert result["entry_count"] == 200


def test_two_ledgers_on_one_database_file_do_not_fork(tmp_path):
    path = str(tmp_path / "shared.db")
    custody = KeyCustody()
    a = Ledger(store=SQLiteStore(path), custody=custody)
    b = Ledger(store=SQLiteStore(path), custody=custody)
    for i in range(5):
        a.append({"from": "a", "i": i})
        b.append({"from": "b", "i": i})
    assert a.verify()["valid"] is True
    assert a.verify()["entry_count"] == 10


def test_iter_checks_reports_each_record(tmp_path):
    led = _filled(store=SQLiteStore(str(tmp_path / "l.db")))
    led.store.db.execute(
        f"UPDATE {led.store.entries_table} SET signature=? WHERE idx=2", ("00" * 64,)
    )
    checks = list(led.iter_checks())
    assert [c.ok for c in checks] == [True, True, False, True]
    assert checks[2].message == "signature invalid"
    assert checks[2].ref == "r2"


# ── exported JSON ledgers ────────────────────────────────────────────────────


@pytest.fixture
def exported(tmp_path):
    led = _filled(domain="TEST/EXPORT")
    path = tmp_path / "ledger.json"
    led.export_json(str(path))
    return led, path


def _load(path):
    return json.loads(Path(path).read_text())


def test_export_verifies_with_embedded_and_pinned_keys(exported):
    led, path = exported
    ok, reason = verify_file(str(path))
    assert ok, reason
    assert "every entry signature valid" in reason
    ok, reason = verify_file(str(path), {led.key_id: led.pubkey_hex})
    assert ok, reason
    other = KeyCustody()
    ok, reason = verify_file(str(path), {other.key_id: other.pubkey_hex})
    assert not ok and "unknown key_id" in reason


@pytest.mark.parametrize(
    "tamper, expect",
    [
        (lambda d: d["entries"][1]["payload"].update(decision="AUTHORIZE"), "entry_hash mismatch"),
        (lambda d: d["entries"][2].update(signature="00" * 64), "signature invalid"),
        (lambda d: d["entries"][2].update(signature="zz"), "signature invalid"),
        (lambda d: d["entries"].pop(), "Entry count mismatch"),
        (lambda d: d.update(domain="FORGED"), "Genesis"),
        (lambda d: d.update(signature="00" * 64), "header signature"),
        (lambda d: d["entries"][0].pop("signature"), "malformed"),
        (lambda d: d["entries"].reverse(), "Entry 0"),
    ],
)
def test_export_tampering_is_detected(exported, tamper, expect):
    _, path = exported
    doc = _load(path)
    tamper(doc)
    ok, reason = verify_document(doc)
    assert not ok
    assert expect in reason


def test_truncation_with_recounted_header_still_fails(exported):
    _, path = exported
    doc = _load(path)
    doc["entries"].pop()
    doc["entry_count"] -= 1
    doc["chain_head"] = doc["entries"][-1]["entry_hash"]
    ok, reason = verify_document(doc)
    assert not ok and "header signature" in reason


def test_rekeyed_export_passes_embedded_keys_but_fails_pinned_keys(exported):
    led, path = exported
    doc = _load(path)
    attacker = KeyCustody()
    forged = Ledger(custody=attacker, domain="TEST/EXPORT")
    for e in doc["entries"]:
        payload = dict(e["payload"])
        if e["index"] == 1:
            payload["decision"] = "AUTHORIZE"
        forged.append(payload)
    forged_doc = forged.export_document()
    assert verify_document(forged_doc)[0] is True  # embedded keys are the attacker's
    ok, reason = verify_document(forged_doc, {led.key_id: led.pubkey_hex})
    assert not ok and "unknown key_id" in reason


def test_downgrade_to_legacy_format_is_detected(exported):
    _, path = exported
    doc = _load(path)
    for key in ("format", "keys", "key_id"):
        doc.pop(key)
    for e in doc["entries"]:
        e.pop("signature")
        e.pop("key_id")
    ok, reason = verify_document(doc)
    assert not ok and "signature" in reason


def test_unknown_format_is_refused(exported):
    _, path = exported
    doc = _load(path)
    doc["format"] = "hws-ledger/99"
    assert verify_document(doc) == (False, "Unknown ledger format: 'hws-ledger/99'")


def test_bad_file_is_a_failure_not_an_exception(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    ok, reason = verify_file(str(bad))
    assert not ok and "Failed to load" in reason
    assert verify_document([1, 2]) == (False, "Ledger document is not a JSON object")


# ── ledgers written by the old ForensicLedger ───────────────────────────────


@pytest.mark.parametrize("name", ["art_tornado_ledger.json", "rescuechain_ledger.json"])
def test_committed_legacy_ledgers_still_verify(name):
    ok, reason = verify_file(str(ROOT / name))
    assert ok, reason
    assert "legacy format" in reason


def test_committed_tampered_demo_ledger_still_fails():
    ok, reason = verify_file(str(ROOT / "demo_ledger_tampered.json"))
    assert not ok and "Entry 1" in reason


def test_legacy_ledger_can_be_pinned():
    doc = _load(ROOT / "art_tornado_ledger.json")
    kid = hws_ledger.key_id_for_pubkey(doc["public_key"])
    assert verify_document(doc, {kid: doc["public_key"]})[0] is True
    other = KeyCustody()
    ok, reason = verify_document(doc, {other.key_id: other.pubkey_hex})
    assert not ok and "trusted" in reason


def test_new_mission_ledger_has_the_same_chain_head_as_the_committed_one():
    doc = _load(ROOT / "art_tornado_ledger.json")
    led = Ledger(domain=doc["domain"])
    for e in doc["entries"]:
        led.append(e["payload"])
    assert led.chain_head == doc["chain_head"]


# ── proofs ───────────────────────────────────────────────────────────────────


def test_proof_verifies_and_detects_tampering():
    led = _filled()
    proof = led.proof(ref="r1")
    assert proof["verification"]["signature_valid"] is True
    assert verify_proof(proof) == (True, "record hash and signature valid")
    assert verify_proof(proof, led.pubkey_hex)[0] is True
    assert verify_proof(proof, KeyCustody().pubkey_hex)[0] is False

    bad = json.loads(json.dumps(proof))
    bad["record"]["payload"]["decision"] = "AUTHORIZE"
    assert verify_proof(bad) == (False, "entry_hash mismatch (tampering detected)")
    assert verify_proof({"format": "x"})[0] is False
    assert led.proof(ref="missing")["error"] == "record_not_found"


def test_verify_evidence_accepts_ledger_proofs(tmp_path):
    import verify_evidence

    led = _filled()
    path = tmp_path / "proof.json"
    path.write_text(json.dumps({"evidence_packet": led.proof(ref="r0")}))
    assert verify_evidence.verify(str(path), led.pubkey_hex, quiet=True) is True
    other = KeyCustody()
    assert verify_evidence.verify(str(path), other.pubkey_hex, quiet=True) is False


# ── modules that now write through the unified ledger ───────────────────────


def test_governance_demo_uses_the_unified_ledger():
    import hws_governance_demo as demo

    env = demo.GovernanceEnvelope()
    req = demo.DecisionRequest(
        request_id="REQ-1",
        subject="loan_1",
        action_tier="RECOMMEND",
        domain="financial",
        description="Recommend approval",
        confidence=0.9,
        requestor="analyst_1",
        evidence={"score": 700},
    )
    out = env.process(req)
    assert out["chain_integrity"] is True
    bundle = env.get_proof_bundle(out["decision_id"])
    assert verify_proof(bundle["proof"], env.ledger._ledger.pubkey_hex)[0] is True

    store = env.ledger._ledger.store
    store.db.execute(f"UPDATE {store.entries_table} SET signature=?", ("00" * 64,))
    report = env.verify_all()
    assert report["all_valid"] is False
    assert report["entries"][0]["signature_valid"] is False


def test_cornerstone_server_ledger_and_export(tmp_path):
    pytest.importorskip("fastapi")
    import cornerstone_server as cs

    cs = importlib.reload(cs)
    out = cs.governed_action(
        cs.ActionRequest(action_type="read", tier="T1_LOW", payload={"x": 1}, operator_id="op")
    )
    decision_id = out["decision_id"]
    assert cs.verify_chain()["all_valid"] is True

    packet = cs.export_evidence(decision_id)
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(packet))
    import verify_evidence

    assert verify_evidence.verify(str(path), cs.crypto.public_key_hex, quiet=True) is True
    assert verify_evidence.verify(str(path), cs.crypto.public_key_b64, quiet=True) is True

    cs.ledger.store._records[0].payload["outcome"] = "forged"
    assert cs.verify_chain()["all_valid"] is False


def test_cornerstone_gate_ledger_checks_signatures(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("nacl")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "cornerstone.db"))
    sys.modules.pop("cornerstone", None)
    import cornerstone

    led = cornerstone.ledger
    entry = led.append("decision.allowed", "read", {"x": 1}, "T0_SAFE", "ALLOWED")
    assert led.get_record(entry.record_id)["record_hash"] == entry.record_hash
    assert led.get_chain()[0]["record_id"] == entry.record_id
    assert led.verify_chain()["valid"] is True

    store = led._ledger.store
    store.db.execute(f"UPDATE {store.entries_table} SET signature=?", ("00" * 64,))
    result = led.verify_chain()
    assert result["valid"] is False
    assert "signature invalid" in result["errors"][0]
    assert os.path.exists(tmp_path / "ledger_private.key")
    sys.modules.pop("cornerstone", None)
