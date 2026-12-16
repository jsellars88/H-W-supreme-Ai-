"""Audit chain checks: incremental per decision, full with signed seals on demand.

Each MGI.authorize() decision checks only the GuardianVaultX entries added
since the last verified head, so its cost doesn't grow with history. The full
check walks every entry and verifies every seal, whose kernel signature
covers the original entries, so an edit that re-computes later hashes fails.
"""

import tempfile
import unittest
from pathlib import Path

from whiteswan import whiteswan_governance_kernel_v3_4 as ws

MODEL_CTX = ws.ModelContext(
    model_provider="test",
    model_id="test-model",
    model_fingerprint_hash="0" * 64,
    drift_score=0.01,
    drift_threshold=0.2,
)


class _CountingVault(ws.GuardianVaultX):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.full_checks = 0
        self.incremental_checks = 0
        self.entries_hashed = 0

    def verify_chain(self) -> bool:
        self.full_checks += 1
        return super().verify_chain()

    def verify_new_entries(self) -> bool:
        self.incremental_checks += 1
        return super().verify_new_entries()

    def _entry_ok(self, entry, prev_hash):
        self.entries_hashed += 1
        return super()._entry_ok(entry, prev_hash)


def _rehash_from(vault: ws.GuardianVaultX, start: int) -> None:
    """What an attacker with memory access would do after editing entry `start`."""
    entries = vault._entries
    prev = entries[start - 1]["hash"] if start else "0" * 64
    for e in entries[start:]:
        e["prev_hash"] = prev
        check = {k: v for k, v in e.items() if k != "hash"}
        e["hash"] = ws.hashlib.sha256(ws._json_canon(check).encode()).hexdigest()
        prev = e["hash"]
    vault._prev_hash = prev


class _KernelCase(unittest.TestCase):
    seal_interval = ws.DEFAULT_SEAL_INTERVAL

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        td = Path(self._td.name)
        self.vault = _CountingVault(seal_interval=self.seal_interval)
        self.gov = ws.Governor(
            vault=self.vault, db_file=str(td / "kernel.db"), key_file=str(td / "kernel.key")
        )
        self.mgi = ws.MGI(self.gov)
        self._ops = 0

    def tearDown(self):
        self.gov.close()
        self._td.cleanup()

    def _operator(self, scopes: set) -> tuple:
        self._ops += 1
        op = ws.OperatorIdentity.generate(f"Op{self._ops}", "operator")
        self.gov.register_operator(op, scopes)
        return op, self.gov.create_session(op)

    def _issue_t1(self) -> str:
        op, sid = self._operator({ws.ActionScope.SENSING})
        nonce = ws.generate_nonce()
        self.gov.issue(op, sid, ws.ActionScope.SENSING, nonce)
        return nonce

    def _allow_t1(self) -> dict:
        env = self.mgi.authorize(ws.ActionScope.SENSING, self._issue_t1())
        self.assertEqual(env["outcome"], "ALLOW", env.get("refusal"))
        return env


class PerDecisionCheckTests(_KernelCase):
    def _counted(self, fn) -> tuple:
        before = (self.vault.full_checks, self.vault.incremental_checks)
        result = fn()
        return result, (
            self.vault.full_checks - before[0],
            self.vault.incremental_checks - before[1],
        )

    def test_t1_allow_checks_new_entries_once_and_never_walks_the_chain(self):
        nonce = self._issue_t1()
        env, counts = self._counted(lambda: self.mgi.authorize(ws.ActionScope.SENSING, nonce))
        self.assertEqual(env["outcome"], "ALLOW")
        self.assertEqual(counts, (0, 1))
        audit = env["health"]["audit"]
        self.assertTrue(env["health"]["ok"])
        self.assertTrue(audit["chain_ok"])
        self.assertEqual(audit["check"], "incremental")
        self.assertEqual([b["vault_chain_ok"] for b in env["evidence"]["handshakes"]], [True])

    def test_t4_dual_allow_checks_new_entries_once(self):
        scope = ws.ActionScope.KINETIC_LETHAL
        (op_a, sid_a), (op_b, sid_b) = self._operator({scope}), self._operator({scope})
        nonce = ws.generate_nonce()
        self.gov.issue(op_a, sid_a, scope, nonce, model_ctx=MODEL_CTX)
        self.gov.issue(op_b, sid_b, scope, nonce, model_ctx=MODEL_CTX)
        env, counts = self._counted(lambda: self.mgi.authorize(scope, nonce, model_ctx=MODEL_CTX))
        self.assertEqual(env["outcome"], "ALLOW", env.get("refusal"))
        self.assertEqual(counts, (0, 1))
        self.assertTrue(all(b["vault_chain_ok"] for b in env["evidence"]["handshakes"]))

    def test_deny_checks_new_entries_once(self):
        env, counts = self._counted(
            lambda: self.mgi.authorize(ws.ActionScope.SENSING, ws.generate_nonce())
        )
        self.assertEqual(env["outcome"], "DENY")
        self.assertEqual(counts, (0, 1))

    def test_decision_cost_does_not_grow_with_history(self):
        for i in range(2_000):
            self.vault.log("TEST", "FILLER", i=i)
        self.assertTrue(self.vault.verify_chain())
        nonce = self._issue_t1()
        before = self.vault.entries_hashed
        env = self.mgi.authorize(ws.ActionScope.SENSING, nonce)
        self.assertEqual(env["outcome"], "ALLOW")
        self.assertLess(self.vault.entries_hashed - before, 20)

    def test_edit_to_a_new_entry_is_caught_by_the_next_decision_and_stays_caught(self):
        self._allow_t1()
        nonce = self._issue_t1()  # adds entries the next decision will check
        self.vault._entries[-1]["details"]["tampered"] = True
        env = self.mgi.authorize(ws.ActionScope.SENSING, nonce)
        self.assertFalse(env["health"]["ok"])
        self.assertFalse(env["health"]["audit"]["chain_ok"])
        self.assertEqual([b["vault_chain_ok"] for b in env["evidence"]["handshakes"]], [False])
        self.assertTrue(self.vault.tamper_detected)
        later = self.mgi.authorize(ws.ActionScope.SENSING, ws.generate_nonce())
        self.assertFalse(later["health"]["audit"]["chain_ok"])

    def test_edit_to_an_old_entry_is_caught_by_the_full_check_and_then_by_decisions(self):
        self._allow_t1()
        self.vault._entries[1]["details"]["tampered"] = True
        # Already verified, so the next decision's incremental check skips it.
        self.assertTrue(self._allow_t1()["health"]["audit"]["chain_ok"])
        self.assertFalse(self.vault.verify_chain())
        env = self.mgi.authorize(ws.ActionScope.SENSING, ws.generate_nonce())
        self.assertFalse(env["health"]["audit"]["chain_ok"])

    def test_remote_attestation_runs_the_full_check(self):
        before = self.vault.full_checks
        self.gov.remote_attestation_bundle()
        self.assertEqual(self.vault.full_checks - before, 1)
        health = self.gov.governance_health(full_chain_check=True)
        self.assertEqual(health["audit"]["check"], "full")

    def test_bundle_without_a_passed_result_runs_the_full_check(self):
        nonce = self._issue_t1()
        token_id = self.gov.db.find_hs(ws.ActionScope.SENSING.value, nonce)[0]["tid"]
        before = self.vault.full_checks
        bundle = self.gov.export_attestation_bundle(token_id)
        self.assertEqual(self.vault.full_checks - before, 1)
        self.assertTrue(bundle["vault_chain_ok"])


class SignedSealTests(_KernelCase):
    seal_interval = 10

    def _fill(self, n: int) -> None:
        for i in range(n):
            self.vault.log("TEST", "FILLER", i=i)

    def test_vault_seals_every_interval_and_full_check_passes(self):
        self._fill(45)
        seals = self.vault.export_seals()
        self.assertGreaterEqual(len(seals), 4)
        self.assertEqual(seals[0]["seq_start"], 0)
        for a, b in zip(seals, seals[1:]):
            self.assertEqual(b["seq_start"], a["seq_end"] + 1)
        self.assertLessEqual(len(self.vault) - (seals[-1]["seq_end"] + 1), self.seal_interval)
        self.assertTrue(self.vault.verify_chain())

    def test_rehashed_edit_fails_the_full_check(self):
        self._fill(45)
        self.vault._entries[3]["details"]["tampered"] = True
        _rehash_from(self.vault, 3)
        self.assertFalse(self.vault.verify_chain())

    def test_rehashed_edit_with_a_recomputed_seal_hash_fails_on_the_signature(self):
        self._fill(45)
        self.vault._entries[3]["details"]["tampered"] = True
        _rehash_from(self.vault, 3)
        for seal in self.vault._seals:
            segment = self.vault._entries[seal.seq_start : seal.seq_end + 1]
            seal.entries_hash = ws.sha256_bytes(ws._json_canon(segment).encode())
        self.assertFalse(self.vault.verify_chain())

    def test_seal_signed_with_another_key_fails(self):
        self._fill(25)
        other = ws.SigningKey.generate()
        seal = self.vault._seals[0]
        seal.kernel_sig = other.sign(self.vault._seal_payload(seal)).signature.hex()
        self.assertFalse(self.vault.verify_chain())

    def test_dropping_a_seal_fails(self):
        self._fill(45)
        del self.vault._seals[-1]
        self.assertFalse(self.vault.verify_chain())

    def test_rehash_without_seals_passes_hash_checks_alone(self):
        # Why the seals matter: a vault with no kernel key has only hashes.
        vault = ws.GuardianVaultX(seal_interval=10)
        for i in range(45):
            vault.log("TEST", "FILLER", i=i)
        vault._entries[3]["details"]["tampered"] = True
        _rehash_from(vault, 3)
        self.assertTrue(vault.verify_chain())


class CopyTests(unittest.TestCase):
    def test_returned_entries_are_copies(self):
        vault = ws.GuardianVaultX()
        details = {"items": [1, 2]}
        logged = vault.log("TEST", "EVENT", payload=details)
        details["items"].append(3)
        logged["details"]["x"] = 1
        vault.export()[0]["details"]["y"] = 2
        vault.tail(1)[0]["details"]["z"] = 3
        self.assertTrue(vault.verify_chain())
        self.assertEqual(vault.export()[0]["details"], {"payload": {"items": [1, 2]}})

    def test_seal_interval_must_be_positive(self):
        with self.assertRaises(ValueError):
            ws.GuardianVaultX(seal_interval=0)


if __name__ == "__main__":
    unittest.main()
