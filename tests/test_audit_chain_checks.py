"""How often a decision walks the audit chain, and that tampering is still caught.

Each MGI.authorize() decision runs one full pass over the GuardianVaultX chain.
That pass happens after the handshakes are verified and logged, and both the
decision's health block and every evidence bundle report its result.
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

    def verify_chain(self) -> bool:
        self.full_checks += 1
        return super().verify_chain()


class AuditChainCheckTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        td = Path(self._td.name)
        self.vault = _CountingVault()
        self.gov = ws.Governor(
            vault=self.vault, db_file=str(td / "kernel.db"), key_file=str(td / "kernel.key")
        )
        self.mgi = ws.MGI(self.gov)

    def tearDown(self):
        self.gov.close()
        self._td.cleanup()

    def _operator(self, name: str, scopes: set) -> tuple:
        op = ws.OperatorIdentity.generate(name, "operator")
        self.gov.register_operator(op, scopes)
        return op, self.gov.create_session(op)

    def _issue_t1(self) -> str:
        op, sid = self._operator("Alice", {ws.ActionScope.SENSING})
        nonce = ws.generate_nonce()
        self.gov.issue(op, sid, ws.ActionScope.SENSING, nonce)
        return nonce

    def _issue_t4_dual(self) -> str:
        scope = ws.ActionScope.KINETIC_LETHAL
        op_a, sid_a = self._operator("Alice", {scope})
        op_b, sid_b = self._operator("Bob", {scope})
        nonce = ws.generate_nonce()
        self.gov.issue(op_a, sid_a, scope, nonce, model_ctx=MODEL_CTX)
        self.gov.issue(op_b, sid_b, scope, nonce, model_ctx=MODEL_CTX)
        return nonce

    def _authorize_counted(self, scope, nonce, **kwargs) -> tuple[dict, int]:
        before = self.vault.full_checks
        env = self.mgi.authorize(scope, nonce, **kwargs)
        return env, self.vault.full_checks - before

    def test_t1_allow_walks_chain_once(self):
        nonce = self._issue_t1()
        env, passes = self._authorize_counted(ws.ActionScope.SENSING, nonce)
        self.assertEqual(env["outcome"], "ALLOW")
        self.assertEqual(passes, 1)
        self.assertTrue(env["health"]["ok"])
        self.assertTrue(env["health"]["audit"]["chain_ok"])
        self.assertEqual([b["vault_chain_ok"] for b in env["evidence"]["handshakes"]], [True])

    def test_t4_dual_allow_walks_chain_once(self):
        nonce = self._issue_t4_dual()
        env, passes = self._authorize_counted(
            ws.ActionScope.KINETIC_LETHAL, nonce, model_ctx=MODEL_CTX
        )
        self.assertEqual(env["outcome"], "ALLOW", env.get("refusal"))
        self.assertEqual(passes, 1)
        bundles = env["evidence"]["handshakes"]
        self.assertEqual(len(bundles), 2)
        self.assertTrue(all(b["vault_chain_ok"] for b in bundles))
        self.assertTrue(all(b["capsules"] for b in bundles))

    def test_deny_walks_chain_once(self):
        env, passes = self._authorize_counted(ws.ActionScope.SENSING, ws.generate_nonce())
        self.assertEqual(env["outcome"], "DENY")
        self.assertEqual(passes, 1)

    def test_health_read_walks_chain_once(self):
        before = self.vault.full_checks
        health = self.gov.governance_health()
        self.assertEqual(self.vault.full_checks - before, 1)
        self.assertTrue(health["audit"]["chain_ok"])

    def test_tampered_entry_is_reported_by_the_next_decision(self):
        nonce = self._issue_t1()
        # Edit an entry that earlier decisions and health reads already passed.
        self.gov.governance_health()
        self.vault._entries[0]["details"]["tampered"] = True

        env = self.mgi.authorize(ws.ActionScope.SENSING, nonce)

        self.assertFalse(env["health"]["ok"])
        self.assertFalse(env["health"]["audit"]["chain_ok"])
        self.assertEqual([b["vault_chain_ok"] for b in env["evidence"]["handshakes"]], [False])

    def test_bundle_without_a_passed_result_runs_its_own_check(self):
        nonce = self._issue_t1()
        token_id = self.gov.db.find_hs(ws.ActionScope.SENSING.value, nonce)[0]["tid"]
        before = self.vault.full_checks
        bundle = self.gov.export_attestation_bundle(token_id)
        self.assertEqual(self.vault.full_checks - before, 1)
        self.assertTrue(bundle["vault_chain_ok"])


if __name__ == "__main__":
    unittest.main()
