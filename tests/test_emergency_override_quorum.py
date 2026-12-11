"""Emergency override quorum: only registered, active trustees with a valid
signature may count toward lifting Safe Arrest State (SAS)."""

import tempfile
import unittest
from pathlib import Path

from whiteswan import whiteswan_governance_kernel_v3_4 as ws


def _trustee_key():
    sk = ws.SigningKey.generate()
    pub = sk.verify_key.encode(encoder=ws.HexEncoder).decode()
    return sk, pub


def _sign(sk, override_id: str) -> str:
    return sk.sign(override_id.encode()).signature.hex()


class EmergencyOverrideQuorumTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        td = Path(self._td.name)
        self.vault = ws.GuardianVaultX()
        self.gov = ws.Governor(
            vault=self.vault, db_file=str(td / "kernel.db"), key_file=str(td / "kernel.key")
        )

    def tearDown(self):
        self.gov.close()
        self._td.cleanup()

    def _add_trustees(self, n: int):
        keys = {}
        for i in range(n):
            sk, pub = _trustee_key()
            self.gov.db.add_trustee(f"t{i}", pub, f"Trustee {i}")
            keys[f"t{i}"] = sk
        return keys

    def _rejections(self, why: str) -> int:
        return sum(
            1
            for e in self.vault.export()
            if e["event"] == "EMERGENCY_APPROVAL_REJECTED" and e["details"].get("reason") == why
        )

    def test_initiate_refused_without_trustees(self):
        self.gov.enter_sas("test")
        with self.assertRaises(ws.InsufficientAuthorityError):
            self.gov.initiate_emergency_override("lift")
        self.assertTrue(self.gov.sas_active)

    def test_unknown_trustee_cannot_approve(self):
        self._add_trustees(1)
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        self.assertFalse(self.gov.approve_emergency_override(oid, "ghost", "00" * 64))
        self.assertTrue(self.gov.sas_active)
        self.assertEqual(self._rejections("unknown_trustee"), 1)

    def test_bad_signature_rejected(self):
        keys = self._add_trustees(1)
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        # Signature over a different message does not count.
        self.assertFalse(self.gov.approve_emergency_override(oid, "t0", _sign(keys["t0"], "x")))
        self.assertFalse(self.gov.approve_emergency_override(oid, "t0", "not-hex"))
        self.assertTrue(self.gov.sas_active)
        self.assertEqual(self._rejections("bad_signature"), 2)

    def test_inactive_trustee_cannot_approve(self):
        keys = self._add_trustees(1)
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        self.gov.db.conn.execute("UPDATE quorum_trustees SET active=0 WHERE trustee_id='t0'")
        self.gov.db.conn.commit()
        self.assertFalse(self.gov.approve_emergency_override(oid, "t0", _sign(keys["t0"], oid)))
        self.assertTrue(self.gov.sas_active)

    def test_ghost_cannot_fill_quorum(self):
        keys = self._add_trustees(3)  # threshold 0.5 -> 2 signatures required
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        self.assertTrue(self.gov.approve_emergency_override(oid, "t0", _sign(keys["t0"], oid)))
        self.assertFalse(self.gov.approve_emergency_override(oid, "ghost", "00" * 64))
        self.assertTrue(self.gov.sas_active)

    def test_duplicate_approval_does_not_count_twice(self):
        keys = self._add_trustees(3)
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        sig = _sign(keys["t0"], oid)
        self.assertTrue(self.gov.approve_emergency_override(oid, "t0", sig))
        self.assertFalse(self.gov.approve_emergency_override(oid, "t0", sig))
        self.assertTrue(self.gov.sas_active)

    def test_valid_quorum_lifts_sas(self):
        keys = self._add_trustees(3)
        self.gov.enter_sas("test")
        oid = self.gov.initiate_emergency_override("lift")
        self.assertTrue(self.gov.approve_emergency_override(oid, "t0", _sign(keys["t0"], oid)))
        self.assertTrue(self.gov.sas_active)
        self.assertTrue(self.gov.approve_emergency_override(oid, "t2", _sign(keys["t2"], oid)))
        self.assertFalse(self.gov.sas_active)
        self.assertTrue(any(e["event"] == "EMERGENCY_EXECUTED" for e in self.vault.export()))
        # An executed override cannot be approved again.
        self.assertFalse(self.gov.approve_emergency_override(oid, "t1", _sign(keys["t1"], oid)))


class EmergencyOverrideApiTests(unittest.TestCase):
    def test_initiate_without_trustees_returns_409(self):
        from fastapi.testclient import TestClient

        from whiteswan import whiteswan_api_v35 as api

        with TestClient(api.app) as c:
            headers = {"X-WS-API-Key": next(iter(api.API_KEYS))} if api.API_KEYS else {}
            if c.get("/v1/trustees", headers=headers).json():
                self.skipTest("kernel already has trustees")
            c.post("/v1/sas/enter", json={"reason": "test"}, headers=headers)
            r = c.post("/v1/emergency/initiate", json={"reason": "lift"}, headers=headers)
            self.assertEqual(r.status_code, 409)
            self.assertTrue(c.get("/v1/sas/status", headers=headers).json()["sas_active"])


if __name__ == "__main__":
    unittest.main()
