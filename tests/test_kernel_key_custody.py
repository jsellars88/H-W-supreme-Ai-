"""Tests for where the WhiteSwan kernel gets its signing key (KernelKeyManager)."""

import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from whiteswan import whiteswan_governance_kernel_v3_4 as ws

PYNACL = ws.CRYPTO_BACKEND == "pynacl"
try:
    import fastapi  # noqa: F401

    HAVE_FASTAPI = True
except ModuleNotFoundError:
    HAVE_FASTAPI = False
SEED = bytes(range(32))
PROD = {"WS_ENV": "production"}


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


class KernelKeyCustodyTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.key_file = self.td / "kernel.key"

    def tearDown(self):
        self._td.cleanup()

    def _km(self, environ, key_file=None):
        km = ws.KernelKeyManager(str(key_file or self.key_file), environ=environ)
        km.initialize(ws.GuardianVaultX())
        return km

    # ── development mode ────────────────────────────────────────────

    def test_dev_generates_key_file_owner_only(self):
        km = self._km({})
        self.assertEqual(km.source, "generated")
        self.assertTrue(self.key_file.exists())
        self.assertEqual(_mode(self.key_file), 0o600)

    def test_dev_reuses_existing_key(self):
        first = self._km({}).key_id
        self.assertEqual(self._km({}).key_id, first)

    def test_dev_tightens_loose_key_file(self):
        self.key_file.write_text(SEED.hex())
        os.chmod(self.key_file, 0o644)
        km = self._km({})
        self.assertEqual(km.source, "file")
        self.assertEqual(_mode(self.key_file), 0o600)

    # ── environment variable ────────────────────────────────────────

    def test_env_key_hex_and_base64_give_same_key(self):
        a = self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()})
        b = self._km({"WS_KERNEL_SIGNING_KEY": base64.b64encode(SEED).decode()})
        self.assertEqual(a.source, "env")
        self.assertEqual(a.key_id, b.key_id)

    def test_env_key_never_writes_a_file(self):
        self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()})
        self.assertFalse(self.key_file.exists())

    def test_env_key_takes_priority_over_file(self):
        file_kid = self._km({}).key_id
        env_kid = self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()}).key_id
        self.assertNotEqual(file_kid, env_kid)

    def test_env_key_wrong_length_refused(self):
        with self.assertRaises(ws.KernelKeyError):
            self._km({"WS_KERNEL_SIGNING_KEY": "abcd"})
        with self.assertRaises(ws.KernelKeyError):
            self._km({"WS_KERNEL_SIGNING_KEY": base64.b64encode(b"x" * 16).decode()})

    def test_env_key_garbage_refused(self):
        with self.assertRaises(ws.KernelKeyError):
            self._km({"WS_KERNEL_SIGNING_KEY": "not a key!" * 5})

    # ── pinned public key ───────────────────────────────────────────

    @unittest.skipUnless(PYNACL, "pinning compares real Ed25519 public keys")
    def test_pinned_pubkey_match_starts(self):
        pub = self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()}).pubkey_hex
        km = self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex(), "WS_KERNEL_PUBKEY": pub.upper()})
        self.assertEqual(km.pubkey_hex, pub)

    def test_pinned_pubkey_mismatch_refused(self):
        with self.assertRaises(ws.KernelKeyError):
            self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex(), "WS_KERNEL_PUBKEY": "00" * 32})

    # ── production mode ─────────────────────────────────────────────

    @unittest.skipUnless(PYNACL, "production requires PyNaCl")
    def test_production_never_generates(self):
        with self.assertRaises(ws.KernelKeyError):
            self._km(PROD)
        self.assertFalse(self.key_file.exists())

    @unittest.skipUnless(PYNACL, "production requires PyNaCl")
    def test_production_env_key_starts(self):
        km = self._km({**PROD, "WS_KERNEL_SIGNING_KEY": SEED.hex()})
        self.assertEqual(km.source, "env")
        self.assertTrue(km.pubkey_hex)

    @unittest.skipUnless(PYNACL, "production requires PyNaCl")
    def test_production_refuses_loose_key_file(self):
        self.key_file.write_text(SEED.hex())
        os.chmod(self.key_file, 0o644)
        with self.assertRaises(ws.KernelKeyError):
            self._km(PROD)
        os.chmod(self.key_file, 0o400)
        self.assertEqual(self._km(PROD).source, "file")

    @unittest.skipUnless(PYNACL, "production requires PyNaCl")
    def test_production_refuses_key_file_in_code_directory(self):
        in_repo = ws._REPO_ROOT / ".test_kernel_key_custody.key"
        try:
            fd = os.open(in_repo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(SEED.hex())
            with self.assertRaises(ws.KernelKeyError):
                self._km(PROD, key_file=in_repo)
            # The same file is fine in development.
            self.assertEqual(self._km({}, key_file=in_repo).source, "file")
        finally:
            in_repo.unlink(missing_ok=True)

    def test_production_refuses_without_pynacl(self):
        with mock.patch.object(ws, "CRYPTO_BACKEND", "hmac-sha256-sim"):
            with self.assertRaises(ws.KernelKeyError):
                self._km({**PROD, "WS_KERNEL_SIGNING_KEY": SEED.hex()})

    def test_fallback_signer_never_publishes_its_secret(self):
        km = self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()})
        with mock.patch.object(ws, "CRYPTO_BACKEND", "hmac-sha256-sim"):
            self.assertEqual(km.pubkey_hex, "")

    def test_is_production(self):
        self.assertTrue(ws.is_production({"WS_ENV": "Production"}))
        self.assertTrue(ws.is_production({"WS_ENV": "prod"}))
        self.assertFalse(ws.is_production({"WS_ENV": "dev"}))
        self.assertFalse(ws.is_production({}))

    # ── whole kernel ────────────────────────────────────────────────

    def test_governor_signs_with_env_key(self):
        env = {"WS_KERNEL_SIGNING_KEY": SEED.hex()}
        with mock.patch.dict(os.environ, env):
            gov = ws.Governor(
                vault=ws.GuardianVaultX(seal_interval=1),
                db_file=str(self.td / "kernel.db"),
                key_file=str(self.key_file),
            )
            try:
                self.assertFalse(gov.sas_active)
                self.assertEqual(gov.kernel_key_id, self._km(env).key_id)
                self.assertTrue(gov.vault.verify_chain())
                self.assertFalse(self.key_file.exists())
            finally:
                gov.close()

    @unittest.skipUnless(PYNACL and HAVE_FASTAPI, "needs PyNaCl and FastAPI")
    def test_api_refuses_dev_key_exposure_in_production(self):
        from fastapi.testclient import TestClient

        from whiteswan import whiteswan_api_v35 as api

        env = {**PROD, "WS_KERNEL_SIGNING_KEY": SEED.hex(), "WS_DEV_EXPOSE_KEYS": "1"}
        with mock.patch.dict(os.environ, env):
            with self.assertRaises(ws.KernelKeyError):
                with TestClient(api.app):
                    pass

    @unittest.skipUnless(PYNACL and HAVE_FASTAPI, "needs PyNaCl and FastAPI")
    def test_api_starts_in_production_with_env_key(self):
        from fastapi.testclient import TestClient

        from whiteswan import whiteswan_api_v35 as api

        env = {**PROD, "WS_KERNEL_SIGNING_KEY": SEED.hex(), "WS_DB_FILE": ":memory:"}
        with mock.patch.dict(os.environ, env):
            # Other test modules set these at import time.
            for name in ("WS_DEV_EXPOSE_KEYS", "WS_API_KEYS", "WS_REQUIRE_AUTH_READONLY"):
                os.environ.pop(name, None)
            with TestClient(api.app) as client:
                resp = client.get("/v1/attestation")
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(
            body["kernel_key_id"], self._km({"WS_KERNEL_SIGNING_KEY": SEED.hex()}).key_id
        )
        self.assertEqual(len(body["kernel_pubkey_hex"]), 64)


if __name__ == "__main__":
    unittest.main()
