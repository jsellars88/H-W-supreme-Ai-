"""
White Swan A.R.T. — Forensic Ledger (mission ledgers)
=====================================================

``ForensicLedger`` keeps its original API, but it is now a thin wrapper around
the single Decision Ledger in ``hws_ledger.py``. What changed underneath:

- Every entry now carries its own Ed25519 signature and key_id, and
  ``ForensicLedger.verify`` checks every one of them (before, only the final
  chain head was signed).
- Ledgers exported by the old version still verify; the reason then says they
  are in the legacy format, with entries not individually signed.
- ``verify(path, trusted_pubkeys={key_id: pubkey_hex})`` pins the expected key
  instead of trusting the key embedded in the file.

Entry hashes are unchanged (sha256 of index + prev_hash + payload), so the chain
head for the same mission is the same as before and the same on every run.

Usage:
  from governance_ledger import ForensicLedger

  led = ForensicLedger(domain="WHITE-SWAN/A.R.T.")
  led.append({"action": "Scout: launch", "decision": "AUTHORIZE"})
  led.export("mission_ledger.json")

  ok, reason = ForensicLedger.verify("mission_ledger.json")
  print(f"Ledger integrity: {'PASS' if ok else 'FAIL'} — {reason}")
"""

from typing import Any

from hws_ledger import Ledger, verify_file


class ForensicLedger:
    """Hash-chained, Ed25519-signed mission ledger (wrapper over ``hws_ledger.Ledger``)."""

    def __init__(self, domain: str):
        self.domain = domain
        self._ledger = Ledger(domain=domain)
        self._sealed: dict[str, Any] | None = None

    @property
    def _genesis(self) -> str:
        return self._ledger.genesis

    @property
    def _entries(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._ledger.records()]

    @property
    def public_key_hex(self) -> str:
        return self._ledger.pubkey_hex

    @property
    def key_id(self) -> str:
        return self._ledger.key_id

    def append(self, payload: dict[str, Any]) -> None:
        """Append a new entry; refused once the ledger has been exported (sealed)."""
        if self._sealed:
            raise RuntimeError("Cannot append to sealed ledger; it has already been exported")
        self._ledger.append(payload)

    def export(self, path: str) -> None:
        """Seal the ledger and write it to ``path`` as JSON."""
        self._sealed = self._ledger.export_json(path)

    @property
    def sealed(self):
        """The sealed ledger document (after export)."""
        return self._sealed

    @staticmethod
    def verify(path: str, trusted_pubkeys: dict[str, str] | None = None) -> tuple[bool, str]:
        """Verify a ledger file. Returns (is_valid, reason)."""
        return verify_file(path, trusted_pubkeys)


if __name__ == "__main__":
    import json

    led = ForensicLedger(domain="TEST/DEMO")
    for i in range(3):
        led.append({"step": i, "action": f"action_{i}", "decision": "AUTHORIZE" if i % 2 == 0 else "REFUSE"})

    led.export("demo_ledger.json")
    ok, reason = ForensicLedger.verify("demo_ledger.json")
    print(f"Demo ledger: {'✓ PASS' if ok else '✗ FAIL'} — {reason}")

    print("\nTamper test:")
    with open("demo_ledger.json") as f:
        doc = json.load(f)
    doc["entries"][1]["payload"]["decision"] = "AUTHORIZE"
    with open("demo_ledger_tampered.json", "w") as f:
        json.dump(doc, f, indent=2)

    ok, reason = ForensicLedger.verify("demo_ledger_tampered.json")
    print(f"Tampered ledger: {'✗ FAIL (as expected)' if not ok else '✓ PASS (SECURITY FAILURE)'} — {reason}")
