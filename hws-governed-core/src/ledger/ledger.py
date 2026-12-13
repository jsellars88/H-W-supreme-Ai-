"""Decision ledger for hws-governed-core, on the repository's unified ledger.

The chain, the per-record Ed25519 signatures and the verification live in
``hws_ledger.py`` at the repository root. This module keeps the small API the
governed core uses: ``append(...) -> decision id``, ``verify_chain() -> bool``
and ``list_all()``.
"""

from __future__ import annotations

import sys
import time
import uuid
from pathlib import Path
from typing import Any

try:
    import hws_ledger
except ImportError:  # running from a checkout: hws_ledger.py sits at the repository root
    _repo_root = Path(__file__).resolve().parents[3]
    if not (_repo_root / "hws_ledger.py").exists():
        raise ImportError(
            "hws-governed-core needs hws_ledger.py from the H-W-supreme-Ai- repository root "
            "on the Python path"
        ) from None
    sys.path.insert(0, str(_repo_root))
    import hws_ledger


class DecisionLedger:
    def __init__(self, db_path: str = "ledger.db", key_path: str | None = None) -> None:
        self._ledger = hws_ledger.Ledger(
            store=hws_ledger.SQLiteStore(db_path, prefix="core_ledger"),
            custody=hws_ledger.KeyCustody(key_path),
        )

    @property
    def ledger(self) -> hws_ledger.Ledger:
        return self._ledger

    def append(
        self,
        actor_id: str,
        tenant_id: str,
        action: str,
        tier: int,
        allowed: bool,
        reason: str,
        metadata: dict[str, Any],
    ) -> str:
        decision_id = str(uuid.uuid4())
        payload = {
            "id": decision_id,
            "ts": time.time(),
            "actor_id": actor_id,
            "tenant_id": tenant_id,
            "action": action,
            "tier": int(tier),
            "allowed": bool(allowed),
            "reason": reason,
            "metadata": metadata,
        }
        self._ledger.append(payload, ref=decision_id)
        return decision_id

    def verify_chain(self, trusted_pubkeys: dict[str, str] | None = None) -> bool:
        return bool(self._ledger.verify(trusted_pubkeys)["valid"])

    def list_all(self) -> list[dict[str, Any]]:
        return [
            {
                **rec.payload,
                "prev_hash": rec.prev_hash,
                "hash": rec.entry_hash,
                "key_id": rec.key_id,
                "signature": rec.signature,
            }
            for rec in self._ledger.records()
        ]
