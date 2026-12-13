#!/usr/bin/env python3
"""hws_ledger.py — the one Decision Ledger for Holmes & Watson Supreme AI / WhiteSwan OS.

Every component that records governed decisions writes through this module:
the A.R.T. mission ledgers (``governance_ledger.ForensicLedger``), the v0.4
decision API (``decision_ledger.DecisionLedger`` and ``ledger_writer``), the
Cornerstone gate (``cornerstone.py``), the Cornerstone server
(``cornerstone_server.py``), the closed-loop demo (``hws_governance_demo.py``)
and ``hws-governed-core``. Each of those keeps its old public API as a thin
wrapper; the chain, the signatures and the verification all live here.

Record format (``hws-ledger/1``)
--------------------------------
Each record is::

    {"index", "prev_hash", "payload", "entry_hash", "key_id", "signature"}

    genesis    = sha256(canonical_json({"domain": domain}))   (or 64 zeros with no domain)
    entry_hash = sha256(canonical_json({"index", "prev_hash", "payload"}))
    signature  = Ed25519_sign(b"hws-ledger/1|" + entry_hash)   (hex)
    key_id     = sha256(raw public key)[:16]

* ``prev_hash`` links every record to the one before it (the first to genesis),
  so records cannot be edited, reordered, inserted or removed unseen.
* Every record carries its own Ed25519 signature, and verification checks every
  one of them against the key registered (or pinned) for its ``key_id``.
* ``entry_hash`` does not include the key, so the chain head stays the same for
  the same decisions even though a new signing key is made for each demo run.
* A JSON export also carries a header signature over
  ``{format, domain, genesis, chain_head, entry_count}``, which commits to the
  length of the chain, so cutting records off the end is detected too.

Trust in keys
-------------
By default a ledger is verified against the public keys stored with it (the
key registry in SQLite, or the ``keys`` map in a JSON export). Whoever can
rewrite the ledger can also rewrite those, so pass ``trusted_pubkeys``
({key_id: pubkey_hex}, obtained out of band) to pin the keys you expect; any
record or header signed by another key then fails.

Older formats
-------------
``verify_document`` / ``verify_file`` still accept JSON ledgers written by the
old ``governance_ledger.ForensicLedger`` (header signature only, records not
individually signed) and say so in the reason. ``verify_legacy_v04_db``
verifies SQLite databases written by the old ``decision_ledger.py`` v0.4.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

FORMAT = "hws-ledger/1"
PROOF_FORMAT = "hws-ledger-proof/1"
GENESIS_HASH = "0" * 64
SIGNING_CONTEXT = b"hws-ledger/1|"

# The old governance_ledger.ForensicLedger signed this header (and nothing per record).
_LEGACY_HEADER_FIELDS = ("domain", "genesis", "chain_head", "entry_count")


# ── Encoding helpers ─────────────────────────────────────────────────────────


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding: sorted keys, no whitespace, UTF-8."""

    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def domain_genesis(domain: str | None) -> str:
    """Genesis hash: a commitment to the ledger's domain (64 zeros with no domain)."""

    if domain is None:
        return GENESIS_HASH
    return sha256_hex(canonical_json({"domain": domain}))


def compute_entry_hash(index: int, prev_hash: str, payload: Any) -> str:
    return sha256_hex(canonical_json({"index": index, "prev_hash": prev_hash, "payload": payload}))


def entry_signing_bytes(entry_hash: str) -> bytes:
    """The exact bytes each record's Ed25519 signature covers."""

    return SIGNING_CONTEXT + entry_hash.encode("ascii")


def key_id_for_pubkey(pubkey_hex: str) -> str:
    """key_id is the first 16 hex chars of sha256(raw public key bytes); "" if not hex."""

    try:
        return hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest()[:16]
    except (ValueError, TypeError):
        return ""


def verify_signature(pubkey_hex: str, message: bytes, signature_hex: str) -> bool:
    """Ed25519 verify that never raises: malformed keys or signatures are just invalid."""

    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
        public_key.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _now_z() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ── Keys ─────────────────────────────────────────────────────────────────────


class KeyCustody:
    """Holds one Ed25519 signing key.

    ``KeyCustody()`` makes a new key that lives only in memory.
    ``KeyCustody(key_path)`` loads the hex-encoded 32-byte seed in ``key_path``
    (the same file format PyNaCl's ``SigningKey`` uses), or creates the file
    with mode 600 if it does not exist. An existing key file must be mode 600
    or 400, so a readable key is never used by accident.
    """

    def __init__(
        self, key_path: str | None = None, *, private_key: Ed25519PrivateKey | None = None
    ):
        if private_key is not None:
            self._sk = private_key
        elif key_path:
            self._sk = self._load_or_create(Path(key_path))
        else:
            self._sk = Ed25519PrivateKey.generate()

        raw_pub = self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        self._pubkey_hex = raw_pub.hex()
        self._key_id = hashlib.sha256(raw_pub).hexdigest()[:16]

    @classmethod
    def from_seed_hex(cls, seed_hex: str | bytes) -> KeyCustody:
        """Use an existing hex-encoded 32-byte Ed25519 seed (PyNaCl ``HexEncoder`` format)."""

        if isinstance(seed_hex, bytes):
            seed_hex = seed_hex.decode("ascii")
        return cls(
            private_key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex.strip()))
        )

    @classmethod
    def from_private_key(cls, private_key: Ed25519PrivateKey) -> KeyCustody:
        return cls(private_key=private_key)

    @staticmethod
    def _load_or_create(path: Path) -> Ed25519PrivateKey:
        if not path.exists():
            sk = Ed25519PrivateKey.generate()
            seed = sk.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            # Create the file already restricted, so the key is never world-readable.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(seed.hex().encode("ascii"))
            return sk

        mode = oct(os.stat(path).st_mode)[-3:]
        if mode not in ("600", "400"):
            raise PermissionError(
                f"Key file {path} has permissions {mode}. "
                "Must be 600 or 400 to prevent key exposure."
            )
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def pubkey_hex(self) -> str:
        return self._pubkey_hex

    @property
    def private_key(self) -> Ed25519PrivateKey:
        return self._sk

    def sign(self, message: bytes) -> str:
        return self._sk.sign(message).hex()

    def verify(self, message: bytes, signature_hex: str) -> bool:
        return verify_signature(self._pubkey_hex, message, signature_hex)

    @classmethod
    def verify_external(cls, pubkey_hex: str, message: bytes, signature_hex: str) -> bool:
        return verify_signature(pubkey_hex, message, signature_hex)


# ── Records ──────────────────────────────────────────────────────────────────


@dataclass
class LedgerRecord:
    index: int
    prev_hash: str
    payload: Any
    entry_hash: str
    key_id: str
    signature: str
    ref: str | None = None  # optional lookup id (not part of the hash; keep ids in the payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "payload": self.payload,
            "entry_hash": self.entry_hash,
            "key_id": self.key_id,
            "signature": self.signature,
        }


@dataclass
class RecordCheck:
    """Result of checking one record during verification."""

    index: int
    ref: str | None
    chain_ok: bool
    hash_ok: bool
    signature_ok: bool
    message: str = ""

    @property
    def ok(self) -> bool:
        return self.chain_ok and self.hash_ok and self.signature_ok


def check_record(
    rec: LedgerRecord,
    expected_index: int,
    expected_prev: str,
    pubkeys: dict[str, str],
    key_source: str = "registry",
) -> RecordCheck:
    """Check one record's position, link, hash, key and signature."""

    chain_ok = rec.index == expected_index and rec.prev_hash == expected_prev
    computed = compute_entry_hash(rec.index, rec.prev_hash, rec.payload)
    hash_ok = computed == rec.entry_hash

    pubkey_hex = pubkeys.get(rec.key_id)
    key_message = ""
    if pubkey_hex is None:
        key_message = f"unknown key_id {rec.key_id} ({key_source} keys)"
    elif key_id_for_pubkey(pubkey_hex) != rec.key_id:
        key_message = f"key_id {rec.key_id} does not match its public key"
    signature_ok = not key_message and verify_signature(
        pubkey_hex, entry_signing_bytes(rec.entry_hash), rec.signature
    )

    if rec.index != expected_index:
        message = f"index {rec.index} out of order (expected {expected_index})"
    elif rec.prev_hash != expected_prev:
        message = "prev_hash mismatch"
    elif not hash_ok:
        message = "entry_hash mismatch (tampering detected)"
    elif key_message:
        message = key_message
    elif not signature_ok:
        message = "signature invalid"
    else:
        message = "ok"
    return RecordCheck(rec.index, rec.ref, chain_ok, hash_ok, signature_ok, message)


# ── Storage ──────────────────────────────────────────────────────────────────


class MemoryStore:
    """Keeps the ledger in memory (A.R.T. missions, demos, tests)."""

    def __init__(self) -> None:
        self._records: list[LedgerRecord] = []
        self._refs: dict[str, int] = {}
        self._keys: dict[str, dict[str, Any]] = {}
        self._meta: dict[str, Any] | None = None

    @contextmanager
    def transaction(self) -> Iterator[None]:
        yield

    def load_meta(self) -> dict[str, Any] | None:
        return self._meta

    def save_meta(self, genesis: str, domain: str | None) -> None:
        self._meta = {"genesis": genesis, "domain": domain}

    def count(self) -> int:
        return len(self._records)

    def last_hash(self) -> str | None:
        return self._records[-1].entry_hash if self._records else None

    def stored_head(self) -> tuple[int, str | None] | None:
        return None  # the in-memory list is its own head

    def insert(self, rec: LedgerRecord) -> None:
        if rec.ref is not None:
            if rec.ref in self._refs:
                raise ValueError(f"duplicate ref {rec.ref!r}")
            self._refs[rec.ref] = rec.index
        self._records.append(rec)

    def set_head(self, count: int, chain_head: str) -> None:
        pass

    def iter_records(
        self, reverse: bool = False, limit: int | None = None
    ) -> Iterator[LedgerRecord]:
        seq = reversed(self._records) if reverse else iter(self._records)
        for n, rec in enumerate(seq):
            if limit is not None and n >= limit:
                return
            yield rec

    def get_by_ref(self, ref: str) -> LedgerRecord | None:
        i = self._refs.get(ref)
        return self._records[i] if i is not None else None

    def get_by_index(self, index: int) -> LedgerRecord | None:
        return self._records[index] if 0 <= index < len(self._records) else None

    def register_key(self, key_id: str, pubkey_hex: str, notes: str = "") -> None:
        self._keys.setdefault(
            key_id,
            {
                "key_id": key_id,
                "pubkey_hex": pubkey_hex,
                "created_at": _now_z(),
                "retired_at": None,
                "notes": notes,
            },
        )

    def keys(self) -> dict[str, str]:
        return {k: v["pubkey_hex"] for k, v in self._keys.items()}

    def list_keys(self) -> list[dict[str, Any]]:
        return [dict(v) for v in self._keys.values()]

    def close(self) -> None:
        pass


class SQLiteStore:
    """Keeps the ledger in SQLite tables named ``<prefix>_entries``, ``_head`` and ``_keys``.

    The table prefix lets the ledger share a database with other tables (for
    example Cornerstone's handshakes) without name clashes.
    """

    def __init__(self, path: str = "ledger.db", prefix: str = "hws_ledger") -> None:
        if not prefix.replace("_", "").isalnum():
            raise ValueError(f"invalid table prefix {prefix!r}")
        self.path = path
        self.prefix = prefix
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("PRAGMA busy_timeout = 30000")
        p = prefix
        self.db.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS {p}_entries (
                idx          INTEGER PRIMARY KEY,
                ref          TEXT UNIQUE,
                prev_hash    TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                entry_hash   TEXT NOT NULL UNIQUE,
                key_id       TEXT NOT NULL,
                signature    TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {p}_head (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                format      TEXT NOT NULL,
                domain      TEXT,
                genesis     TEXT NOT NULL,
                entry_count INTEGER NOT NULL,
                chain_head  TEXT NOT NULL,
                updated_at  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS {p}_keys (
                key_id     TEXT PRIMARY KEY,
                pubkey_hex TEXT NOT NULL,
                created_at TEXT NOT NULL,
                retired_at TEXT,
                notes      TEXT DEFAULT ''
            );
            """
        )
        self.entries_table = f"{p}_entries"
        self.head_table = f"{p}_head"
        self.keys_table = f"{p}_keys"

    @contextmanager
    def transaction(self) -> Iterator[None]:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def load_meta(self) -> dict[str, Any] | None:
        row = self.db.execute(
            f"SELECT genesis, domain FROM {self.head_table} WHERE id=1"
        ).fetchone()
        return {"genesis": row[0], "domain": row[1]} if row else None

    def save_meta(self, genesis: str, domain: str | None) -> None:
        self.db.execute(
            f"INSERT OR IGNORE INTO {self.head_table} VALUES (1, ?, ?, ?, 0, ?, ?)",
            (FORMAT, domain, genesis, genesis, _now_z()),
        )

    def count(self) -> int:
        return self.db.execute(f"SELECT COUNT(*) FROM {self.entries_table}").fetchone()[0]

    def last_hash(self) -> str | None:
        row = self.db.execute(
            f"SELECT entry_hash FROM {self.entries_table} ORDER BY idx DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else None

    def stored_head(self) -> tuple[int, str | None] | None:
        row = self.db.execute(
            f"SELECT entry_count, chain_head FROM {self.head_table} WHERE id=1"
        ).fetchone()
        return (int(row[0]), row[1]) if row else None

    def insert(self, rec: LedgerRecord) -> None:
        self.db.execute(
            f"INSERT INTO {self.entries_table} VALUES (?,?,?,?,?,?,?)",
            (
                rec.index,
                rec.ref,
                rec.prev_hash,
                canonical_json(rec.payload).decode("utf-8"),
                rec.entry_hash,
                rec.key_id,
                rec.signature,
            ),
        )

    def set_head(self, count: int, chain_head: str) -> None:
        self.db.execute(
            f"UPDATE {self.head_table} SET entry_count=?, chain_head=?, updated_at=? WHERE id=1",
            (count, chain_head, _now_z()),
        )

    @staticmethod
    def _row(row: tuple) -> LedgerRecord:
        idx, ref, prev_hash, payload_json, entry_hash, key_id, signature = row
        return LedgerRecord(
            idx, prev_hash, json.loads(payload_json), entry_hash, key_id, signature, ref
        )

    def iter_records(
        self, reverse: bool = False, limit: int | None = None
    ) -> Iterator[LedgerRecord]:
        order = "DESC" if reverse else "ASC"
        sql = (
            "SELECT idx, ref, prev_hash, payload_json, entry_hash, key_id, signature "
            f"FROM {self.entries_table} ORDER BY idx {order}"
        )
        params: tuple = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (int(limit),)
        for row in self.db.execute(sql, params).fetchall():
            yield self._row(row)

    def get_by_ref(self, ref: str) -> LedgerRecord | None:
        row = self.db.execute(
            "SELECT idx, ref, prev_hash, payload_json, entry_hash, key_id, signature "
            f"FROM {self.entries_table} WHERE ref=?",
            (ref,),
        ).fetchone()
        return self._row(row) if row else None

    def get_by_index(self, index: int) -> LedgerRecord | None:
        row = self.db.execute(
            "SELECT idx, ref, prev_hash, payload_json, entry_hash, key_id, signature "
            f"FROM {self.entries_table} WHERE idx=?",
            (index,),
        ).fetchone()
        return self._row(row) if row else None

    def register_key(self, key_id: str, pubkey_hex: str, notes: str = "") -> None:
        self.db.execute(
            f"INSERT OR IGNORE INTO {self.keys_table} VALUES (?,?,?,NULL,?)",
            (key_id, pubkey_hex, _now_z(), notes),
        )

    def keys(self) -> dict[str, str]:
        rows = self.db.execute(f"SELECT key_id, pubkey_hex FROM {self.keys_table}").fetchall()
        return {r[0]: r[1] for r in rows}

    def list_keys(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            f"SELECT key_id, pubkey_hex, created_at, retired_at, notes FROM {self.keys_table} "
            "ORDER BY created_at ASC"
        ).fetchall()
        return [
            {
                "key_id": r[0],
                "pubkey_hex": r[1],
                "created_at": r[2],
                "retired_at": r[3],
                "notes": r[4],
            }
            for r in rows
        ]

    def close(self) -> None:
        if self.db:
            self.db.close()
            self.db = None


# ── The ledger ───────────────────────────────────────────────────────────────


@dataclass
class Ledger:
    """Append-only, hash-chained ledger with an Ed25519 signature on every record.

    Thread-safe: appends are serialised by a lock, and with ``SQLiteStore`` each
    append runs in its own ``BEGIN IMMEDIATE`` transaction, so separate
    processes writing the same database cannot fork the chain either.
    """

    store: MemoryStore | SQLiteStore = field(default_factory=MemoryStore)
    custody: KeyCustody | None = None
    domain: str | None = None
    key_path: str | None = None
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.custody is None:
            self.custody = KeyCustody(self.key_path)
        genesis = domain_genesis(self.domain)
        with self._lock, self.store.transaction():
            meta = self.store.load_meta()
            if meta is None:
                self.store.save_meta(genesis, self.domain)
            elif meta["genesis"] != genesis:
                raise ValueError(
                    f"ledger store belongs to domain {meta['domain']!r}, not {self.domain!r}"
                )
            self.store.register_key(
                self.custody.key_id, self.custody.pubkey_hex, "auto-registered on first use"
            )
        self.genesis = genesis

    # -- properties ---------------------------------------------------------

    @property
    def key_id(self) -> str:
        return self.custody.key_id

    @property
    def pubkey_hex(self) -> str:
        return self.custody.pubkey_hex

    @property
    def chain_head(self) -> str:
        return self.store.last_hash() or self.genesis

    def __len__(self) -> int:
        return self.store.count()

    # -- writing ------------------------------------------------------------

    def append(self, payload: Any, ref: str | None = None) -> LedgerRecord:
        """Append one record. ``payload`` must be JSON-serialisable."""

        canonical_json(payload)  # fail before touching the store if it can't be encoded
        with self._lock, self.store.transaction():
            index = self.store.count()
            prev_hash = self.store.last_hash() or self.genesis
            entry_hash = compute_entry_hash(index, prev_hash, payload)
            rec = LedgerRecord(
                index=index,
                prev_hash=prev_hash,
                payload=payload,
                entry_hash=entry_hash,
                key_id=self.custody.key_id,
                signature=self.custody.sign(entry_signing_bytes(entry_hash)),
                ref=ref,
            )
            self.store.insert(rec)
            self.store.set_head(index + 1, entry_hash)
        return rec

    # -- reading ------------------------------------------------------------

    def records(self, reverse: bool = False, limit: int | None = None) -> list[LedgerRecord]:
        return list(self.store.iter_records(reverse=reverse, limit=limit))

    def get(self, ref: str) -> LedgerRecord | None:
        return self.store.get_by_ref(ref)

    def get_index(self, index: int) -> LedgerRecord | None:
        return self.store.get_by_index(index)

    def list_keys(self) -> list[dict[str, Any]]:
        return self.store.list_keys()

    def registered_pubkeys(self) -> dict[str, str]:
        return self.store.keys()

    # -- verifying ----------------------------------------------------------

    def _pubkeys(self, trusted_pubkeys: dict[str, str] | None) -> tuple[dict[str, str], str]:
        if trusted_pubkeys is not None:
            return dict(trusted_pubkeys), "trusted"
        return self.store.keys(), "registry"

    def iter_checks(self, trusted_pubkeys: dict[str, str] | None = None) -> Iterator[RecordCheck]:
        """Check every record in order, yielding one result per record."""

        pubkeys, source = self._pubkeys(trusted_pubkeys)
        expected_prev = self.genesis
        for expected_index, rec in enumerate(self.store.iter_records()):
            yield check_record(rec, expected_index, expected_prev, pubkeys, source)
            expected_prev = rec.entry_hash

    def verify(self, trusted_pubkeys: dict[str, str] | None = None) -> dict[str, Any]:
        """Verify the whole chain: links, hashes, every signature and the stored head."""

        pubkeys, source = self._pubkeys(trusted_pubkeys)
        records = self.records()
        count = len(records)

        def broken(
            message: str, index: int | None = None, ref: str | None = None
        ) -> dict[str, Any]:
            out: dict[str, Any] = {
                "valid": False,
                "entry_count": count,
                "message": message,
                "key_source": source,
            }
            if index is not None:
                out["broken_at_index"] = index
                out["broken_at_ref"] = ref
            return out

        stored = self.store.stored_head()
        if stored is not None and stored[0] != count:
            return broken(f"stored head says {stored[0]} records but the ledger holds {count}")

        expected_prev = self.genesis
        for expected_index, rec in enumerate(records):
            check = check_record(rec, expected_index, expected_prev, pubkeys, source)
            if not check.ok:
                return broken(f"{check.message} at index {rec.index}", rec.index, rec.ref)
            expected_prev = rec.entry_hash

        if stored is not None and stored[1] != expected_prev:
            return broken("stored chain head does not match the last record")

        return {
            "valid": True,
            "entry_count": count,
            "signatures_verified": count,
            "key_source": source,
            "genesis": self.genesis,
            "chain_head": expected_prev,
            "key_ids_seen": sorted({r.key_id for r in records}),
            "message": "chain intact, every signature valid" if count else "empty chain",
        }

    # -- proofs and export --------------------------------------------------

    def proof(self, ref: str | None = None, index: int | None = None) -> dict[str, Any]:
        """A self-contained proof for one record, checkable with ``verify_proof``."""

        rec = (
            self.get(ref) if ref is not None else self.get_index(index if index is not None else -1)
        )
        if rec is None:
            return {"error": "record_not_found", "ref": ref, "index": index}

        registered = self.store.keys()
        # No fallback to the current signing key: an unregistered key_id cannot be verified.
        pubkey_hex = registered.get(rec.key_id)
        computed = compute_entry_hash(rec.index, rec.prev_hash, rec.payload)
        sig_valid = (
            pubkey_hex is not None
            and key_id_for_pubkey(pubkey_hex) == rec.key_id
            and verify_signature(pubkey_hex, entry_signing_bytes(rec.entry_hash), rec.signature)
        )
        return {
            "format": PROOF_FORMAT,
            "domain": self.domain,
            "genesis": self.genesis,
            "record": rec.to_dict(),
            "pubkey_hex": pubkey_hex,
            "verification": {
                "hash_recomputed": computed,
                "hash_match": computed == rec.entry_hash,
                "signature_valid": sig_valid,
                "key_id": rec.key_id,
                "key_registered": pubkey_hex is not None,
            },
            "how_to_verify": (
                "entry_hash = sha256(canonical_json({index, prev_hash, payload})); "
                "Ed25519-verify signature over b'hws-ledger/1|' + entry_hash with pubkey_hex; "
                "key_id = sha256(pubkey bytes)[:16]; prev_hash must equal the previous record's "
                "entry_hash (genesis for index 0)."
            ),
        }

    def export_document(self) -> dict[str, Any]:
        records = self.records()
        chain_head = records[-1].entry_hash if records else self.genesis
        header = {
            "format": FORMAT,
            "domain": self.domain,
            "genesis": self.genesis,
            "chain_head": chain_head,
            "entry_count": len(records),
        }
        used = {r.key_id for r in records} | {self.key_id}
        registered = self.store.keys()
        return {
            **header,
            "public_key": self.pubkey_hex,
            "key_id": self.key_id,
            "keys": {k: registered[k] for k in sorted(used) if k in registered},
            "signature": self.custody.sign(canonical_json(header)),
            "entries": [r.to_dict() for r in records],
        }

    def export_json(self, path: str) -> dict[str, Any]:
        doc = self.export_document()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        return doc

    def close(self) -> None:
        self.store.close()


# ── Verifying exported documents and proofs ─────────────────────────────────


def verify_file(path: str, trusted_pubkeys: dict[str, str] | None = None) -> tuple[bool, str]:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as e:  # noqa: BLE001 - any load failure is a verification failure
        return False, f"Failed to load ledger: {e}"
    return verify_document(doc, trusted_pubkeys)


def verify_document(doc: Any, trusted_pubkeys: dict[str, str] | None = None) -> tuple[bool, str]:
    """Verify an exported ledger (current format, or the old ForensicLedger format)."""

    if not isinstance(doc, dict):
        return False, "Ledger document is not a JSON object"
    if doc.get("format") == FORMAT:
        return _verify_current(doc, trusted_pubkeys)
    if "format" in doc:
        return False, f"Unknown ledger format: {doc['format']!r}"
    return _verify_legacy_forensic(doc, trusted_pubkeys)


def _check_header(doc: dict[str, Any], required: tuple[str, ...]) -> str | None:
    for name in required:
        if name not in doc:
            return f"Missing required field: {name}"
    if not isinstance(doc["entries"], list):
        return "entries is not a list"
    expected_genesis = domain_genesis(doc["domain"])
    if doc["genesis"] != expected_genesis:
        return f"Genesis hash mismatch: expected {expected_genesis}, got {doc['genesis']}"
    if len(doc["entries"]) != doc["entry_count"]:
        n = len(doc["entries"])
        return f"Entry count mismatch: ledger has {n}, header says {doc['entry_count']}"
    return None


def _verify_current(
    doc: dict[str, Any], trusted_pubkeys: dict[str, str] | None
) -> tuple[bool, str]:
    problem = _check_header(
        doc,
        (
            "domain",
            "genesis",
            "chain_head",
            "entry_count",
            "public_key",
            "keys",
            "signature",
            "entries",
        ),
    )
    if problem:
        return False, problem
    if not isinstance(doc["keys"], dict):
        return False, "keys is not an object"

    source = "trusted" if trusted_pubkeys is not None else "embedded"
    pubkeys = dict(trusted_pubkeys) if trusted_pubkeys is not None else dict(doc["keys"])

    expected_prev = doc["genesis"]
    for i, raw in enumerate(doc["entries"]):
        try:
            rec = LedgerRecord(
                index=raw["index"],
                prev_hash=raw["prev_hash"],
                payload=raw["payload"],
                entry_hash=raw["entry_hash"],
                key_id=raw["key_id"],
                signature=raw["signature"],
            )
        except (KeyError, TypeError) as e:
            return False, f"Entry {i}: malformed entry ({e})"
        check = check_record(rec, i, expected_prev, pubkeys, source)
        if not check.ok:
            return False, f"Entry {i}: {check.message}"
        expected_prev = rec.entry_hash

    if doc["chain_head"] != expected_prev:
        return False, f"Chain head mismatch: expected {expected_prev}, got {doc['chain_head']}"

    header_key = doc["public_key"]
    header_kid = key_id_for_pubkey(header_key)
    if pubkeys.get(header_kid) != header_key:
        return False, f"Header signing key {header_kid or '?'} is not among the {source} keys"
    header = {"format": FORMAT, **{k: doc[k] for k in _LEGACY_HEADER_FIELDS}}
    if not verify_signature(header_key, canonical_json(header), doc["signature"]):
        return False, "Ed25519 header signature verification failed"

    n = len(doc["entries"])
    return True, (
        f"Ledger integrity verified: {n} entries linked, every entry signature valid, "
        f"header signature valid ({source} keys)"
    )


def _verify_legacy_forensic(
    doc: dict[str, Any], trusted_pubkeys: dict[str, str] | None
) -> tuple[bool, str]:
    """Old governance_ledger.ForensicLedger exports: chain plus one header signature."""

    problem = _check_header(
        doc,
        ("domain", "genesis", "chain_head", "signature", "public_key", "entry_count", "entries"),
    )
    if problem:
        return False, problem

    expected_prev = doc["genesis"]
    for i, entry in enumerate(doc["entries"]):
        if not isinstance(entry, dict):
            return False, f"Entry {i}: malformed entry"
        if "signature" in entry or "key_id" in entry:
            return False, f"Entry {i}: per-entry signature in a ledger without a format marker"
        if entry.get("prev_hash") != expected_prev:
            return (
                False,
                f"Entry {i}: prev_hash mismatch "
                f"(expected {expected_prev}, got {entry.get('prev_hash')})",
            )
        try:
            expected_hash = compute_entry_hash(entry["index"], entry["prev_hash"], entry["payload"])
        except KeyError as e:
            return False, f"Entry {i}: malformed entry (missing {e})"
        if entry["index"] != i:
            return False, f"Entry {i}: index {entry['index']} out of order"
        if entry.get("entry_hash") != expected_hash:
            return False, f"Entry {i}: entry_hash mismatch (tampering detected)"
        expected_prev = expected_hash

    if doc["chain_head"] != expected_prev:
        return False, f"Chain head mismatch: expected {expected_prev}, got {doc['chain_head']}"

    if trusted_pubkeys is not None:
        kid = key_id_for_pubkey(doc["public_key"])
        if trusted_pubkeys.get(kid) != doc["public_key"]:
            return False, f"Header signing key {kid or '?'} is not among the trusted keys"
    header = {k: doc[k] for k in _LEGACY_HEADER_FIELDS}
    if not verify_signature(doc["public_key"], canonical_json(header), doc["signature"]):
        return False, "Ed25519 signature verification failed"

    return True, (
        "Ledger integrity verified (legacy format): chain complete, entries linked, "
        "header signature valid; entries are not individually signed"
    )


def verify_proof(proof: dict[str, Any], pubkey_hex: str | None = None) -> tuple[bool, str]:
    """Check a proof from ``Ledger.proof``. Pass ``pubkey_hex`` to pin the expected key."""

    if not isinstance(proof, dict) or proof.get("format") != PROOF_FORMAT:
        return False, "not an hws-ledger proof"
    try:
        rec = proof["record"]
        computed = compute_entry_hash(rec["index"], rec["prev_hash"], rec["payload"])
        entry_hash, key_id, signature = rec["entry_hash"], rec["key_id"], rec["signature"]
    except (KeyError, TypeError) as e:
        return False, f"malformed proof ({e})"
    if computed != entry_hash:
        return False, "entry_hash mismatch (tampering detected)"
    key = pubkey_hex if pubkey_hex is not None else proof.get("pubkey_hex")
    if not key:
        return False, "no public key to verify against"
    if key_id_for_pubkey(key) != key_id:
        return False, f"record was signed by key {key_id}, not by the given public key"
    if not verify_signature(key, entry_signing_bytes(entry_hash), signature):
        return False, "signature invalid"
    if rec["index"] == 0 and proof.get("genesis") and rec["prev_hash"] != proof["genesis"]:
        return False, "first record does not link to genesis"
    return True, "record hash and signature valid"


# ── Old decision_ledger.py v0.4 databases ───────────────────────────────────

_V04_FIELDS = (
    "decision_id",
    "key_id",
    "input_hash",
    "model_version",
    "model_fingerprint",
    "policy_version",
    "operator_id",
    "risk_tier",
    "timestamp",
    "nonce",
    "nonce_scope",
    "prev_hash",
    "schema_version",
)


def has_legacy_v04_table(conn: sqlite3.Connection) -> bool:
    """True if this database holds records written by the old decision_ledger.py v0.4."""

    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='decisions'"
    ).fetchone()
    if not row or "model_fingerprint" not in (row[0] or ""):
        return False
    return conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] > 0


def verify_legacy_v04_db(
    db: str | sqlite3.Connection, trusted_pubkeys: dict[str, str] | None = None
) -> dict[str, Any]:
    """Verify a database written by decision_ledger.py v0.4 (read-only).

    v0.4 signed sha256(canonical_json(record fields without signature)) with
    the record's own key; this re-checks links, hashes, keys and signatures.
    """

    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True) if isinstance(db, str) else db
    try:
        cols = ", ".join(_V04_FIELDS)
        rows = conn.execute(
            f"SELECT seq, {cols}, record_hash, signature FROM decisions ORDER BY seq ASC"
        ).fetchall()
        source = "trusted" if trusted_pubkeys is not None else "registry"
        if trusted_pubkeys is not None:
            pubkeys = dict(trusted_pubkeys)
        else:
            pubkeys = dict(conn.execute("SELECT key_id, pubkey_hex FROM key_registry").fetchall())
        head = conn.execute(
            "SELECT last_record_hash, record_count FROM chain_head WHERE id=1"
        ).fetchone()
    finally:
        if isinstance(db, str):
            conn.close()

    count = len(rows)

    def broken(seq: int | None, message: str) -> dict[str, Any]:
        return {
            "valid": False,
            "broken_at_seq": seq,
            "message": message,
            "record_count": count,
            "key_source": source,
        }

    if head and int(head[1]) != count:
        return broken(None, f"chain_head.record_count={head[1]} != COUNT(*)={count}")

    prev = GENESIS_HASH
    for row in rows:
        seq = row[0]
        fields = dict(zip(_V04_FIELDS, row[1:14]))
        record_hash, signature = row[14], row[15]
        if fields["prev_hash"] != prev:
            return broken(seq, f"prev_hash mismatch at seq {seq}")
        signed = canonical_json(fields)
        if sha256_hex(signed) != record_hash:
            return broken(seq, f"record_hash mismatch at seq {seq}")
        kid = fields["key_id"]
        pub = pubkeys.get(kid)
        if pub is None:
            return broken(seq, f"unknown key_id {kid} at seq {seq} ({source} keys)")
        if key_id_for_pubkey(pub) != kid:
            return broken(seq, f"key_id {kid} does not match its public key at seq {seq}")
        if not verify_signature(pub, signed, signature):
            return broken(seq, f"signature invalid at seq {seq}")
        prev = record_hash

    if head and head[0] != prev:
        return broken(None, "chain_head.last_record_hash does not match the last record")
    return {
        "valid": True,
        "record_count": count,
        "signatures_verified": count,
        "key_source": source,
    }


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python hws_ledger.py <ledger.json>")
        sys.exit(2)
    ok, reason = verify_file(sys.argv[1])
    print(f"{'PASS' if ok else 'FAIL'}: {reason}")
    sys.exit(0 if ok else 1)
