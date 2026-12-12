# WhiteSwan Forensic AI Decision Ledger

There is one Decision Ledger in this repository: `hws_ledger.py`. Every part of
the system that records a decision writes through it.

| Caller | What it uses |
|---|---|
| `governance_ledger.py` (`ForensicLedger`, used by A.R.T. missions and `main.py`) | in-memory ledger, exported to JSON |
| `decision_ledger.py` + `ledger_writer.py` (v0.5 API, single writer, Rekor anchoring) | SQLite tables `decision_ledger_*` |
| `cornerstone.py` (gate server) | SQLite tables `cornerstone_ledger_*` |
| `cornerstone_server.py` | in-memory ledger |
| `hws_governance_demo.py` | SQLite tables `demo_ledger_*` |
| `hws-governed-core/src/ledger/ledger.py` | SQLite tables `core_ledger_*` |
| `verify_evidence.py` | checks proofs offline |

## Signing invariant (format `hws-ledger/1`)

```
genesis    = sha256(canonical_json({"domain": domain}))   # 64 zeros when there is no domain
entry_hash = sha256(canonical_json({"index": i, "prev_hash": prev, "payload": payload}))
signature  = ed25519_sign(b"hws-ledger/1|" + entry_hash)
key_id     = sha256(raw_public_key)[:16]
```

- Every record is signed, and verification checks every signature.
- Each record names its `key_id`; public keys live in the ledger's key registry.
  Pass `trusted_pubkeys={key_id: pubkey_hex}` to pin the keys you trust, so a
  ledger rewritten with a different key fails.
- A JSON export also carries a header signature over
  `{format, domain, genesis, chain_head, entry_count}`, so truncation and a
  downgrade to the old format are caught.
- The entry hash is the same as the old `ForensicLedger` one, so the chain head
  for the same decisions is unchanged and does not depend on the key.

## Older files

- JSON ledgers written by the old `ForensicLedger` (only the chain head signed)
  still verify with `verify_file()`, reported as legacy format.
- Databases written by `decision_ledger.py` v0.4 verify with
  `verify_legacy_v04_db()`. `DecisionLedger` refuses to append to them.

## Quick checks

```bash
python hws_ledger.py art_tornado_ledger.json   # verify a JSON ledger
pytest tests/test_hws_ledger.py tests/test_decision_ledger.py
python stress_test.py --threads 10 --writes 200
```
