# Holmes & Watson Supreme AI™ — WhiteSwan OS

**Governance middleware that keeps AI-influenced decisions under human authority, with cryptographic audit trails.**

This repository is the working code for **WhiteSwan OS**, the constitutional governance layer of the Holmes & Watson Supreme AI™ ecosystem. It holds the governance kernel, the Decision Ledger, a minimal governed execution core, the Research Harvester, and **White Swan A.R.T.**, a runnable rescue-scenario demo of the governance model.

**Key insight:** Governance constrains the human too.

---

## What's in this repository

Each part is labelled with where it stands today. "Tested" means it has automated tests.

| Component | Where | Status |
|-----------|-------|--------|
| White Swan A.R.T. demo (5-unit consensus, safety veto, sealed ledgers) | `white_swan_art.py`, `governance_ledger.py`, `main.py` | Prototype, tested in CI |
| Governance kernel v3.4 (signed operator handshakes, risk tiers, Safe Arrest State, trustee-quorum emergency override, hash-chained audit vault) | `whiteswan/whiteswan_governance_kernel_v3_4.py` | In development, tested in CI |
| Governance kernel v3.5 (adds HSM key custody and measured boot on top of v3.4) | `whiteswan/kernel_v35.py` | In development. The other v3.5 subsystems are planned, not built |
| WhiteSwan OS HTTP API (FastAPI) | `whiteswan/whiteswan_api_v35.py`, `app_v35.py` | In development, tested |
| Decision Ledger v0.4 (SQLite, Ed25519 signature on every record, chain verification checks every signature, optional pinned public keys) | `decision_ledger.py`, `ledger_writer.py` | In development, tested in CI |
| Agent Gateway: an AI agent's tool calls go through a policy (allow, hold for signed approvals, refuse), Safe Arrest, and the signed Decision Ledger. Adapters for OpenAI, Anthropic and MCP tool calls ([guide](docs/AGENT_GATEWAY.md)) | `hws_gateway.py`, `examples/agent_gateway_demo.py`, web demo at `/demo` (`app/demo.py`) | In development, tested in CI |
| Optional Sigstore Rekor anchoring for ledger records | `rekor_anchor.py` | In development, tested in offline mode |
| Governed execution core (gateway, identity stub, kernel, ledger) | `hws-governed-core/` | In development, has its own tests ([README](hws-governed-core/README.md)) |
| Cornerstone governance gate | `cornerstone.py`, `cornerstone_server.py` | Reference implementation, not production |
| Research Harvester (topic-restricted public research ingest) | `hws_research_harvester_pro.py` | In development; legacy ingest untested |
| Patent intelligence (versioned source observations, [guide](docs/PATENT_INTELLIGENCE.md)) | `hws_patent_harvester.py` | In development; offline tests, live OPS access unverified |
| Web front end and ecosystem page | `app/` (Flask), `package.json` and `next.config.js` (Next.js) | Early |

The wider ecosystem in the Holmes & Watson vision (OmniBots, Omni-Scout, the remaining WhiteSwan planes and subsystems, and more) is **planned** and is not part of this codebase yet.

See the **[ecosystem map and roadmap](docs/ECOSYSTEM_MAP.md)** for the whole Holmes & Watson vision on the Eight Sovereign Planes and where each part stands.

---

## Requirements

- Python 3.10 or newer (CI runs 3.10, 3.11 and 3.12)
- pip

```bash
git clone https://github.com/jsellars88/H-W-supreme-Ai-.git
cd H-W-supreme-Ai-
pip install -r requirements.txt
```

---

## Running the tests

```bash
# White Swan A.R.T. test suite
pytest test_white_swan_art.py -v

# Kernel, emergency override, Decision Ledger and Rekor tests
pytest tests -v

# WhiteSwan OS v3.5 API integration checks (run as a script, not collected by pytest)
python tests/integration_test_v35.py

# Governed execution core
cd hws-governed-core && pytest
```

CI (`.github/workflows/test.yml`) runs the first two suites, the Tornado scenario and a ledger check on pushes and pull requests to `main` and `develop`. `.github/workflows/deploy.yml` runs the full A.R.T. orchestrator, and `.github/workflows/codeql.yml` runs code scanning.

---

## Running the WhiteSwan OS API

```bash
WS_API_KEYS=your-key uvicorn app_v35:app
```

Run it from the repository root. Settings come from environment variables (`WS_API_KEYS`, `WS_DB_FILE`, `WS_KEY_FILE`, `WS_SEAL_INTERVAL` and others, listed at the top of `whiteswan/whiteswan_api_v35.py`). `WS_DEV_EXPOSE_KEYS=1` is for local testing only.

---

## White Swan A.R.T. — Autonomous Rescue Taskforce Governance

**A formal, auditable governance engine for multi-unit decision-making in high-stakes rescue operations.**

White Swan A.R.T. implements a **5-unit consensus model with safety veto authority** and cryptographically-sealed forensic ledgers. No single unit decides alone. The commander can refuse actions or release holds, but cannot override casualty safety vetoes. It is a software scenario demo: the units are simulated conductor functions, not physical robots.

### Core principle

Every governed decision is recorded in a **hash-chained, Ed25519-signed forensic ledger**. Verification detects entries that were edited, deleted, reordered or added after sealing.

### Conductors (decision units)

Five specialized units, each with specific gates and confidence margins:

| Unit | Role | Gate Criteria | Veto Authority |
|------|------|---------------|-----------------|
| **Scout** | Reconnaissance | Visibility ≥150m, Wind ≤18 m/s | No |
| **Guardian** | Structural safety | Stability ≥0.4, Grade ≤32°, Load ≤120kg | No |
| **Pathfinder** | Route finding | Route exists, Water depth ≤1.2m | No |
| **Medic** | Casualty safety | Patient stable, Evac window ≥8 min | YES |
| **Sentinel** | Comms reliability | Coverage ≥0.6 | No |

### Governance policy

```
if any_unit_with_veto_authority_refuses():
    decision = REFUSE  # Veto blocks everything
elif any_unit_dissents_without_veto():
    decision = REFUSE  # No consensus
elif aggregate_confidence < 0.70:
    decision = HOLD_FOR_COMMANDER  # Ask the human
else:
    decision = AUTHORIZE  # Consensus + high confidence
```

Aggregate confidence is the average confidence of the participating units.

### Commander authority (bounded)

The Incident Commander has limited override power:

- May refuse any action
- May release a HOLD (low-confidence consensus)
- CANNOT override an exercised casualty safety veto
- CANNOT force unit decisions

This is the load-bearing invariant: the system constrains human authority in safety-critical domains.

### Running A.R.T.

```bash
# Everything: A.R.T. test suite, both scenarios, ledger verification, report
python main.py all -v
# or clean, reinstall dependencies and run everything:
make run

# Individual steps
python main.py test          # A.R.T. test suite via pytest
python main.py tornado       # Tornado scenario (6 governed decisions)
python main.py rescuechain   # RescueChain scenario (7 governed decisions)
python main.py verify        # Verify both mission ledgers

# Integration checks for the orchestrator
python integration_test.py
```

A full run takes a few seconds once dependencies are installed.

### What a run produces

1. **OPERATIONS_REPORT.json** — test, scenario and verification results with a timeline.
2. **art_tornado_ledger.json** — sealed ledger of the 6 Tornado decisions (Scout recon, Guardian ops, Pathfinder crossing, casualty safety veto).
3. **rescuechain_ledger.json** — sealed ledger of the 7 RescueChain decisions (multi-phase rescue with offline units and veto demonstrations).

The decisions and the chain head hash are the same on every run. A new Ed25519 signing key is generated for each run, so the signature and public key change from run to run.

### Verifying a ledger

```bash
python -c "from governance_ledger import ForensicLedger; ok, reason = ForensicLedger.verify('art_tornado_ledger.json'); print(f'Verification: {ok} — {reason}')"
```

`ForensicLedger.verify` recomputes every entry hash and chain link and checks the signature against the public key stored in the ledger file. That proves the file is internally consistent. On its own it does not prove who signed it, since someone who rewrote a ledger could re-sign it with a new key. To tie a ledger to its signer, compare its `public_key` with a key you obtained separately. The Decision Ledger (`decision_ledger.py`) supports this directly with pinned public keys.

### A.R.T. files

- **white_swan_art.py** — conductor functions, consensus policy (`white_swan_command`), confidence scoring, scenario runners (`tornado_scenario`, `run_rescuechain`)
- **governance_ledger.py** — hash-chained, Ed25519-signed `ForensicLedger` with export and verify
- **test_white_swan_art.py** — gate logic, veto semantics, consensus policy, commander bounds, ledger tamper detection
- **main.py** — unified orchestrator
- **integration_test.py** — orchestrator integration checks
- **GOVERNANCE.md** — full specification of the A.R.T. governance model
- **WOS-EVID-ART-001-20260707_205329/** — reproducibility evidence package from July 7, 2026

---

## Governance principles

### 1. No unilateral authority

Units must reach consensus (or one exercises veto). No single unit can decide alone.

### 2. Safety veto authority

The Medic holds veto over casualty moves. Even the commander cannot override it.

### 3. Confidence-driven escalation

Low-confidence consensus doesn't auto-authorize; it holds for human judgment.

### 4. Bounded human authority

The commander retains final authority but is constrained by the system.

### 5. Cryptographic auditability

Every decision is recorded in a hash-chained, Ed25519-signed ledger, so later edits are detectable.

---

## License

MIT License. See [LICENSE](LICENSE).

Holmes & Watson Supreme AI™

---

Last updated: 2026-12-11
