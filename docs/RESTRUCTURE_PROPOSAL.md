# Proposal: a source tree that follows the ecosystem

**Status: proposal only. Nothing in this document has been carried out.** Each step below is meant to land as its own small pull request, with the full test suite green before and after, and only once the founder approves it.

Companion to [ECOSYSTEM_MAP.md](ECOSYSTEM_MAP.md).

---

## Why restructure

Today almost everything sits at the repository root: 21 Python files, web front-end files, generated ledgers, evidence packages and summary documents side by side. A reader cannot see from the layout that WhiteSwan OS is the constitutional foundation and that A.R.T. and the Research Harvester are systems built on it.

The code also repeats itself in ways that weaken the evidence story:

| Duplicated piece | Copies today |
|------------------|--------------|
| Decision ledgers | 5: `decision_ledger.py` (per-record Ed25519, the strongest), `governance_ledger.py` (A.R.T. mission ledgers, chain-head signature), `hws-governed-core/src/ledger/ledger.py` (hash chain, no signatures), `cornerstone.py` `DecisionLedger`, `hws_governance_demo.py` `ForensicDecisionLedger`. Plus the kernel's own `GuardianVaultX` audit chain. |
| Governance kernels | 4: the v3.4 `Governor` (canonical per the registry), `cornerstone.py`, `hws-governed-core/src/governance/kernel.py`, `adversarial_standalone.py`. |
| Risk tier names | 3 different sets: `T0_KERNEL…T4_IRREVERSIBLE` (kernel), `T0_SENSE…T4_IRREVERSIBLE` (governed core), `T2_SENSITIVE`/`T3_HIGH` (Cornerstone). |
| Recusa Nexus | 2 demo versions (`hws_governance_demo.py`, `cornerstone_server.py`). |
| Signing back ends | PyNaCl, `cryptography`, and a silent HMAC fallback in the v3.4 kernel that switches on when PyNaCl is missing. |

Two packaging problems also show up:

- The `whiteswan` package imports the root module `kernel_v34` (`whiteswan/kernel_v35.py`, `whiteswan/whiteswan_api_v35.py`). `pyproject.toml` only packages `whiteswan*`, so an installed `whiteswan-os` cannot import its own v3.5 kernel or API. This was confirmed by importing a copy of the package away from the repo root: v3.4 imports, v3.5 fails with `No module named 'kernel_v34'`.
- `pyproject.toml` points its Documentation link at `/docs`, which did not exist before this proposal's pull request.

---

## Target layout

Two top-level Python packages mirror the ecosystem's two levels: the constitutional foundation and the systems built on it. Sub-packages inside `whiteswan/` follow the Eight Sovereign Planes where there is real code for a plane.

```
whiteswan/                     WhiteSwan OS — the constitutional foundation
  crypto.py                    one Ed25519 signing and canonical-JSON module
  constitution/                registry loader; WOS-REG JSON moves here as package data
  kernel/                      Plane III  Governance & Authority
    tiers.py                   one ActionTier / ActionScope set for the whole repo
    identity.py                operators, sessions, delegation, geofence
    governor.py                the v3.4 Governor
    mgi.py                     Minimum Governance Interface, Governance Envelope v2
    hsm.py, attestation.py     v3.5 HSM custody and measured boot
  refusal/                     Plane VII  Refusal & Restraint
    reasons.py                 RefusalTier, RefusalReason
    sas.py                     Safe Arrest State and trustee-quorum override
    recusa.py                  Recusa Nexus six-gate gateway (once built into the kernel)
  verification/                Plane V  Verification & Truth
    evidence.py                today's verify_evidence.py
  audit/                       Plane VIII  Audit & Constitutional Continuity
    ledger.py                  the one decision-ledger primitive (today's decision_ledger.py)
    writer.py                  single-writer queue (today's ledger_writer.py)
    forensic.py                sealed mission-ledger export format (today's governance_ledger.py)
    vault.py                   Guardian Vault X
    rekor.py                   optional Sigstore Rekor anchoring
    evidence_package.py        today's generate_evidence_package.py
  api/                         HTTP API (today's whiteswan_api_v35.py)

hws/                           Holmes & Watson systems built on WhiteSwan OS
  art/                         White Swan A.R.T. (Plane I decision generation, Plane IV simulation)
  research_harvester/          Plane II  Knowledge & Reality
  governed_core/               today's hws-governed-core, once it uses whiteswan/

site/                          web front end: Flask page, Next.js files, posts, manifest
evidence/                      WOS-EVID packages and sample ledgers kept as data
archive/                       historical branches kept runnable but out of the way
docs/                          map, this proposal, history of earlier summaries
tests/                         one test tree, grouped by package
```

The name `hws` for the systems package is a suggestion; the founder may prefer another.

**No empty packages.** A plane or system gets a folder only when its first tested code lands. Plane VI (Human Factors & Stability) and the Twin Cortex, for example, have no folder until there is code for them.

---

## How to consolidate the ledgers

The registry rules that two ledger families exist and must never be conflated in claims: the **enterprise** Decision Ledger (per-record signatures) and the **forensic demo** mission ledger (chain-head signature). The plan keeps both formats, but on one shared core:

1. `whiteswan/audit/ledger.py` (today's `decision_ledger.py`) is the one primitive for recording decisions. It already checks every record's signature and supports pinned keys.
2. `whiteswan/audit/forensic.py` (today's `governance_ledger.py`) keeps writing the sealed mission-ledger files A.R.T. and CI use, but takes its hashing, canonical JSON and signing from `whiteswan/crypto.py`, and gains the same pinned-key verification. Today it trusts the public key stored in the file.
3. `hws-governed-core`'s unsigned ledger is replaced by the primitive in step 1.
4. The Cornerstone and demo ledgers move to `archive/` with the rest of those historical branches. The registry already names Cornerstone variants as historical branches.
5. `GuardianVaultX` stays a separate audit stream (it logs kernel events, not decisions) but moves to `whiteswan/audit/vault.py` and shares the chain helper.

---

## The moves, in order

Each step keeps every old import path working through a thin re-export file at the old location, so scripts, CI and the evidence package keep running. The re-export files are removed together in the last step.

| # | Step | Size | Depends on |
|---|------|------|------------|
| 1 | **Make `whiteswan` self-contained.** Change `whiteswan/kernel_v35.py` and `whiteswan/whiteswan_api_v35.py` to import the kernel from inside the package. Keep root `kernel_v34.py` as a re-export. Add a test that imports the package from outside the repo root. | 2 lines plus a test | — |
| 2 | **One crypto module.** Add `whiteswan/crypto.py` (Ed25519 and canonical JSON). Make the kernel refuse to start on the HMAC fallback unless a clearly named development flag is set. This changes behaviour, so it needs the founder's decision. | Small | 1 |
| 3 | **One tier set.** Move `ActionTier`, `ActionScope` and the scope-to-tier map into `whiteswan/kernel/tiers.py`; the governed core and any new code import them from there. | Small | 1 |
| 4 | **Split the 2,000-line kernel file** into `whiteswan/kernel/`, `whiteswan/refusal/` and `whiteswan/audit/vault.py`. Pure moves, no logic changes; `whiteswan/whiteswan_governance_kernel_v3_4.py` becomes a re-export. | Medium, mechanical | 3 |
| 5 | **Decision Ledger into `whiteswan/audit/`**: `decision_ledger.py`, `ledger_writer.py`, `rekor_anchor.py`, with root re-exports. | Small | 2 |
| 6 | **Forensic ledger into `whiteswan/audit/forensic.py`** on the shared crypto module, with pinned-key verification. Root `governance_ledger.py` stays as a re-export because CI, `main.py`, the evidence package and the README one-liner import it. | Small | 2, 5 |
| 7 | **Verifier into `whiteswan/verification/`.** Fix the missing `verify` name that `stress_test.py` imports, and require a separately supplied key by default. | Small | 2 |
| 8 | **A.R.T. into `hws/art/`**: `white_swan_art.py`, `config.py`, scenario runners. Do this after the open `make verify` work merges, since it touches `main.py`. | Small | 6 |
| 9 | **Research Harvester into `hws/research_harvester/`**, with offline tests for URL rules, deduplication and capsules. | Small | — |
| 10 | **Governed core onto WhiteSwan.** `hws-governed-core` uses `whiteswan/kernel/tiers.py` and the audit ledger, then moves to `hws/governed_core/`. | Medium | 3, 5 |
| 11 | **Archive historical branches**: `cornerstone.py`, `cornerstone_server.py`, `hws_governance_demo.py`, `adversarial_standalone.py`, `adversarial_test.py` into `archive/`, still runnable. Recusa Nexus logic is first lifted into `whiteswan/refusal/recusa.py` with tests. | Medium | 4 |
| 12 | **Web front end into `site/`.** `render.yaml` needs its paths updated, and Netlify's base directory setting, which lives outside the repo, needs changing at the same time. An earlier attempt at this move exists on the stale branch `codex/restructure-repository-into-python-package`. | Small | — |
| 13 | **Evidence and generated files.** `WOS-EVID-ART-001-*` and `demo_ledger_tampered.json` into `evidence/`; generated ledgers and `OPERATIONS_REPORT.json` written to an output folder and ignored by git. Needs matching changes in `main.py`, the Makefile and CI. | Small | 8 |
| 14 | **Older summary documents into `docs/history/`**: `COMPLETION_SUMMARY.md`, `INTEGRATION_FIX_SUMMARY.md`, `RELEASE_NOTES.md`, `FORENSIC_LEDGER_README.md`. | Small | — |
| 15 | **Remove the re-export files** after one tagged release that announces the new import paths. | Small | all |

Steps 1, 9 and 14 do not depend on anything else and can go first. Step 1 is the recommended first move: it is tiny and fixes a real packaging bug.

---

## Where future systems live

| Kind of addition | Where it goes |
|------------------|---------------|
| A new governance capability (Multi-Kernel Consensus, Constitutional Rollback, Guardians of the Kernel, Authority Degradation scoring) | The plane's folder in `whiteswan/`, e.g. `whiteswan/kernel/consensus.py`, `whiteswan/audit/rollback.py`. |
| A verification capability (Trust Anchor Scrutiny, Evidence-Claim Binding checks, TruthSeek auditing core) | `whiteswan/verification/`. |
| A human-factors capability (human reliability tracking, pressure ≠ authority, dependence safeguards) | A new `whiteswan/human_factors/` for Plane VI, created with its first tested module. |
| An intelligence engine (Twin Cortex: Holmes, Watson, Executive Swan) | `hws/twin_cortex/`, calling WhiteSwan only through the MGI, so the governor stays independent of the model. |
| A knowledge system (OmniRecall, OmniDocs, Historical Patent Intelligence) | `hws/<system>/`, writing knowledge provenance through the Research Harvester's capsule format (Plane II). |
| A simulation (OmniSim scenarios, Earth-2 Nexus models) | `hws/omnisim/<scenario>/`, recording outcomes to the audit ledger the way A.R.T. does. |
| Physical and scientific research (OmniBots, Omni-Scout, OmniEnergy, OmniMedic, construction printer) | `docs/research/<topic>.md` until there is a simulation or governance integration to write. |

---

## Not in this proposal

- No file moves, renames or code changes. Those wait for the founder's go-ahead, one step at a time.
- No changes to the Makefile, `QUICKSTART.md`, `QUICK_REFERENCE.md` or `main.py`, which are being updated separately.
- The constitution version is settled as WOS-CONST-3.5 (the registry's supreme authority). Putting the directive text under `constitution/` is not part of this proposal.
