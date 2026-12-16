# ⬡ Holmes & Watson Supreme AI™ — Ecosystem Map and Roadmap

**Building the future, one piece at a time.**

Holmes & Watson Supreme AI™ is a proposed human-directed technological ecosystem founded on **WhiteSwan OS** and its **Eight Sovereign Planes**. Its long-term vision integrates artificial intelligence, robotics, aerospace, medicine, energy, manufacturing, environmental intelligence, education and community infrastructure through shared knowledge and constitutional governance.

This page places every major idea from the founder's master inventory (project review of December 11, 2026) on one map, and says honestly where each one stands in this repository today. The vision is bigger than the code, on purpose. The map shows the whole vision so each small piece that gets built has a known place in it.

> The Constitution survives the model.

---

## How to read this map

Every item carries one of four labels. The label describes **this repository's code and tests**, not the idea's importance.

| Label | Meaning |
|-------|---------|
| **Built** | Runnable code in this repo does what the item says, for a stated limited scope, and automated tests exercise it. Not production, and not independently validated. |
| **In development** | Some runnable code exists, but it covers only part of the idea, has no automated tests, or has known gaps. |
| **Planned** | A software idea with no code in this repo yet. It could be built with ordinary engineering. |
| **Research** | A physical, scientific, medical or long-horizon idea. It needs feasibility work, hardware, regulation or science before any code would mean much. |

**Constitutional authority.** This map follows **WOS-CONST-3.5**, the supreme authority named in `constitution/WOS-REG-1.3.json`. The text of the directive itself, including the Amendment 3.4 and 3.5 entries, is not in this repo yet; the registry is the only in-repo source for 3.5.

Where `constitution/WOS-REG-1.3.json` gives an evidence level (E0 concept, E1 simulation, E2 internal implementation and tests, E2.5 AI-executed clean reproduction, E3 independent human reproduction, E4 pilot, E5 production), it is quoted. Nothing in this repo is above E2.5, and no item here is promoted to VALIDATED on the strength of documentation alone.

Where the inventory does not say which plane an idea belongs to, the plane shown is a **proposed placement** and is marked *(proposed)*.

---

## At a glance

| Area | Built | In development | Planned | Research |
|------|:-----:|:--------------:|:-------:|:--------:|
| Governance concepts (13) | 2 | 7 | 4 | 0 |
| Intelligence layer (11) | 0 | 2 | 9 | 0 |
| Knowledge layer (9) | 0 | 2 | 7 | 0 |
| Verification layer (4) | 0 | 3 | 1 | 0 |
| Experimentation layer (1) | 0 | 1 | 0 | 0 |
| Application systems (18) | 1 | 1 | 7 | 9 |
| **Total (56)** | **3** | **16** | **28** | **9** |

**The short version:** the governance core of WhiteSwan OS (Planes III, VII and VIII) is where the real code is. A.R.T. is a working software prototype. Most of the intelligence, knowledge and application ideas are not in code yet. That matches the founder's own assessment in Part XI of the inventory.

---

## Part 1 — WhiteSwan OS: the Eight Sovereign Planes

The plane names below are the current canonical taxonomy (Amendment 3.0, `constitution/WOS-REG-1.3.json`). The "Registry status" column is what the registry file claims. The "In this repo" column is what the code here actually shows.

| Plane | Registry status | In this repo | What backs it |
|-------|-----------------|--------------|---------------|
| **I — Constitutional Intelligence** | In development | In development | A.R.T. multi-conductor decision generation (`white_swan_art.py`). No Twin Cortex code yet. |
| **II — Knowledge & Reality** | In development | In development | Research Harvester with provenance-preserving evidence capsules (`hws_research_harvester_pro.py`). No automated tests. |
| **III — Governance & Authority** | VALIDATED | In development (strongest plane) | Governance kernel v3.4: signed operator handshakes, risk tiers, sessions, delegation, geofence, MGI governance envelope (`whiteswan/whiteswan_governance_kernel_v3_4.py`), v3.5 HSM custody and measured boot (`whiteswan/kernel_v35.py`), HTTP API (`whiteswan/whiteswan_api_v35.py`). |
| **IV — Physical Systems & Infrastructure** | In development (simulation only) | In development (simulation only); hardware is Research | A.R.T. simulates rescue units in software. No hardware or physics code. |
| **V — Verification & Truth** | In development | In development | `verify_evidence.py` checks evidence packets; Decision Ledger chain verification with pinned keys. No benchmarked verification accuracy. |
| **VI — Human Factors & Stability** | In development | In development (thin) | A.R.T. bounded commander authority and confidence-driven escalation to a human. No human-reliability or cognitive-preservation code. |
| **VII — Refusal & Restraint** | VALIDATED | Built (core), in development (wider) | Typed refusals (`RefusalTier`, `RefusalReason`), Safe Arrest State with trustee-quorum release, A.R.T. Medic veto. Recusa Nexus exists only in demos. |
| **VIII — Audit & Constitutional Continuity** | VALIDATED | Built (core), in development (wider) | Decision Ledger (per-record Ed25519, every signature checked), forensic mission ledgers, Guardian Vault X audit chain with seals, optional Sigstore Rekor anchoring, evidence package `WOS-EVID-ART-001`. |

The registry marks Planes III, VII and VIII as VALIDATED. This repo's tests show working core pieces for those planes, but not independent validation, so this map does not repeat that label. See [Things to reconcile](#things-to-reconcile).

---

## Part 2 — The governance concepts

These are the founder's major governance ideas, in the inventory's order.

| Concept | Intended purpose | Plane | Status | Where in code | Tests |
|---------|------------------|-------|--------|---------------|-------|
| Evidence-Claim Binding | Claims require proportional evidence | V *(proposed)* | In development | Recusa Nexus gate G1 needs evidence (`hws_governance_demo.py`); MGI envelopes carry handshake evidence. Registry invariant 2: PARTIAL. | Demo only |
| Human Authority Primacy | AI cannot authorize itself | III | **Built** | Kernel requires a human operator's signed handshake for every governed action; A.R.T. commander bounds. | `tests/test_whiteswan_governance_kernel.py`, `test_white_swan_art.py` |
| Refusal as Success | Correct inaction counts as successful execution | VII | In development | Refusals are first-class, typed and recorded in the ledger (`_deny`, A.R.T. `REFUSE`). No metric yet that scores a correct refusal as a success. | `test_white_swan_art.py` |
| Minimum Governance Interface (MGI) | Common governance contract across systems | III | In development | `MGI` class in the v3.4 kernel issues one canonical Governance Envelope v2.0 per decision. Other parts of the repo (A.R.T., governed core, Cornerstone) do not use it yet. | `tests/test_whiteswan_governance_kernel.py`, `tests/test_rekor_anchor.py` |
| Safe Arrest State (SAS) | Restrict execution during unsafe conditions | VII | **Built** | Kernel enters SAS on boot failure, time degradation, DB errors and replay saturation; only a quorum of registered, signing trustees can lift it. | `tests/test_emergency_override_quorum.py` |
| Two-Person Integrity | Independent human authorization for critical actions | III | In development | Kernel requires two handshakes for T4 actions (`require_dual_handshake`); Cornerstone requires two distinct operators for T4. Kernel path has no automated test; the dual path does not check nonce context. | Cornerstone: `adversarial_test.py` (needs a live server, not in CI) |
| Constitutional Rollback | Controlled recovery and policy restoration | VIII | In development | A `policy_history` table with a `rollback_allowed` flag exists, but nothing writes policy changes or performs a rollback. | None |
| Multi-Kernel Consensus | Distributed governance checks | III *(proposed)* | Planned | Not in code. (A.R.T.'s five-unit consensus is agreement between decision units, not between kernels.) | — |
| Authority Degradation | Narrow permissions as uncertainty increases | III | In development | Per-operator tier caps, session expiry, refusal when the time source degrades, automatic SAS. No graded narrowing tied to an uncertainty score. | Partly via SAS tests |
| Non-Determinism Containment | Prevent unpredictable AI output from becoming unrestricted action | VII *(proposed)* | In development | T3 and T4 actions need a model context; actions are refused when model drift exceeds its threshold or the model tier is experimental. | `tests/test_whiteswan_governance_kernel.py` (model context required) |
| Trust Anchor Scrutiny | Mandatory verification of easily checkable facts | V *(proposed)* | Planned | Not in code. | — |
| Counterfactual Accountability | Consider the consequences of action and inaction | I *(proposed)* | Planned | Not in code. | — |
| Guardians of the Kernel | Govern changes to governance itself | VIII *(proposed)* | Planned | Registered emergency trustees are the only piece. No Guardian Council or Kernel Change Protocol in code. Registry invariant 23: PARTIAL. | — |

The registry also tracks 23 constitutional invariants. It lists 2 as ENFORCED, 9 as PARTIAL and 12 as SPEC_ONLY, and notes those labels still need revalidating against kernel test output (open finding F-2).

---

## Part 3 — The ecosystem layers

These follow the founder's "How all your ideas connect" picture: Intelligence, Knowledge, Verification and Experimentation sit between WhiteSwan OS and the application systems.

### Intelligence

| Item | Plane | Status | In this repo |
|------|-------|--------|--------------|
| Holmes (creative reasoning, candidate generation) | I | Planned | — |
| Watson (analytical verification, skepticism) | I | Planned | — |
| Executive Swan (cognitive resource allocation) | I | Planned | — |
| Digital Cerebellum (optimization, coordination) | I | Planned | — |
| Meta-Cognition (reasoning-quality monitoring) | I | Planned | — |
| Frozen Constitutional Governor | I / III | In development | The kernel already sits outside any model and authorizes independently of it. It is not yet wired to a cognitive engine. |
| Decision Genome (reconstructable decision records) | I / VIII | In development | Signed decision envelopes and decision replay in the kernel; Decision Ledger records. No full reasoning trace yet. |
| Offline Consolidation | I | Planned | — |
| Echo (personalized intelligence interface) | VI *(proposed)* | Planned | `chat.js` is a placeholder that echoes the message back. |
| ECHO-EMO, emotional governance, anti-manipulation, confidence calibration, workload and dependence safeguards | VI | Planned | "Pressure ≠ Authority" is registry invariant 11 (PARTIAL). A.R.T. escalates low-confidence decisions to a human. |
| OmniNeuro | I | Planned | A Research Harvester topic collects agentic-AI papers under this name. |

The Twin Cortex v0.3 architecture was frozen on July 1, 2026, to move effort from design to implementation. None of it is in this repo yet.

### Knowledge

| Item | Plane | Status | In this repo |
|------|-------|--------|--------------|
| Research Harvester | II | In development | `hws_research_harvester_pro.py`: allow-listed sources, robots.txt and rate limits, arXiv and PubMed adapters, content-hashed evidence capsules, SQLite index. No automated tests. |
| Evidence Preservation Vault | II | In development | The harvester's `EvidenceVault` keeps source text, hashes and provenance per capsule. |
| OmniRecall (long-term contextual memory) | II | Planned | — |
| OmniDocs (engineering documentation) | II | Planned | — |
| OmniAcademy (education) | II | Planned | — |
| Omni-Continuum (institutional memory) | II / VIII | Planned | — |
| Mentor Lineage (human expertise) | II | Planned | — |
| Historical Patent Intelligence | II | Planned | The inventory places this inside the Research Harvester and OmniSim; the harvester has no patent source yet. |
| Nature and biomimicry knowledge base | II | Planned | — |

The registry's evidence boundary rule applies here: Plane II owns knowledge provenance (what the system knows and where it came from); Plane VIII owns decision provenance (what the system did and who authorized it).

### Verification

| Item | Plane | Status | In this repo |
|------|-------|--------|--------------|
| Guardian Vault X (tamper-evident records) | VIII | In development | `GuardianVaultX` in the kernel: hash-chained audit streams, kernel-signed seals, witness signatures. Separate from the Decision Ledger today. |
| Independent verifier | V | In development | `verify_evidence.py` verifies packets offline, but falls back to the public key inside the packet when none is given. Decision Ledger verification supports pinned keys. |
| Recusa Nexus (six-gate refusal gateway) | VII / V | In development | Two demo versions: `hws_governance_demo.py` and `cornerstone_server.py`. Not part of the kernel. |
| TruthSeek (investigative evidence auditing) | V | Planned | Appears only in social posts (`posts.json`). |

### Experimentation

| Item | Plane | Status | In this repo |
|------|-------|--------|--------------|
| OmniSim (shared simulation environment) | IV | In development (one scenario) | A.R.T. tornado and RescueChain scenarios are the only simulations in this repo. No fluid, structural, thermal or robotics simulation. The harvester collects sim-to-real research under "OmniSim-Isaac". |

---

## Part 4 — Application systems

These are the interconnected systems that would run on WhiteSwan OS. Connections are intended integration, not operational infrastructure.

| System | Status | In this repo |
|--------|--------|--------------|
| **White Swan A.R.T.** (Autonomous Rescue Team) | **Built** (software prototype) | Five-unit consensus with Medic veto, bounded commander, sealed ledgers, two scenarios, 36 tests in CI, evidence package `WOS-EVID-ART-001`. Registry E2.5 for the tornado scenario. Rescue hardware: Research. |
| AI insurability (governed execution, Loss Surface Model) | Planned | The governance core is the technical basis for this thesis; no Loss Surface Model code. "We don't insure AI. We make AI insurable." is a thesis to prove with evidence. |
| Governed execution path | In development | `hws-governed-core/`: gateway, identity stub, its own small kernel and ledger, three tests. Not yet on the main kernel. |
| Agent Gateway (governed AI agent tool calls) | In development | `hws_gateway.py`: policy (allow, hold for signed approvals, refuse), Safe Arrest from the kernel `Governor`, every step in the Decision Ledger; adapters for OpenAI, Anthropic and MCP tool calls; tested in CI ([guide](AGENT_GATEWAY.md)). |
| OmniLogistics | Planned | — |
| OmniFinance | Planned | — |
| Earth-2 Nexus (planetary digital twin) | Planned | — |
| WhiteNet social ecosystem | Planned | — |
| OmniBeyond (gaming, virtual worlds) | Planned | — |
| AI-assisted community and civic infrastructure | Planned | Long-term vision. |
| OmniBots | Research | Harvester topic "OmniBots / Safety-Standards". |
| Omni-Scout aero-sub hybrid | Research | Harvester topic "Aero-Policy". |
| A.R.T. rescue hardware and mountain rescue vehicle | Research | — |
| Four-arm construction printer | Research | — |
| OmniEnergy and advanced propulsion | Research | — |
| Geometry as an engineering foundation | Research | — |
| OmniMedic and OmniBio | Research | Harvester topic "OmniBio / OmniMedic". Sensing is not diagnosing. Monitoring is not profiling. |
| Medical augmentation (OmniRegen, OmniCortex Interface, prosthetics, exosuits) | Research | — |
| WhiteSwan consumer electronics | Research | — |

OmniAcademy appears under Knowledge above, so it is counted once.

The web front end (`app/` Flask page and the Next.js files at the repo root) is the public face of the ecosystem, not an ecosystem system itself. It is early.

---

## Part 5 — Roadmap

Small pieces of a much bigger project, in an order where each one strengthens the governance core that everything else depends on.

### Now (in development, finish and harden)

1. **Governance kernel** — test the T4 two-person path and bind its nonce context; decide whether emergency override needs at least two trustees.
2. **Decision Ledger** — consolidate the ledger implementations onto one primitive (see [RESTRUCTURE_PROPOSAL.md](RESTRUCTURE_PROPOSAL.md)).
3. **Independent verifier** — stop trusting the key embedded in a packet by default; verify against a separately obtained key.
4. **Research Harvester** — add offline tests for the parts that need no network (URL rules, deduplication, capsules).
5. **Governed execution path** — move `hws-governed-core` onto the main kernel's tiers and ledger.

### Next (planned, smallest useful versions)

1. **Recusa Nexus in the kernel** — one six-gate refusal gateway, tested, used by the MGI.
2. **Constitutional Rollback** — record policy changes and allow a signed, logged rollback.
3. **Trust Anchor Scrutiny** — a check that refuses actions whose easily verified facts were not verified.
4. **Guardians of the Kernel** — a signed, quorum-approved change record for governance policy.
5. **Evidence packages for the kernel** — the same reproducibility package A.R.T. has, for kernel decisions.

### Later (planned, after the core is solid)

Multi-Kernel Consensus, Counterfactual Accountability, Twin Cortex (Holmes and Watson first), Echo, OmniRecall, TruthSeek evidence auditing, the Loss Surface Model, and OmniSim beyond rescue scenarios.

### Research (outside this codebase until feasibility is shown)

OmniBots, Omni-Scout, rescue hardware, the construction printer, OmniEnergy, geometry and biomimicry engineering, OmniMedic, OmniBio and medical augmentation, and consumer electronics. Their code, when it comes, will be simulations and governance integrations first.

---

## Things to reconcile

These are differences found while building this map. None is changed by this document, except that the constitution version is now settled as WOS-CONST-3.5.

1. **Constitution text.** This map cites **WOS-CONST-3.5**, as the registry does. The directive text is not in this repo, and no copy of the Amendment 3.4 or 3.5 entries was found; the master inventory still names WOS-CONST-3.2. Adding the 3.5 directive (with its amendment log) under `constitution/` would let readers check every rule the registry cites.
2. **VALIDATED planes.** The registry lists Planes III, VII and VIII as VALIDATED; the inventory's own rule is not to promote anything to VALIDATED on documentation alone.
3. **Files the registry cites that are not in this repo:** `art_command.py`, `rescuechain.py`, `independent_verify.py`, `transition_conductor.py`, `omni_scout_decision_ledger.json` and `stress_report.json`. The Plane IV promotion and part of the E2.5 claim rest on them.
4. **Public claims.** `posts.json` and `data/posts.json` include lines such as "Live system. Bots on the ground, logic in the cloud, revenue in motion", and `manifest.json` calls the app "the most advanced AI assistant ever built". Registry open finding F-6 already flags public positioning as the highest-priority documentation debt.

---

⬡ **Holmes & Watson Supreme AI™**
One ecosystem. One constitution. Collective advancement.

*Map date: December 11, 2026 (constitution version set December 13, 2026). Statuses reflect the code and tests on `main` at that date.*
