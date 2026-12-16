# WhiteSwan benchmarks

Repeatable timing for the WhiteSwan v3.5 kernel's decision path and the Decision
Ledger. The suite measures what exists in the code today and changes no kernel
behaviour.

## How to run it

From the repository root, with the requirements installed (`make install`):

```
make bench          # full run, compared with benchmarks/results/baseline.json
make bench-quick    # fast smoke run, under a minute
python -m benchmarks --only kernel.authorize      # one group of cases
python -m benchmarks --compare path/to/older.json # compare with any earlier run
```

Each run prints a table and writes `benchmarks/results/latest.json` with the
numbers, the settings and the machine: CPU, Python, the git commit and whether
the tree had uncommitted changes, and the kernel's crypto backend.

The suite refuses to run when PyNaCl is missing, because the kernel then falls
back to a simulated HMAC signer and the numbers would not reflect Ed25519.
`--allow-sim-crypto` overrides that for a harness check only.

`tests/test_benchmarks_smoke.py` runs every light case twice in the normal test
suite, so a case that starts measuring an error path fails CI.

## How a case is timed

- Every round starts from fresh state in a new temp folder: a new kernel with a
  file-backed SQLite database and a new kernel key, or a new ledger file with a
  new Ed25519 key.
- Work a case needs but isn't measuring, such as issuing the handshake an
  authorization consumes, happens outside the timer.
- Each round runs warm-up operations that are thrown away, then the timed
  operations, each timed alone with `time.perf_counter_ns`.
- The full profile runs 10 rounds of 200 operations (10 warm-up). Heavy cases,
  which pass over a whole prefilled store, run 10 rounds of 10. Authorization
  cases stop at 50 decisions a round, because each decision makes the next one
  slower (see below).
- The first timed result of each case is checked (an authorization must come
  back ALLOW, a verification must pass), so a case can't quietly time a refusal.
- The report gives the median and p95 per operation, operations per second
  from the median, and the spread between round medians. A spread above about
  10% means the machine was noisy or the case drifts within a round; rerun
  before trusting a small change.

## The cases

| Case | What it measures |
| --- | --- |
| `kernel.issue.t1` | `Governor.issue()` for a T1 (sensing) handshake: session and rate checks, operator and kernel signatures, stored capsules |
| `kernel.issue.t3` | The same for T3 (diagnostic inference), which adds the model-context checks |
| `kernel.authorize.t1` | `MGI.authorize()` for T1: find and verify the handshake, consume the nonce, read governance health, sign and store the ALLOW envelope |
| `kernel.authorize.t3` | The same for T3 with a model context |
| `kernel.authorize.t4_dual` | T4 (kinetic lethal), which needs handshakes from two operators |
| `kernel.authorize.deny_no_handshake` | The refusal path: a T1 request with no handshake |
| `kernel.authorize.t1.vault_1000`, `..._10000` | T1 authorization when the in-memory audit vault already holds 1,000 or 10,000 entries |
| `kernel35.check_invariants` | `WhiteSwanKernel35.check_invariants()`, including boot re-attestation |
| `ledger.record` | `DecisionLedger.record()`: hash, Ed25519-sign and commit one decision to SQLite |
| `ledger.verify_chain.1000` | A full verification pass over 1,000 records (links, hashes, every signature, stored head) |
| `ledger.verify_chain.1000.pinned` | The same against a pinned key |
| `ledger.export_proof` | Exporting the proof for one decision out of 1,000 |

## Things the setup works around

- The Governor allows 120 handshakes per operator key per minute. The cases
  spread issuing over a pool of operators, 100 handshakes each, so the rate
  limit never fires during timing.
- The Governor enters Safe Arrest once 95% of its 50,000-nonce replay window is
  used. Fresh state per round keeps every case far below that.
- The vault cases prefill the audit vault with small filler entries through
  `GuardianVaultX.log()`. Real entries carry similar-sized details, so the cost
  of walking the chain is comparable.

## What the numbers depend on

- The machine. Compare runs from the same machine; the comparison prints a
  note when the baseline came from a different CPU.
- Disk. The kernel and ledger commit to SQLite on every call, so a slow or
  shared disk shows up directly in `issue`, `authorize` and `record`.
- Python and library versions, which the results file records.

## First results

Run on 2026-12-15 with the full profile, kernel and ledger code as on
main at 984951b (this branch adds only the benchmark files). Machine: a shared
cloud VM, Intel(R) Xeon(R) Processor @ 2.10GHz, 4 cores, Linux 6.18.44-fc-v1782, Python 3.13.18,
PyNaCl 1.6.2, cryptography 50.0.1. The raw numbers are in
`benchmarks/results/baseline.json`.

| Case | Median | p95 | Ops/s |
| --- | --- | --- | --- |
| `kernel.issue.t1` | 1.25 ms | 1.92 ms | 802 |
| `kernel.issue.t3` | 1.18 ms | 1.87 ms | 848 |
| `kernel.authorize.t1` | 3.24 ms | 5.86 ms | 308 |
| `kernel.authorize.t3` | 2.97 ms | 4.98 ms | 337 |
| `kernel.authorize.t4_dual` | 5.74 ms | 9.73 ms | 174 |
| `kernel.authorize.deny_no_handshake` | 1.51 ms | 2.22 ms | 663 |
| `kernel.authorize.t1.vault_1000` | 22.32 ms | 37.94 ms | 45 |
| `kernel.authorize.t1.vault_10000` | 178.64 ms | 272.11 ms | 6 |
| `kernel35.check_invariants` | 376 µs | 565 µs | 2,658 |
| `ledger.record` | 348 µs | 555 µs | 2,870 |
| `ledger.verify_chain.1000` | 144.10 ms | 225.68 ms | 7 |
| `ledger.verify_chain.1000.pinned` | 147.20 ms | 213.16 ms | 7 |
| `ledger.export_proof` | 210 µs | 313 µs | 4,764 |

### What stands out

- **Each decision gets slower as the audit history grows.** In this baseline,
  `MGI.authorize()` called `governance_health()`, which ran
  `GuardianVaultX.verify_chain()` twice, and `export_attestation_bundle()`,
  which ran it once more (twice more for T4). Each pass re-hashes every entry
  in the in-memory audit vault, so an authorization cost about 3 ms on a fresh
  kernel, about 22 ms with 1,000 entries and about 180 ms with 10,000. Each
  issue and authorize adds about two entries, so a kernel slows down steadily
  over its life until it restarts. Since Dec 16 a decision runs one full pass
  instead (see "Audit chain checks per decision" below); the cost still grows
  with history, but about three times more slowly.
- **T4 costs about twice T1**, as expected from verifying two handshakes.
- **The refusal path is cheaper than an ALLOW** (about 1.5 ms) because it
  verifies no handshake, but it still reads governance health, so it slows with
  history too.
- **Decision Ledger writes run at about 2,000 to 3,000 a second** on one writer.
  A full verification of 1,000 records takes about 150 ms, or about 150 µs a
  record, and pinning the key costs about the same.

### How far to trust these numbers

Two back-to-back full runs on the same VM differed by up to 40% on some cases,
and the round spread is 20% to 60%. The VM shares its CPU and disk, and every
kernel and ledger call commits to SQLite. On this machine, read the numbers as
the right order of magnitude and only trust changes bigger than about 50%,
like the history-growth effect above. For finer comparisons, run `make bench`
twice on a quiet dedicated machine, commit its results as the baseline, and
compare against that.

## Audit chain checks per decision

Every `MGI.authorize()` decision, ALLOW or DENY, now walks the audit chain
exactly once. `governance_health()` runs one pass and reports it in both `ok`
and `audit.chain_ok`. On the ALLOW path that health read runs right after the
handshakes are verified and logged, and every evidence bundle reports the same
result, so the one pass covers every entry the old per-bundle passes checked.
An edit to any stored vault entry still shows up as `chain_ok: false` in the
next decision. `tests/test_audit_chain_checks.py` pins the pass count and the
tamper case.

Before and after on one machine (Dec 16, simulated HMAC signer on both runs,
since the chain walk is SHA-256 only; noisy shared VM, medians):

| Case | Before | After | Change |
| --- | --- | --- | --- |
| `kernel.authorize.t1` | 2.03 ms | 1.41 ms | -30% |
| `kernel.authorize.t4_dual` | 3.46 ms | 1.67 ms | -52% |
| `kernel.authorize.deny_no_handshake` | 883 µs | 637 µs | -28% |
| `kernel.authorize.t1.vault_1000` | 14.75 ms | 5.63 ms | -62% |
| `kernel.authorize.t1.vault_10000` | 124.88 ms | 41.59 ms | -67% |

`benchmarks/results/baseline.json` is still the Dec 15 Ed25519 run, so
`make bench` against it mixes this change with machine and signer differences.

