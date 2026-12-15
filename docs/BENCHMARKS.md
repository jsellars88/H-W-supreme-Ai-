# WhiteSwan benchmarks

Repeatable timing for the WhiteSwan v3.5 kernel's decision path and the Decision
Ledger. The suite measures what exists in the code today and changes no kernel
behaviour.

## How to run it

From the repository root, with the requirements installed (`make install`):

```
make bench          # full run, compared with benchmarks/results/baseline.json
make bench-quick    # fast smoke run, about a minute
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
- The full profile runs 5 rounds of 200 operations (20 warm-up). Heavy cases,
  which pass over a whole prefilled store, run 5 rounds of 10.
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

See `benchmarks/results/baseline.json` for the committed baseline and the
machine it ran on.
