# White Swan Collective Intelligence Engine v2.0 (research)

Phase 2.1 hardening of the supplied v1 ZIP. Offline synthetic research only. No orders, brokerage connection, predictive model, or training on live records. The research gate can HOLD or REFUSE, never AUTHORIZE.

## Quick start

Python 3.11+ (the pinned numpy 2.3.5 has no Python 3.10 release); install dependencies in a virtual environment.

```sh
python -m pip install -r requirements.txt
python run.py --data fresh_demo replay
python -m pytest -q tests
```

Use a fresh data directory for replay. The original `selftest` command runs the large retrospective v1 copy-ring controls; it may take over a minute. `audit` is a retrospective diagnostic only and accepts synthetic-labeled records. `harvest` refuses external collection. No data vendor permissions are established by this package.

## Design and changes

* `schema.py`: `to_decisions` is a compatibility name, returning first opening **execution observations**, not trader intentions. Subsequent partial fills cannot revise the first observation. The audit is single-source. Receipt time is not available.
* `harvester.py`: offline Hyperliquid normalization; proportional fee allocation for position reversals using signed `startPosition`; unsupported trade types remain out of scope. Public collection is disabled until rights and completeness are reviewed.
* `independence.py`: one-to-one chronological matching, an added relative-size consistency heuristic, conservative treatment of undefined exposure correlation. Copy labels are candidate dependence, not verified identity or causation. A shared catalyst can still resemble copying. The time-shift null is heuristic, not a statistical significance test.
* `governed.py`: calibration uses only observations strictly before cutoff. A graph/config/history digest identifies the frozen calibration. Scoring uses completed fixed-duration windows after the cutoff; known and unknown accounts are distinguished. New accounts cause HOLD. Fewer than three candidate clusters cause REFUSE. Other cases HOLD for lack of verified intent and incremental edge. Threshold three is illustrative, not statistically justified. Events require at least two distinct observed accounts, so this is not an exhaustive opportunity-set or abstention log.
* Local single-writer SHA-256 chained journal: includes version, cutoff, score time, reason, evidence IDs and graph hash per scored event. `verify_ledger` detects modifications without recomputed hashes. No signing, external anchoring, concurrency control, truncation protection, or immutable storage. A malicious writer can rebuild a valid chain. Input source strings are not authenticated; the gate is a local prototype, not a security boundary.

## Included executed example

`demo_output/replay/events.csv` and `ledger.jsonl`: 14 synthetic days, first 9 used for calibration, final 5 for evaluation; 5 independent synthetic wallets, one leader and 3 followers. 43 scored events, 33 compressed by candidate clusters, 43 refused, no authorization. Max 5 raw accounts, max 2 candidate clusters per event. These results show only controlled behavior, not actual trading edge.

Check ledger:

```sh
python -c "from consensus_engine.governed import verify_ledger; print(len(verify_ledger('demo_output/replay/ledger.jsonl')))"
```

## Validation record

12 new hardening tests passed. Combined suite reached 15 completed tests before the 60-second execution timeout. The remaining legacy negative-control test passed in a separate invocation. Thus all 16 tests were observed passing across invocations, not in one uninterrupted suite. No live API, production security or market profitability testing was performed.

## Next research phase

1. Obtain purpose-specific rights and documented coverage, authenticated receipt timestamps, identity/consent evidence. Implement gap and pagination manifests before enabling external collection.
2. Common-event controls using market snapshots, opportunity sets, style and regime; distinguish latent shared signal from independent reactions. Estimate uncertainty and account linkage; validate thresholds on unseen populations.
3. Pre-register small feature set, cost-adjusted matched baselines, time-blocked validation and multiple-testing controls. No profitability assertion until this is done.
4. Integrate with actual White Swan authorization service, signed policy and model registry, Guardian Vault X storage and independent verifier. This ZIP is standalone, not integrated into the existing repository.
