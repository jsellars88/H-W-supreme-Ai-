"""Command-line entry point.

  python run.py selftest                                  # planted copy-ring test, no internet
  python run.py harvest --wallets wallets.txt --days 90   # pull Hyperliquid fills
  python run.py harvest --leaderboard 100 --days 90       # top-100 by monthly PnL (unofficial endpoint)
  python run.py audit                                     # independence audit on data/fills.csv
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import pandas as pd

from consensus_engine.independence import AuditConfig, run_audit
from consensus_engine.schema import to_decisions


def write_audit(res, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    res.pairs.to_csv(out / "pairs.csv", index=False)
    res.clusters.to_csv(out / "clusters.csv", index=False)
    res.cluster_corr.to_csv(out / "cluster_correlation.csv")
    res.events.to_csv(out / "consensus_events.csv", index=False)
    (out / "summary.json").write_text(json.dumps(res.summary, indent=2))
    print(json.dumps(res.summary, indent=2))
    print(f"\nWrote audit files to {out}/")


def cmd_harvest(a):
    raise SystemExit("REFUSE: external collection disabled pending source rights and coverage review")


def cmd_audit(a):
    fills = pd.read_csv(Path(a.data) / "fills.csv", dtype={"order_id": str})
    if not fills.source.eq("synthetic").all():
        raise SystemExit("REFUSE: unapproved external source")
    dec = to_decisions(fills)
    print(f"{len(fills)} fills -> {len(dec)} entry decisions from {dec['trader_id'].nunique()} wallets")
    t = time.time()
    res = run_audit(dec, AuditConfig(match_window_ms=int(a.window_s * 1000)))
    print(f"audit took {time.time() - t:.1f}s")
    write_audit(res, Path(a.data) / "audit")


def cmd_selftest(a):
    import sys
    sys.path.insert(0, str(Path(__file__).parent / "tests"))
    import test_planted_cluster as t
    t.test_effective_n_formula()
    res = t.test_planted_copy_ring_collapses()
    t.test_ring_without_leader_still_collapses()
    t.test_no_ring_no_false_clusters()
    print("SELFTEST PASSED: planted copy ring collapsed to one vote, no false clusters.")
    write_audit(res, Path(a.data) / "selftest_audit")


def cmd_replay(a):
    from consensus_engine.synthetic import make_dataset
    from consensus_engine.governed import replay, verify_ledger
    fills, _ = make_dataset(days=14,n_independent=5,n_followers=3)
    cutoff = 1760000000000 + 9*86400000
    end = 1760000000000 + 14*86400000
    out = Path(a.data)/'replay'; out.mkdir(parents=True,exist_ok=True)
    ledger = out/'ledger.jsonl'
    if ledger.exists(): raise SystemExit('Choose a fresh --data directory; existing ledger preserved')
    events = replay(fills,cutoff,end,ledger)
    events.to_csv(out/'events.csv',index=False)
    print(events.status.value_counts().to_string() if len(events) else 'No complete events')
    print(f'Ledger verified: {len(verify_ledger(ledger))} records; no execution authorization.')


def main():
    p = argparse.ArgumentParser(description="Governed Collective Intelligence: harvester + independence audit")
    p.add_argument("--data", default="data", help="data folder (default: data)")
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("harvest")
    g = h.add_mutually_exclusive_group(required=True)
    g.add_argument("--wallets", help="text file, one wallet address per line")
    g.add_argument("--leaderboard", type=int, help="pull top-N wallets from the UI leaderboard")
    h.add_argument("--window", default="month", choices=["day", "week", "month", "allTime"])
    h.add_argument("--days", type=int, default=90)
    h.set_defaults(fn=cmd_harvest)

    au = sub.add_parser("audit")
    au.add_argument("--window-s", type=float, default=120, help="mirror match window in seconds")
    au.set_defaults(fn=cmd_audit)

    st = sub.add_parser("selftest")
    st.set_defaults(fn=cmd_selftest)

    re = sub.add_parser("replay"); re.set_defaults(fn=cmd_replay)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
