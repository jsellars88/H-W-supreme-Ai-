"""Refusal-as-success test: can the audit reject a fake consensus?

Plants a copy ring (1 leader + 10 followers) among 30 independent wallets
that crowd into the same assets, then checks that the audit:
  1. puts the leader and every follower in one cluster,
  2. merges no independent wallet into it, and creates no other clusters,
  3. counts ring-driven "consensus" as about one vote, not eleven.

Run:  python -m pytest -q tests   (or)   python tests/test_planted_cluster.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from consensus_engine.independence import run_audit, effective_n  # noqa: E402
from consensus_engine.schema import to_decisions  # noqa: E402
from consensus_engine.synthetic import make_dataset  # noqa: E402

import numpy as np  # noqa: E402


def test_effective_n_formula():
    n, rho = 20, 0.30
    r = np.full((n, n), rho)
    np.fill_diagonal(r, 1.0)
    assert abs(effective_n(r) - n / (1 + (n - 1) * rho)) < 1e-9  # ~2.99


def test_planted_copy_ring_collapses():
    fills, truth = make_dataset(seed=7)
    res = run_audit(to_decisions(fills))
    ring = {truth["leader"], *truth["followers"]}
    cl = res.clusters.set_index("trader_id")["cluster_id"]

    ring_clusters = set(cl[list(ring)])
    assert len(ring_clusters) == 1, f"ring split across clusters: {ring_clusters}"
    ring_id = ring_clusters.pop()

    members = set(cl[cl == ring_id].index)
    assert members == ring, f"independents merged into ring: {members - ring}"

    sizes = res.clusters.groupby("cluster_id").size()
    assert (sizes > 1).sum() == 1, "false copy clusters among independent wallets"

    # events where the ring piled in: raw votes high, independent votes ~1 from the ring
    ring_events = res.events[res.events["first_wallet"] == truth["leader"]]
    assert len(ring_events) > 50
    assert ring_events["raw_votes"].median() >= 8
    inflation = ring_events["raw_votes"] - ring_events["cluster_votes"]
    assert inflation.median() >= 7, "copies were still counted as separate votes"
    return res


def test_ring_without_leader_still_collapses():
    """Real data often has followers but not the wallet they copy."""
    fills, truth = make_dataset(seed=7)
    fills = fills[fills["trader_id"] != truth["leader"]]
    res = run_audit(to_decisions(fills))
    cl = res.clusters.set_index("trader_id")["cluster_id"]
    ring = set(truth["followers"])
    assert len(set(cl[list(ring)])) == 1, "followers of a hidden leader were not grouped"
    ring_id = cl[truth["followers"][0]]
    assert set(cl[cl == ring_id].index) == ring


def test_no_ring_no_false_clusters():
    fills, _ = make_dataset(seed=11, n_followers=0)
    res = run_audit(to_decisions(fills))
    assert res.summary["copy_links"] == 0, res.pairs[res.pairs["copy_link"]]


if __name__ == "__main__":
    test_effective_n_formula()
    res = test_planted_copy_ring_collapses()
    test_ring_without_leader_still_collapses()
    test_no_ring_no_false_clusters()
    print("ALL TESTS PASSED")
    print(res.summary)
