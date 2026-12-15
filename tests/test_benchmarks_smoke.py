"""Smoke test for the benchmark suite: every light case runs and does the real work.

Each case carries a check (for example "the decision came back ALLOW"), so this
catches a benchmark that silently starts measuring a refusal or an error path.
Heavy cases (whole-chain passes over large prefilled stores) are skipped to keep
the test suite fast; ``make bench-quick`` runs them.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks import bench_kernel, bench_ledger  # noqa: E402
from benchmarks.harness import run_case  # noqa: E402

LIGHT_CASES = [c for c in bench_kernel.cases() + bench_ledger.cases() if not c.heavy]


@pytest.mark.parametrize("case", LIGHT_CASES, ids=[c.name for c in LIGHT_CASES])
def test_benchmark_case_runs(case):
    result = run_case(case, rounds=1, ops=2, warmup=1)
    assert result.samples == 2
    assert result.median > 0


def test_operator_pool_stays_under_rate_limit():
    """More issues than one operator may make per minute must not trip the rate limit."""
    case = next(c for c in bench_kernel.cases() if c.name == "kernel.authorize.t1")
    result = run_case(case, rounds=1, ops=bench_kernel.ISSUES_PER_OPERATOR + 30, warmup=0)
    assert result.samples == bench_kernel.ISSUES_PER_OPERATOR + 30
