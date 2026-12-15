"""Small timing harness for the WhiteSwan benchmarks.

Every case follows the same shape so results stay comparable between runs:

* ``setup()`` builds fresh state for one round and is never timed.
* ``prepare(state, i)`` does the untimed per-operation work (for example issuing
  the handshake that an authorization will consume) and returns the argument
  for ``op``.
* ``op(state, arg)`` is the one call being measured, timed with
  ``time.perf_counter_ns`` around that call alone.
* ``teardown(state)`` closes files and is never timed.

A round runs ``warmup`` operations that are thrown away, then ``ops`` timed
operations. Each case runs ``rounds`` rounds on fresh state, and the report
gives the median, p95, min and max of all timed operations, plus the median of
each round so you can see how stable the numbers are.
"""

from __future__ import annotations

import gc
import os
import platform
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Case:
    name: str
    description: str
    setup: Callable[[], Any]
    op: Callable[[Any, Any], Any]
    prepare: Callable[[Any, int], Any] = lambda state, i: None
    teardown: Callable[[Any], None] = lambda state: None
    check: Callable[[Any], None] | None = None
    """Called once on the first timed result, to prove the op did the real work."""
    heavy: bool = False
    """Slow cases (whole-chain passes) run fewer operations per round."""
    max_ops: int | None = None
    """Cap on timed operations per round, for cases whose cost grows as a round goes on."""


@dataclass
class Result:
    name: str
    description: str
    unit: str
    samples: int
    rounds: int
    median: float
    p95: float
    minimum: float
    maximum: float
    mean: float
    round_medians: list[float] = field(default_factory=list)

    @property
    def round_spread_pct(self) -> float:
        """Spread of the round medians, as a percentage of the overall median."""
        if len(self.round_medians) < 2 or self.median == 0:
            return 0.0
        return 100.0 * (max(self.round_medians) - min(self.round_medians)) / self.median

    @property
    def ops_per_sec(self) -> float:
        return 1_000_000.0 / self.median if self.median else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "unit": self.unit,
            "samples": self.samples,
            "rounds": self.rounds,
            "median": round(self.median, 2),
            "p95": round(self.p95, 2),
            "min": round(self.minimum, 2),
            "max": round(self.maximum, 2),
            "mean": round(self.mean, 2),
            "ops_per_sec": round(self.ops_per_sec, 1),
            "round_medians": [round(m, 2) for m in self.round_medians],
            "round_spread_pct": round(self.round_spread_pct, 1),
        }


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    k = (len(sorted_values) - 1) * pct / 100.0
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def run_case(case: Case, rounds: int, ops: int, warmup: int) -> Result:
    all_samples: list[float] = []
    round_medians: list[float] = []
    checked = case.check is None

    for _ in range(rounds):
        state = case.setup()
        try:
            for i in range(warmup):
                case.op(state, case.prepare(state, i))
            round_samples: list[float] = []
            gc.collect()
            for i in range(warmup, warmup + ops):
                arg = case.prepare(state, i)
                t0 = time.perf_counter_ns()
                out = case.op(state, arg)
                t1 = time.perf_counter_ns()
                if not checked:
                    case.check(out)
                    checked = True
                round_samples.append((t1 - t0) / 1000.0)  # microseconds
        finally:
            case.teardown(state)
        round_medians.append(statistics.median(round_samples))
        all_samples.extend(round_samples)

    all_samples.sort()
    return Result(
        name=case.name,
        description=case.description,
        unit="us/op",
        samples=len(all_samples),
        rounds=rounds,
        median=statistics.median(all_samples),
        p95=_percentile(all_samples, 95),
        minimum=all_samples[0],
        maximum=all_samples[-1],
        mean=statistics.fmean(all_samples),
        round_medians=round_medians,
    )


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def machine_info() -> dict[str, Any]:
    import cryptography

    from whiteswan import whiteswan_governance_kernel_v3_4 as k34

    try:
        import nacl

        nacl_version = nacl.__version__
    except ImportError:
        nacl_version = None

    return {
        "commit": _git("rev-parse", "--short", "HEAD"),
        "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(_git("status", "--porcelain")),
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cpu": _cpu_model(),
        "cpu_count": os.cpu_count(),
        "kernel_crypto_backend": k34.CRYPTO_BACKEND,
        "pynacl": nacl_version,
        "cryptography": cryptography.__version__,
    }
