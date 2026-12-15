"""Run the WhiteSwan benchmarks.

    python -m benchmarks                     # full profile, writes benchmarks/results/latest.json
    python -m benchmarks --profile quick     # a fast smoke run
    python -m benchmarks --only kernel.authorize
    python -m benchmarks --compare benchmarks/results/baseline.json

See docs/BENCHMARKS.md for what each case measures.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

from . import bench_kernel, bench_ledger
from .harness import REPO_ROOT, Result, machine_info, run_case

PROFILES = {
    # rounds, ops per round, warm-up ops, ops for heavy cases, warm-up for heavy cases
    "full": {"rounds": 10, "ops": 200, "warmup": 10, "heavy_ops": 10, "heavy_warmup": 2},
    "quick": {"rounds": 2, "ops": 30, "warmup": 5, "heavy_ops": 3, "heavy_warmup": 1},
}

DEFAULT_OUT = REPO_ROOT / "benchmarks" / "results" / "latest.json"


def _fmt_us(us: float) -> str:
    if us >= 1000:
        return f"{us / 1000:,.2f} ms"
    return f"{us:,.1f} us"


def print_table(results: list[Result], baseline: dict[str, dict] | None) -> None:
    header = f"{'case':42} {'median':>11} {'p95':>11} {'ops/s':>9} {'spread':>7}"
    if baseline is not None:
        header += f" {'vs base':>9}"
    print(header)
    print("-" * len(header))
    for r in results:
        line = (
            f"{r.name:42} {_fmt_us(r.median):>11} {_fmt_us(r.p95):>11} "
            f"{r.ops_per_sec:>9,.0f} {r.round_spread_pct:>6.0f}%"
        )
        if baseline is not None:
            base = baseline.get(r.name)
            if base and base.get("median"):
                change = 100.0 * (r.median - base["median"]) / base["median"]
                line += f" {change:>+8.0f}%"
            else:
                line += f" {'new':>9}"
        print(line)
    print()
    print("median and p95 are per operation; spread is the gap between the fastest and")
    print("slowest round median as a share of the overall median. Above about 10%, rerun")
    print("before trusting a small change. vs base: positive means slower than the baseline.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks", description=__doc__)
    parser.add_argument("--profile", choices=sorted(PROFILES), default="full")
    parser.add_argument("--only", default="", help="run only cases whose name contains this")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="where to write JSON")
    parser.add_argument("--compare", type=Path, help="earlier results JSON to compare against")
    parser.add_argument(
        "--allow-sim-crypto",
        action="store_true",
        help="run even when PyNaCl is missing and the kernel falls back to simulated HMAC",
    )
    args = parser.parse_args(argv)

    info = machine_info()
    if info["kernel_crypto_backend"] != "pynacl" and not args.allow_sim_crypto:
        print(
            "PyNaCl is not installed, so the kernel would sign with its simulated HMAC "
            "fallback and the numbers would not reflect Ed25519. Install the requirements "
            "(make install) or pass --allow-sim-crypto.",
            file=sys.stderr,
        )
        return 2

    profile = PROFILES[args.profile]
    selected = [c for c in bench_kernel.cases() + bench_ledger.cases() if args.only in c.name]
    if not selected:
        print(f"No case name contains {args.only!r}", file=sys.stderr)
        return 2

    baseline = None
    if args.compare and args.compare.exists():
        doc = json.loads(args.compare.read_text())
        baseline = {r["name"]: r for r in doc["results"]}
        if doc.get("machine", {}).get("cpu") != info["cpu"]:
            print(
                "Note: the baseline ran on a different CPU, so the comparison mixes machines.\n"
            )
    elif args.compare:
        print(f"No baseline at {args.compare}, so there is nothing to compare against.\n")

    print(f"WhiteSwan benchmarks ({args.profile} profile) on {info['cpu']}, ")
    print(
        f"Python {info['python']}, kernel crypto {info['kernel_crypto_backend']}, "
        f"commit {info['commit']}{' (dirty)' if info['dirty'] else ''}"
    )
    print()

    results = []
    for case in selected:
        ops = profile["heavy_ops"] if case.heavy else profile["ops"]
        if case.max_ops:
            ops = min(ops, case.max_ops)
        warmup = profile["heavy_warmup"] if case.heavy else profile["warmup"]
        print(f"  running {case.name} ...", file=sys.stderr, flush=True)
        results.append(run_case(case, rounds=profile["rounds"], ops=ops, warmup=warmup))
    print(file=sys.stderr)

    print_table(results, baseline)

    doc = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "profile": args.profile,
        "settings": profile,
        "machine": info,
        "results": [r.to_dict() for r in results],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"\nWrote {args.out.relative_to(REPO_ROOT) if args.out.is_relative_to(REPO_ROOT) else args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
