"""Synthetic market + traders for the planted copy-cluster test.

Builds fills in the exact schema the harvester produces, so the audit sees no
difference between real and synthetic data. Includes the things that fool
naive consensus models:
  * a copy ring: 1 leader + N followers mirroring ~90% of its entries with
    1-60 s delays, their own size scaling, slippage and some trades of their own
  * a crowded asset: most independent wallets trade BTC heavily, so chance
    overlaps are common (tests that the chance correction works)
  * high-activity independents, which create lots of coincidental matches
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import FILL_COLUMNS

COINS = ["BTC", "ETH", "SOL", "HYPE", "DOGE", "AVAX", "LINK", "ARB"]
COIN_WEIGHTS = np.array([0.40, 0.20, 0.12, 0.08, 0.07, 0.05, 0.04, 0.04])
START_PX = {"BTC": 95_000, "ETH": 3_400, "SOL": 190, "HYPE": 28, "DOGE": 0.32,
            "AVAX": 38, "LINK": 21, "ARB": 0.75}


def _prices(rng, days: int):
    """1-minute random-walk prices per coin; returns lookup function."""
    n = days * 1440
    paths = {}
    for c in COINS:
        steps = rng.normal(0, 0.0008, n)
        paths[c] = START_PX[c] * np.exp(np.cumsum(steps))
    def px(coin, ts_ms, t0):
        i = min(int((ts_ms - t0) // 60_000), n - 1)
        return float(paths[coin][max(i, 0)])
    return px


def make_dataset(seed: int = 7, days: int = 60, n_independent: int = 30,
                 n_followers: int = 10, copy_rate: float = 0.9) -> tuple[pd.DataFrame, dict]:
    rng = np.random.default_rng(seed)
    t0 = 1_760_000_000_000  # fixed epoch ms so runs are reproducible
    span = days * 86_400_000
    px = _prices(rng, days)
    rows: list[dict] = []
    oid = [0]

    def add_trade(trader, coin, side, ts, sz):
        oid[0] += 1
        p = px(coin, ts, t0)
        hold = int(rng.integers(5, 240)) * 60_000
        p_exit = px(coin, min(ts + hold, t0 + span - 1), t0)
        pnl = (p_exit - p) * sz * (1 if side == "long" else -1)
        for action, t, price, cp in (("open", ts, p, 0.0), ("close", ts + hold, p_exit, pnl)):
            rows.append({
                "source": "synthetic", "trader_id": trader, "coin": coin, "ts": int(t),
                "side": side, "action": action, "px": price, "sz": sz, "notional": price * sz,
                "fee": price * sz * 0.00035, "closed_pnl": cp,
                "order_id": f"{trader}-{oid[0]}-{action}",
                "evidence_id": f"syn:{trader}:{oid[0]}:{action}",
            })

    def random_trades(trader, per_day, bias):
        n = rng.poisson(per_day * days)
        times = np.sort(rng.integers(t0, t0 + span - 300 * 60_000, n))
        coins = rng.choice(COINS, size=n, p=bias)
        out = []
        for t, c in zip(times, coins):
            side = "long" if rng.random() < 0.55 else "short"
            sz = float(rng.lognormal(0, 0.5)) * 10_000 / START_PX[c]
            add_trade(trader, c, side, int(t), sz)
            out.append((int(t), c, side, sz))
        return out

    # independent wallets: varied activity, all crowding into BTC to some degree
    independents = [f"ind_{i:02d}" for i in range(n_independent)]
    for i, w in enumerate(independents):
        per_day = float(rng.choice([2, 5, 10, 25]))       # some very active wallets
        bias = COIN_WEIGHTS * rng.uniform(0.5, 1.5, len(COINS))
        random_trades(w, per_day, bias / bias.sum())

    # copy ring
    leader = "ring_leader"
    leader_trades = random_trades(leader, 8, COIN_WEIGHTS)
    followers = [f"ring_f{i:02d}" for i in range(n_followers)]
    for f in followers:
        scale = float(rng.uniform(0.2, 3.0))
        for (t, c, side, sz) in leader_trades:
            if rng.random() > copy_rate:
                continue
            delay = int(min(rng.lognormal(np.log(6_000), 0.8), 60_000))  # ms, mostly < 20 s
            add_trade(f, c, side, t + delay, sz * scale * float(rng.uniform(0.9, 1.1)))
        random_trades(f, 1, COIN_WEIGHTS)  # a little independent noise

    fills = pd.DataFrame(rows, columns=FILL_COLUMNS).sort_values("ts", ignore_index=True)
    truth = {"leader": leader, "followers": followers, "independents": independents}
    return fills, truth
