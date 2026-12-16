"""OmniMarket Harvester: Hyperliquid source.

Legacy Hyperliquid adapter specification (network collection disabled in v2). Original intended outputs:
  data/raw/hyperliquid/<wallet>.jsonl   untouched API records (the evidence)
  data/fills.csv                        normalized fills (schema.FILL_COLUMNS)

API notes (check https://hyperliquid.gitbook.io/hyperliquid-docs if anything breaks):
  * POST https://api.hyperliquid.xyz/info  {"type": "userFillsByTime", ...}
  * Each response returns at most 2,000 fills; we page forward by time.
  * Only roughly the 10,000 most recent fills per wallet are reachable this way.
  * The info endpoint is rate-limited; we sleep between calls and back off on 429.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import requests

from .schema import FILL_COLUMNS

INFO_URL = "https://api.hyperliquid.xyz/info"
# Unofficial: the endpoint the Hyperliquid web UI uses for its leaderboard.
# It may change or disappear without notice. Prefer a hand-picked wallets.txt.
LEADERBOARD_URL = "https://stats-data.hyperliquid.xyz/Mainnet/leaderboard"

PAGE_LIMIT = 2000


def fetch_wallet_fills(wallet: str, start_ms: int, end_ms: int,
                       session: requests.Session | None = None,
                       pause_s: float = 0.4) -> list[dict]:
    """Page forward through userFillsByTime until end_ms or no more data."""
    raise PermissionError("External collection disabled pending reviewed rights and coverage")


def fetch_leaderboard_wallets(top_n: int = 100, window: str = "month",
                              min_volume: float = 1e6) -> list[str]:
    """Best-effort pull of top wallets from the (unofficial) UI leaderboard.

    Ranked by PnL in the chosen window ("day", "week", "month", "allTime").
    WARNING: selecting only winners creates survivorship bias. The audit
    should also be run on a random/mid-ranked sample for comparison.
    """
    raise PermissionError("External collection disabled pending reviewed rights and coverage")


def _side_action(direction: str) -> list[tuple[str, str]]:
    """Map Hyperliquid 'dir' to (side, action) pairs. Flips open a new side."""
    d = (direction or "").strip()
    table = {
        "Open Long": [("long", "open")],
        "Close Long": [("long", "close")],
        "Open Short": [("short", "open")],
        "Close Short": [("short", "close")],
        "Long > Short": [("long", "close"), ("short", "open")],
        "Short > Long": [("short", "close"), ("long", "open")],
    }
    return table.get(d, [])  # spot Buy/Sell, liquidations etc. are skipped for now


def normalize(wallet: str, raw: list[dict]) -> pd.DataFrame:
    rows = []
    for f in raw:
        coin = str(f.get("coin", ""))
        if coin.startswith("@") or "/" in coin:  # spot markets: out of scope for v1
            continue
        px, sz = float(f["px"]), float(f["sz"])
        import math
        fee, pnl = float(f.get("fee", 0)), float(f.get("closedPnl", 0))
        if not all(math.isfinite(x) for x in (px, sz, fee, pnl)) or min(px, sz) <= 0: raise ValueError("invalid economics")
        legs = _side_action(f.get("dir", ""))
        quantities = [sz]
        if len(legs) == 2:
            start = float(f["startPosition"])
            if not math.isfinite(start) or not 0 < abs(start) < sz or (start > 0) != (legs[0][0] == "long"):
                raise ValueError("invalid reversal startPosition")
            quantities = [abs(start), sz - abs(start)]
        for (side, action), qty in zip(legs, quantities):
            rows.append({
                "source": "hyperliquid",
                "trader_id": wallet.lower(),
                "coin": coin,
                "ts": int(f["time"]),
                "side": side,
                "action": action,
                "px": px,
                "sz": qty,
                "notional": px * qty,
                "fee": fee * qty / sz,
                "closed_pnl": float(f.get("closedPnl", 0) or 0) if action == "close" else 0.0,
                "order_id": str(f.get("oid", "")),
                "evidence_id": f"{f.get('hash', '')}:{f.get('tid', '')}",
            })
    return pd.DataFrame(rows, columns=FILL_COLUMNS)


def harvest(wallets: list[str], days: int, data_dir: Path) -> pd.DataFrame:
    raise PermissionError("External collection disabled pending reviewed rights and coverage")
