"""Minimal normalized schema for the Governed Collective Intelligence engine.

One row = one fill (an exchange-recorded execution). Opening orders are represented by their first observed fill. Every row keeps an evidence_id that
points back to the raw exchange record, so any vote can be audited.
"""
from __future__ import annotations

import pandas as pd

FILL_COLUMNS = [
    "source",        # e.g. "hyperliquid"
    "trader_id",     # wallet / account id (NOT assumed to be a unique person)
    "coin",          # asset symbol
    "ts",            # exchange timestamp, ms since epoch (recorded at execution, not pre-trade)
    "side",          # "long" or "short" (direction of the position the fill affects)
    "action",        # "open" or "close"
    "px",            # fill price
    "sz",            # fill size in units of the asset
    "notional",      # px * sz
    "fee",           # fee paid (positive = cost)
    "closed_pnl",    # realized PnL on closing fills, 0 on opens
    "order_id",      # exchange order id (groups partial fills)
    "evidence_id",   # exchange tx hash / trade id: the audit pointer
]

DECISION_COLUMNS = [
    "trader_id", "coin", "side", "ts", "px", "sz", "notional", "n_fills", "evidence_id", "source", "order_id", "timestamp_kind",
]


def empty_fills() -> pd.DataFrame:
    return pd.DataFrame(columns=FILL_COLUMNS)


def to_decisions(fills):
    """First observed opening execution per order; never pre-trade intent."""
    import numpy as np
    opens = fills.loc[fills.action == 'open'].copy()
    if opens.empty: return pd.DataFrame(columns=DECISION_COLUMNS)
    for c in ['source','trader_id','coin','side','order_id','evidence_id']:
        if opens[c].isna().any() or opens[c].astype(str).str.strip().eq('').any(): raise ValueError(f'missing {c}')
    for c in ['ts','px','sz','notional']:
        opens[c] = pd.to_numeric(opens[c], errors='raise')
        if not np.isfinite(opens[c]).all() or (opens[c] <= 0).any(): raise ValueError(f'invalid {c}')
    if (opens.ts % 1 != 0).any() or not opens.side.isin(['long','short']).all(): raise ValueError('invalid time or side')
    if opens[['source','trader_id','evidence_id']].duplicated().any(): raise ValueError('duplicate opening evidence')
    if opens.source.nunique() != 1: raise ValueError('mixed sources require identity reconciliation')
    opens = opens.sort_values(['ts','evidence_id']).drop_duplicates(['source','trader_id','order_id','coin','side'])
    opens['n_fills'] = 1
    opens['timestamp_kind'] = 'exchange_execution'
    return opens[DECISION_COLUMNS].reset_index(drop=True)
