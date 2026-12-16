"""Synthetic-only, frozen calibration replay. No authority to execute or train on live data."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from dataclasses import asdict
import pandas as pd
from .schema import to_decisions
from .independence import AuditConfig, run_audit, consensus_events

VERSION = '2.0-research'
GENESIS = '0' * 64

def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()

def append_record(path, payload):
    """Single-writer local journal. Not signed, immutable, or externally anchored."""
    path = Path(path)
    records = verify_ledger(path) if path.exists() else []
    row = dict(seq=len(records), previous=records[-1]['hash'] if records else GENESIS, payload=payload)
    row['hash'] = digest(row)
    with path.open('a', encoding='utf-8') as f:
        f.write(json.dumps(row, sort_keys=True, allow_nan=False)+'\n')
    return row

def verify_ledger(path):
    records = []
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        body = {k:v for k,v in row.items() if k != 'hash'}
        if row['seq'] != len(records) or row['previous'] != (records[-1]['hash'] if records else GENESIS) or row['hash'] != digest(body):
            raise ValueError('ledger integrity failure')
        records.append(row)
    return records

def frame_hash(frame):
    return hashlib.sha256(frame.to_csv(index=False).encode()).hexdigest()

def replay(fills, cutoff_ms, end_ms, ledger_path, cfg=None):
    """Score completed fixed-width events with a frozen pre-cutoff graph.
    No decision is authorized: observed fills are not attested intent, and there
    is no independently estimated incremental edge. Synthetic source is the
    only admitted input; this local gate is not a secure trust boundary.
    """
    cfg = cfg or AuditConfig()
    if not isinstance(cutoff_ms, int) or not isinstance(end_ms, int) or end_ms <= cutoff_ms:
        raise ValueError('invalid calibration or evaluation boundary')
    path = Path(ledger_path); path.parent.mkdir(parents=True, exist_ok=True)
    def record(status, reason, **extra):
        append_record(path, dict(version=VERSION, status=status, reason=reason, cutoff_ms=cutoff_ms, end_ms=end_ms, **extra))
    if fills.empty:
        record('HOLD','NO_EVIDENCE'); return pd.DataFrame()
    if not fills.source.eq('synthetic').all():
        record('REFUSE','SOURCE_RIGHTS_UNVERIFIED'); return pd.DataFrame()
    # Discard after-end rows before schema transforms. Each score window is
    # closed before evaluation; last incomplete window is excluded.
    obs = to_decisions(fills.loc[fills.ts < end_ms])
    history = obs.loc[obs.ts < cutoff_ms].copy()
    if history.empty:
        record('HOLD','NO_CALIBRATION'); return pd.DataFrame()
    calibration = run_audit(history, cfg)
    known = set(calibration.clusters.trader_id)
    graph_hash = digest(dict(history=frame_hash(history), config=asdict(cfg), clusters=frame_hash(calibration.clusters), corr=frame_hash(calibration.cluster_corr)))
    evaluation = obs.loc[obs.ts >= cutoff_ms].copy()
    evaluation['window'] = (evaluation.ts-cutoff_ms)//cfg.event_window_ms
    rows = []
    for (window, coin, side), g in evaluation.groupby(['window','coin','side'],sort=True):
        close = cutoff_ms+(int(window)+1)*cfg.event_window_ms
        if close > end_ms: continue
        accounts = set(g.trader_id)
        if len(accounts)<2: continue
        unknown = sorted(accounts-known)
        known_g = g.loc[g.trader_id.isin(known)]
        c = calibration.clusters.loc[calibration.clusters.trader_id.isin(accounts),'cluster_id'].unique().tolist()
        from .independence import effective_n
        corr = calibration.cluster_corr.reindex(index=c,columns=c).to_numpy()
        score = round(effective_n(corr),3) if len(c) else 0.0
        if unknown: status,reason='HOLD','UNKNOWN_ACCOUNTS'
        elif len(c)<3: status,reason='REFUSE','INSUFFICIENT_CANDIDATE_CLUSTERS'
        else: status,reason='HOLD','NO_VERIFIED_INTENT_OR_INCREMENTAL_EDGE'
        event = dict(coin=str(coin),side=str(side),score_at_ms=close,raw_accounts=len(accounts),candidate_clusters=len(c),effective_known_clusters=score,unknown_accounts=unknown,evidence_ids=sorted(g.evidence_id.astype(str)),graph_hash=graph_hash)
        record(status,reason,**event)
        rows.append(dict(status=status,reason=reason,**event))
    if not rows: record('HOLD','NO_COMPLETE_CONSENSUS_WINDOWS',graph_hash=graph_hash)
    return pd.DataFrame(rows)
