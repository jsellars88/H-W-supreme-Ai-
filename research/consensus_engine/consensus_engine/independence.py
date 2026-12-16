"""Independence audit.

Goal: turn "N traders agree" into "this many *independent* decisions agree".

Three layers, each answering a different question:
  1. Copy detection   - is wallet B mirroring wallet A? (same coin, same side,
                        consistent lag, far above chance). Copy rings collapse
                        to one cluster = one vote.
  2. Exposure overlap - after collapsing copies, how correlated are the
                        remaining clusters' decisions? Used for effective N.
  3. Consensus events - for each moment several wallets open the same coin
                        and side, report raw votes, cluster votes and
                        effective independent votes.

Effective N uses the general form  N_eff = (sum w)^2 / (w' R w)  which reduces
to N / (1 + (N-1) rho) when weights are equal and correlation is uniform.
Negative correlations are clipped to 0 so the audit can never *inflate* votes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations

import numpy as np
import pandas as pd

DAY_MS = 86_400_000


@dataclass
class AuditConfig:
    match_window_ms: int = 120_000        # how close in time a mirrored entry must be
    min_matches: int = 20                 # minimum mirrored decisions to call a copy link
    min_mirror_excess: float = 0.40       # share of smaller wallet's entries mirrored, above chance
    min_lag_consistency: float = 0.80     # share of matches where the same wallet moves first
    min_cofollow_excess: float = 0.60     # two followers of an unseen leader: no consistent
                                          # lag, but mirroring far beyond chance
    null_shifts_days: tuple = (-3, -2, -1, 1, 2, 3)  # time shifts used to estimate chance overlap
    exposure_bucket_ms: int = 3_600_000   # bucket size for exposure-correlation series
    event_window_ms: int = 900_000        # entries within this window form one consensus event


@dataclass
class AuditResult:
    pairs: pd.DataFrame
    clusters: pd.DataFrame
    cluster_corr: pd.DataFrame
    events: pd.DataFrame
    summary: dict = field(default_factory=dict)


# ---------------------------------------------------------------- copy layer

def _group_entries(frame):
    return {key: g.sort_values("ts")[["ts", "sz"]].to_numpy().tolist()
            for key, g in frame.groupby(["coin", "side"])}


def _match_grouped(left, right, window_ms, shift_ms=0):
    rows = []
    for key, lt in left.items():
        rt = right.get(key, [])
        i = j = 0
        while i < len(lt) and j < len(rt):
            t, z = lt[i]; tb, zb = rt[j]; tb += shift_ms
            if tb < t - window_ms: j += 1
            elif t < tb - window_ms: i += 1
            else:
                rows.append((key[0], key[1], t, z, tb, zb)); i += 1; j += 1
    return rows


def _match(small, big, window_ms, shift_ms=0):
    """One-to-one maximum cardinality time matching, not minimum total lag."""
    return pd.DataFrame(_match_grouped(_group_entries(small), _group_entries(big), window_ms, shift_ms),
                        columns=["coin", "side", "ts", "sz", "ts_b", "sz_b"])


def pair_stats(a_id: str, a: pd.DataFrame, b_id: str, b: pd.DataFrame, cfg: AuditConfig) -> dict:
    small_id, small, big_id, big = (a_id, a, b_id, b) if len(a) <= len(b) else (b_id, b, a_id, a)
    n_small = len(small)
    left, right = _group_entries(small), _group_entries(big)
    m = pd.DataFrame(_match_grouped(left, right, cfg.match_window_ms), columns=["coin", "side", "ts", "sz", "ts_b", "sz_b"])
    matched = len(m)
    null = float(np.mean([len(_match_grouped(left, right, cfg.match_window_ms, s * DAY_MS))
                          for s in cfg.null_shifts_days])) if matched else 0.0
    excess = (matched - null) / n_small if n_small else 0.0
    lag_consistency, median_lag_s, size_ratio_cv, leader = 0.0, np.nan, np.nan, ""
    if matched:
        lags = (m["ts_b"] - m["ts"]).to_numpy()  # >0: big wallet entered after small wallet
        nz = lags[lags != 0]
        if len(nz):
            pos = float((nz > 0).mean())
            lag_consistency = max(pos, 1 - pos)
            leader = small_id if pos >= 0.5 else big_id
        median_lag_s = float(np.median(np.abs(lags))) / 1000
        ratio = (m["sz_b"] / m["sz"]).to_numpy()
        ratio = ratio[np.isfinite(ratio) & (ratio > 0)]
        if len(ratio) > 1:
            lr = np.log(ratio)
            size_ratio_cv = float(np.std(lr))  # spread of log size ratio; low = consistent scaling
    enough = matched >= cfg.min_matches and excess >= cfg.min_mirror_excess
    sizing_support = np.isfinite(size_ratio_cv) and size_ratio_cv <= 0.30
    leader_follower = enough and sizing_support and lag_consistency >= cfg.min_lag_consistency
    co_follower = enough and sizing_support and excess >= cfg.min_cofollow_excess
    is_copy = leader_follower or co_follower
    link_type = "leader_follower" if leader_follower else ("co_follower" if co_follower else "")
    return {
        "wallet_a": small_id, "wallet_b": big_id, "n_small": n_small,
        "matched": matched, "chance_matched": round(null, 2),
        "mirror_excess": round(excess, 4), "lag_consistency": round(lag_consistency, 4),
        "median_lag_s": median_lag_s, "log_size_ratio_sd": size_ratio_cv,
        "likely_leader": leader if leader_follower else "", "copy_link": bool(is_copy),
        "link_type": link_type,
    }


def detect_copy_links(decisions: pd.DataFrame, cfg: AuditConfig) -> pd.DataFrame:
    by_trader = {t: g for t, g in decisions.groupby("trader_id")}
    coins = {t: set(g["coin"]) for t, g in by_trader.items()}
    rows = []
    for a, b in combinations(sorted(by_trader), 2):
        if not coins[a] & coins[b]:
            continue
        rows.append(pair_stats(a, by_trader[a], b, by_trader[b], cfg))
    cols = ["wallet_a", "wallet_b", "n_small", "matched", "chance_matched", "mirror_excess",
            "lag_consistency", "median_lag_s", "log_size_ratio_sd", "likely_leader", "copy_link", "link_type"]
    return pd.DataFrame(rows, columns=cols).sort_values("mirror_excess", ascending=False, ignore_index=True)


def build_clusters(traders: list[str], pairs: pd.DataFrame) -> pd.DataFrame:
    parent = {t: t for t in traders}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for _, r in pairs[pairs["copy_link"]].iterrows():
        ra, rb = find(r["wallet_a"]), find(r["wallet_b"])
        if ra != rb:
            parent[rb] = ra
    roots = {t: find(t) for t in traders}
    # stable, readable cluster ids
    order = {root: f"C{i:03d}" for i, root in enumerate(sorted(set(roots.values())))}
    df = pd.DataFrame({"trader_id": traders, "cluster_id": [order[roots[t]] for t in traders]})
    size = df.groupby("cluster_id")["trader_id"].transform("size")
    df["cluster_size"] = size
    df["vote_weight"] = 1.0 / size
    return df.sort_values(["cluster_size", "cluster_id"], ascending=[False, True], ignore_index=True)


# ------------------------------------------------------------ exposure layer

def cluster_exposure_corr(decisions: pd.DataFrame, clusters: pd.DataFrame, cfg: AuditConfig) -> pd.DataFrame:
    if decisions.empty: return pd.DataFrame(dtype=float)
    d = decisions.merge(clusters[["trader_id", "cluster_id"]], on="trader_id")
    d["bucket"] = (d["ts"] // cfg.exposure_bucket_ms).astype("int64")
    d["sign"] = np.where(d["side"] == "long", 1.0, -1.0)
    # each cluster contributes its average direction per coin-bucket
    s = d.groupby(["cluster_id", "coin", "bucket"])["sign"].mean().reset_index()
    s["key"] = s["coin"] + "|" + s["bucket"].astype(str)
    mat = s.pivot_table(index="cluster_id", columns="key", values="sign", fill_value=0.0)
    if len(mat) < 2:
        return pd.DataFrame(np.ones((len(mat), len(mat))), index=mat.index, columns=mat.index)
    with np.errstate(invalid="ignore", divide="ignore"):
        r = np.corrcoef(mat.to_numpy())
    r = np.array(r, copy=True)
    np.fill_diagonal(r, 1.0)
    return pd.DataFrame(r, index=mat.index, columns=mat.index)


def effective_n(corr: np.ndarray, weights: np.ndarray | None = None) -> float:
    """N_eff = (sum w)^2 / (w' R w), with negative correlations clipped to 0."""
    k = corr.shape[0]
    if k == 0:
        return 0.0
    w = np.ones(k) if weights is None else np.asarray(weights, float)
    r = np.clip(np.where(np.isfinite(corr), corr, 1.0), 0.0, 1.0)
    denom = float(w @ r @ w)
    return float(w.sum() ** 2 / denom) if denom > 0 else 0.0


# ----------------------------------------------------------- consensus layer

def consensus_events(decisions: pd.DataFrame, clusters: pd.DataFrame, corr: pd.DataFrame,
                     cfg: AuditConfig, min_raw_votes: int = 2) -> pd.DataFrame:
    d = decisions.merge(clusters[["trader_id", "cluster_id"]], on="trader_id") if not decisions.empty else decisions.assign(cluster_id=pd.Series(dtype=str))
    d = d.sort_values(["coin", "side", "ts"], ignore_index=True)
    event_ids = np.empty(len(d), dtype=np.int64)
    eid, start, prev_key = -1, None, None
    for i, (coin, side, ts) in enumerate(zip(d["coin"], d["side"], d["ts"])):
        key = (coin, side)
        if key != prev_key or ts - start > cfg.event_window_ms:
            eid += 1
            start, prev_key = ts, key
        event_ids[i] = eid
    d["event_id"] = event_ids
    rows = []
    for e, g in d.groupby("event_id"):
        traders = g["trader_id"].unique()
        if len(traders) < min_raw_votes:
            continue
        cl = sorted(g["cluster_id"].unique())
        sub = corr.reindex(index=cl, columns=cl).to_numpy(copy=True)
        np.fill_diagonal(sub, 1.0)
        rows.append({
            "event_id": int(e), "coin": g["coin"].iat[0], "side": g["side"].iat[0],
            "start_ts": int(g["ts"].min()), "end_ts": int(g["ts"].max()),
            "raw_votes": int(len(traders)), "cluster_votes": int(len(cl)),
            "effective_votes": round(effective_n(sub), 3),
            "first_wallet": g.loc[g["ts"].idxmin(), "trader_id"],
            "evidence_ids": ";".join(g["evidence_id"].astype(str)),
        })
    cols = ["event_id", "coin", "side", "start_ts", "end_ts", "raw_votes", "cluster_votes",
            "effective_votes", "first_wallet", "evidence_ids"]
    return pd.DataFrame(rows, columns=cols).sort_values("raw_votes", ascending=False, ignore_index=True)


# ------------------------------------------------------------------- driver

def run_audit(decisions: pd.DataFrame, cfg: AuditConfig | None = None) -> AuditResult:
    cfg = cfg or AuditConfig()
    traders = sorted(decisions["trader_id"].unique())
    pairs = detect_copy_links(decisions, cfg)
    clusters = build_clusters(traders, pairs)
    corr = cluster_exposure_corr(decisions, clusters, cfg)
    events = consensus_events(decisions, clusters, corr, cfg)
    n_clusters = clusters["cluster_id"].nunique()
    summary = {
        "wallets": len(traders),
        "decisions": int(len(decisions)),
        "mode": "retrospective_diagnostic_not_prediction",
        "pairs_tested": int(len(pairs)),
        "copy_links": int(pairs["copy_link"].sum()) if len(pairs) else 0,
        "clusters": int(n_clusters),
        "multi_wallet_clusters": int((clusters.groupby("cluster_id").size() > 1).sum()),
        "effective_independent_sources": round(effective_n(corr.to_numpy()), 2) if len(corr) else 0.0,
        "mean_cluster_correlation": round(float(
            corr.to_numpy()[np.triu_indices(len(corr), 1)].mean()), 4) if len(corr) > 1 else None,
        "consensus_events": int(len(events)),
        "events_where_copies_inflated_votes": int((events["raw_votes"] > events["cluster_votes"]).sum())
        if len(events) else 0,
    }
    return AuditResult(pairs, clusters, corr, events, summary)
