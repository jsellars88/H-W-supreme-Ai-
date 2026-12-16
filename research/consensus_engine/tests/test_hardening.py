import json
import numpy as np
import pandas as pd
import pytest
from consensus_engine.schema import to_decisions, empty_fills
from consensus_engine.harvester import normalize, fetch_wallet_fills
from consensus_engine.independence import _match, effective_n, run_audit, AuditConfig, pair_stats
from consensus_engine.governed import replay, verify_ledger
from consensus_engine.synthetic import make_dataset

def reversal(**kw):
    return dict(coin='BTC',px='100',sz='3',fee='.30',closedPnl='2',dir='Long > Short',startPosition='1',time=100,oid=1,tid=2,hash='abc') | kw

def test_reversal():
    d=normalize('x',[reversal()]); assert d.sz.tolist()==[1,2]; assert d.fee.sum()==pytest.approx(.3); assert d.closed_pnl.tolist()==[2,0]

def test_short_reversal():
    d=normalize('x',[reversal(dir='Short > Long',startPosition='-2')]); assert d.sz.tolist()==[2,1]; assert d.side.tolist()==['short','long']

def test_bad_reversal():
    with pytest.raises(ValueError): normalize('x',[reversal(startPosition='-1')])

def test_match_unique():
    a=pd.DataFrame(dict(coin=['BTC']*3,side=['long']*3,ts=[1,2,3],sz=[1]*3)); assert len(_match(a,a.iloc[:1],10))==1

def test_unknown_dependence():
    assert effective_n(np.array([[1,np.nan],[np.nan,1]]))==1

def test_empty():
    assert run_audit(to_decisions(empty_fills())).summary['wallets']==0

def test_no_partial_fill_lookahead():
    d=normalize('x',[reversal(dir='Open Long'),reversal(dir='Open Long',time=200,tid=3,sz='9')]); o=to_decisions(d); assert o.sz.tolist()==[3]; assert o.timestamp_kind.tolist()==['exchange_execution']

def test_block_network():
    with pytest.raises(PermissionError): fetch_wallet_fills('x',0,1)

def test_rights(tmp_path):
    p=tmp_path/'ledger'; replay(normalize('x',[reversal()]),100,1000,p); assert verify_ledger(p)[0]['payload']['reason']=='SOURCE_RIGHTS_UNVERIFIED'

def test_shared_shock_not_copy():
    # Same shock timestamps but independent sizing; not proof of independence.
    rng=np.random.default_rng(8); ts=np.arange(50)*3600000+1000000
    a=pd.DataFrame(dict(coin='BTC',side='long',ts=ts,sz=rng.lognormal(0,1,50)))
    b=a.assign(ts=ts+3000,sz=rng.lognormal(0,1,50))
    assert not pair_stats('a',a,'b',b,AuditConfig())['copy_link']

def test_frozen_replay_and_ledger(tmp_path):
    f,_=make_dataset(days=5,n_independent=2,n_followers=2)
    cut=1760000000000+3*86400000; end=cut+2*86400000
    p,q=tmp_path/'a',tmp_path/'b'; a=replay(f,cut,end,p); b=replay(f.loc[f.ts<end],cut,end,q)
    assert len(a)>0; pd.testing.assert_frame_equal(a,b)
    assert set(a.status)<= {'REFUSE','HOLD'}
    assert len(verify_ledger(p))==len(a)
    first=json.loads(p.read_text().splitlines()[0]); first['payload']['reason']='tampered'; p.write_text(json.dumps(first)+'\n')
    with pytest.raises(ValueError): verify_ledger(p)

def test_future_data_does_not_change_earlier_scores(tmp_path):
    f,_=make_dataset(days=5,n_independent=2,n_followers=2)
    cut=1760000000000+3*86400000; end=cut+86400000; end2=end+86400000
    a=replay(f,cut,end,tmp_path/'a'); b=replay(f,cut,end2,tmp_path/'b')
    assert len(a)>0
    pd.testing.assert_frame_equal(a,b.loc[b.score_at_ms<=end].reset_index(drop=True))
