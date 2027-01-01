"""Sorted probabilities allow exact arbitrary threshold counts without scanning each feed."""
import numpy as np
import pandas as pd

def prepare(db):
    with db:
        db.execute('''CREATE TABLE IF NOT EXISTS epss_sorted(
            source_id INTEGER PRIMARY KEY REFERENCES sources(id), observed TEXT UNIQUE,
            model TEXT, probabilities BLOB NOT NULL)''')
        for sid,observed in db.execute("SELECT id,snapshot_date FROM sources WHERE kind='EPSS'"):
            if db.execute('SELECT 1 FROM epss_sorted WHERE source_id=?',(sid,)).fetchone(): continue
            data=db.execute('SELECT probability,model FROM epss WHERE observed=?',(observed,))
            first=data.fetchone()
            if first is None: raise ValueError('Missing EPSS observations')
            values=np.fromiter((r[0] for r in db.execute('SELECT probability FROM epss WHERE observed=?',(observed,))),dtype='<f8')
            values.sort()
            db.execute('INSERT INTO epss_sorted VALUES (?,?,?,?)',(sid,observed,first[1],values.tobytes()))

def summary(db,threshold):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='epss_sorted'").fetchone(): return None
    if db.execute("SELECT 1 FROM sources WHERE kind='EPSS' AND id NOT IN (SELECT source_id FROM epss_sorted)").fetchone(): return None
    rows=[]
    for observed,model,blob in db.execute('SELECT observed,model,probabilities FROM epss_sorted ORDER BY observed'):
        v=np.frombuffer(blob,dtype='<f8')
        n=len(v)
        def quantile(q):
            pos=(n-1)*q
            i=int(pos)
            return v[i]+(v[min(i+1,n-1)]-v[i])*(pos-i)
        rows.append(dict(observed=observed,model=model,scored=n,eligible=None,coverage_pct=None,
                         mean=float(v.mean()),median=float(quantile(.5)),p90=float(quantile(.9)),
                         above_threshold=int(n-v.searchsorted(threshold)),expected=float(v.sum())))
    return pd.DataFrame(rows)
