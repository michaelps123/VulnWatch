"""Queries over the shared vulnerability snapshot. Counts always deduplicate CVEs."""
import pandas as pd
import numpy as np
from vulnerability_data import connect


def query(db, sql, params=()):
    return pd.read_sql_query(sql,db,params=params)


def select_cohort(db,start,end,cna=None,vendor=None,product=None,severity=None,version=None,auto_product=False,exact_id=None):
    """Inclusive publication dates. Vendor/product must match the same affected row."""
    filters=['c.published BETWEEN ? AND ?']; args=[start,end]
    if exact_id:
        filters.append('c.cve_id=?'); args.append(exact_id)
    if cna: filters.append('c.cna=?'); args.append(cna)
    if vendor or product:
        p=['a.cve_id=c.cve_id']
        if vendor: p.append('a.vendor=?'); args.append(vendor)
        if product and auto_product:
            from watch_match import clause
            condition,params=clause(db,{'targets':[dict(product=product,mode='Auto')]},'a.')
            p.append(condition)
            args.extend(params)
        elif product: p.append('a.product=?'); args.append(product)
        filters.append('EXISTS (SELECT 1 FROM products a WHERE '+' AND '.join(p)+')')
    if severity: filters.append("COALESCE(p.severity,'Unscored')=?"); args.append(severity)
    if version: filters.append('p.version=?'); args.append(version)
    db.execute('DROP TABLE IF EXISTS temp.selected')
    db.execute('CREATE TEMP TABLE selected(cve_id TEXT PRIMARY KEY,published TEXT,cna TEXT,version TEXT,score REAL,severity TEXT,role TEXT)')
    db.execute('INSERT INTO selected SELECT c.cve_id,c.published,c.cna,p.version,p.score,COALESCE(p.severity,\'Unscored\'),p.role FROM cves c LEFT JOIN scores p ON p.id=(SELECT s.id FROM scores s WHERE s.cve_id=c.cve_id AND s.role IN (\'CNA\',\'CISA_ADP\',\'ADP\') ORDER BY CASE s.role WHEN \'CNA\' THEN 0 WHEN \'CISA_ADP\' THEN 1 ELSE 2 END,s.version DESC,s.score DESC,s.id LIMIT 1) WHERE '+' AND '.join(filters),args)


def monthly(db):
    return query(db,"SELECT substr(published,1,7) month,severity,COUNT(*) count FROM selected GROUP BY 1,2 ORDER BY 1,2")


def versions(db):
    return query(db,"SELECT substr(published,1,7) month,COALESCE(version,'Unscored') version,COUNT(*) count FROM selected GROUP BY 1,2 ORDER BY 1,2")


def available_versions(db):
    return query(db,"""SELECT substr(c.published,1,7) month,s.version,COUNT(DISTINCT c.cve_id) count
    FROM selected c JOIN scores s USING(cve_id) WHERE s.role!='NVD' GROUP BY 1,2 ORDER BY 1,2""")


def score_means(db):
    return query(db,"SELECT substr(published,1,7) month,version,AVG(score) mean_score,COUNT(*) scored FROM selected WHERE score IS NOT NULL GROUP BY 1,2 ORDER BY 1,2")


def pair_scores(db, comparison, version='3.1'):
    """Max score within same CVE, role and version; v3/v4 restricted to CNA."""
    if comparison=='CNA vs NVD': roles=('CNA','NVD'); versions=(version,version)
    elif comparison=='CNA vs CISA ADP': roles=('CNA','CISA_ADP'); versions=(version,version)
    elif comparison=='CNA v3.1 vs v4.0': roles=('CNA','CNA'); versions=('3.1','4.0')
    else: raise ValueError(comparison)
    return query(db,"""WITH a AS (SELECT s.cve_id,MAX(s.score) a FROM scores s JOIN selected c USING(cve_id)
    WHERE s.role=? AND s.version=? GROUP BY s.cve_id), b AS (SELECT s.cve_id,MAX(s.score) b FROM scores s JOIN selected c USING(cve_id)
    WHERE s.role=? AND s.version=? GROUP BY s.cve_id)
    SELECT c.cve_id,c.published,c.cna,a.a,b.b,ROUND(b.b-a.a,1) delta FROM selected c LEFT JOIN a USING(cve_id) LEFT JOIN b USING(cve_id)
    WHERE a.a IS NOT NULL OR b.b IS NOT NULL""",(roles[0],versions[0],roles[1],versions[1]))


def pair_summary(frame,version=None):
    p=frame.dropna(subset=['a','b']); d=p.delta
    return {'a_available':int(frame.a.notna().sum()),'b_available':int(frame.b.notna().sum()),'paired':len(p),
            'mean_delta':float(d.mean()) if len(p) else None,'mean_absolute':float(d.abs().mean()) if len(p) else None,
            'variance':float(d.var(ddof=0)) if len(p) else None,'exact_pct':float((d==0).mean()*100) if len(p) else None,
            'up_critical':None if version=='2.0' else int(((p.a<9)&(p.b>=9)).sum()),'down_critical':None if version=='2.0' else int(((p.a>=9)&(p.b<9)).sum())}


def kev_cohorts(db):
    return query(db,"""SELECT substr(c.published,1,7) month,COUNT(*) published,COUNT(k.cve_id) catalog_members,
     100.0*COUNT(k.cve_id)/COUNT(*) catalog_share FROM selected c LEFT JOIN kev k USING(cve_id) GROUP BY 1 ORDER BY 1""")


def epss_summary(db,threshold=0.1,scope='all'):
    if scope=='all':
        from epss_cache import summary
        cached=summary(db,threshold)
        if cached is not None: return cached
    rows=[]
    for observed,model in db.execute("SELECT snapshot_date,json_extract(details,'$.model') FROM sources WHERE kind='EPSS' ORDER BY snapshot_date"):
        if scope=='cohort':
            values=query(db,'SELECT e.probability FROM epss e JOIN selected c USING(cve_id) WHERE e.observed=? AND c.published<=?',(observed,observed)).probability.to_numpy()
            population=db.execute('SELECT COUNT(*) FROM selected WHERE published<=?',(observed,)).fetchone()[0]
        else:
            values=query(db,'SELECT probability FROM epss WHERE observed=?',(observed,)).probability.to_numpy(); population=None
        n=len(values)
        rows.append(dict(observed=observed,model=model,scored=n,eligible=population,coverage_pct=100*n/population if population else None,
                         mean=float(values.mean()) if n else None,median=float(np.median(values)) if n else None,
                         p90=float(np.quantile(values,.9)) if n else None,above_threshold=int((values>=threshold).sum()),expected=float(values.sum()) if n else None))
    return pd.DataFrame(rows)


def annual_aligned(month_counts, start, end):
    """Same Jan-through-month periods, only when complete calendar windows fit selected dates."""
    from datetime import date
    import calendar
    a,b=date.fromisoformat(start),date.fromisoformat(end)
    last=b.month if b.day==calendar.monthrange(b.year,b.month)[1] else b.month-1
    if last==0: return pd.DataFrame(columns=['year','count','period'])
    rows=[]
    for y in range(a.year,b.year+1):
        if date(y,1,1)<a or date(y,last,calendar.monthrange(y,last)[1])>b: continue
        n=month_counts[(month_counts.month>=f'{y}-01')&(month_counts.month<=f'{y}-{last:02d}')]['count'].sum()
        rows.append({'year':str(y),'count':int(n),'period':f'Jan–{calendar.month_abbr[last]}'})
    return pd.DataFrame(rows,columns=['year','count','period'])

def manifest(db):
    import json
    frame=query(db,'SELECT * FROM sources ORDER BY id')
    from library_paths import resolve
    frame['original_path']=frame.path
    frame['path']=[resolve(p,d) for p,d in zip(frame.path,frame.sha256)]
    frame['url']=None
    frame['retrieved_at']=None
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='refresh_run'").fetchone():
        raw,started,completed=db.execute('SELECT plan,started,completed FROM refresh_run').fetchone()
        frame['refresh_started']=started
        frame['refresh_completed']=completed
        for row in json.loads(raw):
            mask=(frame.sha256==row['sha256']) & (frame.kind==row['kind'])
            for key in ('url','retrieved_at'): frame.loc[mask,key]=row.get(key)
    return frame

# Cache immutable results only. Every page still owns its own SQLite connection.
from functools import lru_cache
from contextlib import closing
from pathlib import Path
import sqlite3

def snapshot_key(path):
    file=Path(path).resolve()
    def identity(p):
        s=p.stat()
        return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    wal=Path(str(file)+'-wal')
    return (str(file),identity(file),identity(wal) if wal.exists() else None)

@lru_cache(maxsize=8)
def filter_values(key,sql,args):
    with closing(connect(key[0],True)) as reader:
        return tuple(r[0] for r in reader.execute(sql,args) if r[0])

@lru_cache(maxsize=1)
def _selection_image(key,selection):
    # Serialize only the temporary table, never the snapshot or user settings.
    with closing(connect(key[0],True)) as reader:
        reader.execute('PRAGMA temp_store=MEMORY')
        select_cohort(reader,*selection)
        return reader.serialize(name='temp')

def load_selection(db,key,selection):
    # Managed releases publish immutable snapshots. Avoid caching an open WAL.
    if not hasattr(db,'deserialize') or key[2] is not None:
        return select_cohort(db,*selection)
    try:
        image=_selection_image(key,selection)
        db.execute("ATTACH ':memory:' AS filtered")
        db.deserialize(image,name='filtered')
    except (sqlite3.Error,AttributeError,MemoryError):
        select_cohort(db,*selection)
