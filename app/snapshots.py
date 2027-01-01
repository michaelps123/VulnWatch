"""Read-only whole-snapshot comparisons. Each feed has an independent clock."""
from contextlib import closing
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile,ZIP_DEFLATED
import argparse,json
import pandas as pd
import csv_export
from vulnerability_data import connect,utcnow
from trends_analytics import manifest,query

def inspect(db):
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='refresh_run'").fetchone():
        raw,completed=db.execute('SELECT plan,completed FROM refresh_run').fetchone()
        if not completed: raise ValueError('Unfinished refresh')
        expected=[(r['kind'],r['sha256'],r['snapshot_date']) for r in json.loads(raw)]
        if expected!=db.execute('SELECT kind,sha256,snapshot_date FROM sources ORDER BY id').fetchall():
            raise ValueError('Manifest mismatch')
    m=manifest(db)
    if (m.kind=='CVE').sum()!=1 or (m.kind=='KEV').sum()>1:
        raise ValueError('Expected one CVE snapshot and at most one KEV catalog')
    return m

def dates(m):
    return {k:max(m.loc[m.kind==k,'snapshot_date'],default=None) for k in ('CVE','KEV','EPSS','NVD')}

def coverage(db,m,d):
    total=db.execute('SELECT count(*) FROM cves').fetchone()[0]
    tests={'CVE':'SELECT count(*) FROM cves WHERE published IS NOT NULL',
           'Preferred CVSS':'SELECT count(*) FROM pref',
           'NVD':"SELECT count(DISTINCT cve_id) FROM scores JOIN cves USING(cve_id) WHERE role='NVD'",
           'KEV':'SELECT count(*) FROM kev JOIN cves USING(cve_id)',
           'EPSS':'SELECT count(*) FROM epss JOIN cves USING(cve_id) WHERE observed=?'}
    rows=[]
    for label,sql in tests.items():
        kind='CVE' if label=='Preferred CVSS' else label
        n=db.execute(sql,(d[kind],) if kind=='EPSS' else ()).fetchone()[0] if d[kind] else None
        rows.append(dict(source=label,latest=d[kind],files=int((m.kind==kind).sum()),published=total,
                         matched=n,pct=100*n/total if n is not None and total else None))
    return pd.DataFrame(rows).set_index('source')

def movement(db,old,new,threshold):
    sql='SELECT cve_id,probability,percentile FROM {}.epss WHERE observed=?'
    a=query(db,sql.format('prior'),(old,))
    b=query(db,sql.format('main'),(new,))
    f=a.merge(b,on='cve_id',how='outer',suffixes=('_before','_after'),validate='one_to_one')
    x,y=f.probability_before,f.probability_after
    f['delta_pp']=((y-x)*100).round(10)
    f['movement']='unchanged'
    for mask,label in [(y>x,'up'),(y<x,'down'),(x.isna(),'entered'),(y.isna(),'exited')]:
        f.loc[mask,'movement']=label
    f['crossing']=''
    f.loc[(x<threshold)&(y>=threshold),'crossing']='up'
    f.loc[(x>=threshold)&(y<threshold),'crossing']='down'
    return f

def compare(before,after,threshold=.1,old_day=None,new_day=None,skip_epss=False):
    if not 0<=threshold<=1: raise ValueError('Threshold must be between zero and one')
    with closing(connect(before,True)) as a,closing(connect(after,True)) as b:
        for db in (a,b): db.execute('BEGIN')
        am,bm=inspect(a),inspect(b)
        ad,bd=dates(am),dates(bm)
        if ad['CVE']>bd['CVE']: raise ValueError('CVE snapshots are reversed')
        info=dict(generated=utcnow(),before=ad,after=bd,threshold=threshold)
        out={'sources_before':am,'sources_after':bm}
        b.execute('ATTACH DATABASE ? AS prior',(Path(before).resolve().as_uri()+'?mode=ro',))
        for db in (a,b):
            db.execute('CREATE TEMP TABLE pref AS SELECT * FROM preferred')
            db.execute('CREATE UNIQUE INDEX pref_id ON pref(cve_id)')
        cov=coverage(a,am,ad).add_suffix('_before').join(coverage(b,bm,bd).add_suffix('_after'))
        cov['change_pp']=cov.pct_after-cov.pct_before
        out['coverage']=cov.reset_index()
        out['publications']=query(b,"""SELECT n.cve_id,n.published,n.cna,p.score,p.severity,
            CASE WHEN n.published IS NULL THEN 'undated'
                 WHEN n.published<? THEN 'backfill'
                 WHEN n.published<? THEN 'new publication' ELSE 'outside cutoff' END category
            FROM main.cves n LEFT JOIN prior.cves o USING(cve_id) LEFT JOIN pref p USING(cve_id)
            WHERE o.cve_id IS NULL ORDER BY n.published,n.cve_id""",(ad['CVE'],bd['CVE']))
        out['absent_cves']=query(b,'SELECT o.cve_id,o.published FROM prior.cves o LEFT JOIN main.cves n USING(cve_id) WHERE n.cve_id IS NULL')
        # Use the identical preferred policy on both sides, including unscored CVEs.
        b.execute('CREATE TEMP TABLE oldpref AS SELECT * FROM prior.preferred')
        b.execute('CREATE UNIQUE INDEX old_id ON oldpref(cve_id)')
        out['scores']=query(b,"""SELECT n.cve_id,n.published,n.cna,
            o.score score_before,p.score score_after,round(p.score-o.score,1) delta,
            coalesce(o.severity,'Unscored') severity_before,coalesce(p.severity,'Unscored') severity_after,
            o.version version_before,p.version version_after,o.role role_before,p.role role_after,
            o.provider provider_before,p.provider provider_after,o.vector vector_before,p.vector vector_after,
            CASE WHEN o.score IS NULL THEN 'first score' WHEN p.score IS NULL THEN 'lost score'
                 WHEN o.role IS NOT p.role OR o.provider IS NOT p.provider OR o.version IS NOT p.version THEN 'provider or version changed'
                 WHEN o.score IS NOT p.score THEN 'revised score' ELSE 'vector only' END category
            FROM main.cves n JOIN prior.cves c USING(cve_id)
            LEFT JOIN oldpref o USING(cve_id) LEFT JOIN pref p USING(cve_id)
            WHERE o.score IS NOT p.score OR o.version IS NOT p.version OR o.role IS NOT p.role
            OR o.provider IS NOT p.provider OR o.vector IS NOT p.vector OR o.severity IS NOT p.severity ORDER BY n.cve_id""")
        info['kev_status']='missing catalog'
        if ad['KEV'] and bd['KEV']:
            if ad['KEV']<=bd['KEV']:
                info['kev_status']='same date' if ad['KEV']==bd['KEV'] else 'compared'
                out['kev']=query(b,"""SELECT n.cve_id,n.added,n.vendor,n.product,n.ransomware,'added' change
                    FROM main.kev n LEFT JOIN prior.kev o USING(cve_id) WHERE o.cve_id IS NULL
                    UNION ALL SELECT o.cve_id,o.added,o.vendor,o.product,o.ransomware,'removed'
                    FROM prior.kev o LEFT JOIN main.kev n USING(cve_id) WHERE n.cve_id IS NULL ORDER BY 2""")
            else: info['kev_status']='catalog dates reversed'
        old_day=old_day or ad['EPSS']
        new_day=new_day or bd['EPSS']
        info['epss_status']='missing observation'
        if old_day and new_day and not skip_epss:
            if old_day>new_day: info['epss_status']='observation dates reversed'
            else:
                models=[]
                for db,day in ((a,old_day),(b,new_day)):
                    row=db.execute('SELECT model FROM epss WHERE observed=? LIMIT 1',(day,)).fetchone()
                    if not row: raise ValueError(f'Unavailable EPSS date {day}')
                    models.append(row[0])
                info.update(epss_days=[old_day,new_day],models=models,epss_status='same date' if old_day==new_day else 'compared')
                out['epss']=movement(b,old_day,new_day,threshold)
        return info,out

def summary(info,out):
    s=out['scores']
    numeric=s.dropna(subset=['score_before','score_after'])
    result=dict(publications=out['publications'].category.value_counts().to_dict(),
                absent_cves=len(out['absent_cves']),scores=s.category.value_counts().to_dict(),
                numeric_changes=int((numeric.score_before!=numeric.score_after).sum()),
                severity_band_changes=int((numeric.severity_before!=numeric.severity_after).sum()))
    if 'kev' in out: result['kev']=out['kev'].change.value_counts().to_dict()
    if 'epss' in out:
        e=out['epss']
        result['epss']=e.movement.value_counts().to_dict()
        result['threshold_crossings']=e.loc[e.crossing!='','crossing'].value_counts().to_dict()
    return {**info,**result}

def bundle(info,out):
    buf=BytesIO()
    with ZipFile(buf,'w',ZIP_DEFLATED,compresslevel=3) as z:
        csv_export.mark(z)
        z.writestr('summary.json',json.dumps(summary(info,out),indent=2))
        for name,frame in out.items():
            z.writestr(name+'.csv',csv_export.export(frame))
    return buf.getvalue()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('before','after','output'): p.add_argument(k)
    p.add_argument('--threshold',type=float,default=.1)
    p.add_argument('--old-day')
    p.add_argument('--new-day')
    args=p.parse_args()
    if Path(args.output).exists(): raise FileExistsError(args.output)
    info,frames=compare(args.before,args.after,args.threshold,args.old_day,args.new_day)
    data=bundle(info,frames)
    with open(args.output,'xb') as f: f.write(data)
    print(json.dumps(summary(info,frames),indent=2))
