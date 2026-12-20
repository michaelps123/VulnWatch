"""Reuse verified EPSS observations in an isolated copy. Never edit a published database."""
from contextlib import closing
from pathlib import Path
from platform_io import publish_new,peak
import json,os,tempfile
from refresh import freeze,verify
from vulnerability_data import connect,build,import_epss,import_nvd,import_kev,utcnow
from epss_cache import prepare
from audit import audit

def key(r):
    return r['kind'],r['snapshot_date'],r['sha256']

def compatible(previous,rows):
    old={key(r) for r in previous if r['kind']=='EPSS'}
    if not old: return False
    shared=old.intersection(key(r) for r in rows)
    return bool(old and len(shared)*2>=len(old))

def update(old,target,rows,progress=print):
    target=Path(target)
    previous=freeze(old)
    verify(rows)
    if not compatible(previous,rows): raise ValueError('Full rebuild required')
    target.parent.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        staged=Path(temp)/'current.sqlite'
        with closing(connect(old,True)) as src,closing(connect(staged)) as dst:
            src.backup(dst,pages=4096)
        if freeze(staged)!=previous: raise ValueError('Snapshot changed')
        same=key(rows[0])==key(previous[0])
        desired={key(r):r for r in rows if r['kind']=='EPSS'}
        kept=[]
        if not same:
            progress('Updating the CVE catalog')
            base=Path(temp)/'catalog.sqlite'
            build(rows[0]['path'],base,rows[0]['snapshot_date'])
        with closing(connect(staged)) as db:
            db.execute('pragma cache_size=-65536')
            # Only the private stage can temporarily have dangling keys during table replacement.
            db.execute('pragma foreign_keys=off')
            if not same: db.execute('attach database ? as fresh',(str(base),))
            with db:
                db.execute('delete from refresh_run')
                db.execute('delete from kev')
                db.execute('drop table if exists nvd_ids')
                db.execute("delete from sources where kind in ('KEV','NVD')")
                if not same:
                    for table in ['products','scores','cves']:
                        db.execute(f'delete from main.{table}')
                        db.execute(f'insert into main.{table} select * from fresh.{table}')
                    db.execute("delete from main.sources where kind='CVE'")
                    db.execute('insert into main.sources select * from fresh.sources')
                else:
                    db.execute("delete from scores where role='NVD'")
                    db.execute("update sources set path=? where kind='CVE'",(rows[0]['path'],))
                for sid,d,h in db.execute("select id,snapshot_date,sha256 from sources where kind='EPSS' order by id").fetchall():
                    r=desired.pop(('EPSS',d,h),None)
                    if r:
                        db.execute('update sources set path=? where id=?',(r['path'],sid))
                        kept.append(r)
                    else:
                        db.execute('delete from epss where observed=?',(d,))
                        db.execute('delete from epss_sorted where source_id=?',(sid,))
                        db.execute('delete from sources where id=?',(sid,))
            db.execute('pragma foreign_keys=on')
            new=[r for r in rows[1:] if r['kind']!='EPSS' or key(r) in desired]
            plan=[rows[0],*kept,*new]
            if len(plan)!=len(rows): raise ValueError('Duplicate source')
            progress(f'Reusing {len(kept)} EPSS dates and importing {len(desired)}')
            with db: db.execute('insert into refresh_run values(?,?,NULL)',(json.dumps(plan).encode(),utcnow()))
            for r in new:
                path,d=r['path'],r['snapshot_date']
                if r['kind']=='EPSS':import_epss(db,path,d)
                elif r['kind']=='KEV':import_kev(db,path)
                elif r['kind']=='NVD':import_nvd(db,path,d)
                else: raise ValueError('Unknown feed')
            prepare(db)
            audit(db)
            with db: db.execute('update refresh_run set completed=?',(utcnow(),))
        if freeze(staged)!=plan: raise ValueError('Plan mismatch')
        publish_new(staged,target)
        return len(kept)

def supported(path):
    with closing(connect(path,True)) as db:
        names={r[0] for r in db.execute("select name from sqlite_master where type='table'")}
        return {'refresh_run','epss_sorted','ingest_features'}<=names and db.execute("select id from sources where kind='CVE'").fetchone()==(1,)
