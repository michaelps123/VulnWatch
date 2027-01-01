"""Freeze a local input set, replay transactions, then publish without replacement."""
from platform_io import exclusive
import argparse,json,os,time
from contextlib import closing
from pathlib import Path
from platform_io import publish_new,peak
from datetime import datetime,date
from vulnerability_data import connect,sha,build,import_kev,import_epss,import_nvd,utcnow
from audit import audit

def freeze(dbpath):
    with closing(connect(dbpath,True)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='refresh_run'").fetchone():
            raw,completed=db.execute('SELECT plan,completed FROM refresh_run').fetchone()
            if not completed: raise ValueError('Unfinished refresh')
            rows=json.loads(raw)
            if [(r['kind'],r['sha256'],r['snapshot_date']) for r in rows]!=db.execute(
                    'SELECT kind,sha256,snapshot_date FROM sources ORDER BY id').fetchall():
                raise ValueError('Sources changed after refresh')
            return rows
        return [dict(kind=k,path=p,sha256=h,snapshot_date=d,url=None,retrieved_at=None)
                for k,p,h,d in db.execute('select kind,path,sha256,snapshot_date from sources order by id')]

def verify(rows):
    if not rows or rows[0]['kind']!='CVE' or sum(r['kind']=='CVE' for r in rows)!=1:
        raise ValueError('Expected one CVE archive first')
    for r in rows:
        if not Path(r['path']).is_absolute(): raise ValueError('Absolute source paths required')
        if date.fromisoformat(r['snapshot_date']).isoformat()!=r['snapshot_date']: raise ValueError('Invalid date')
        if r.get('url') or r.get('retrieved_at'):
            if not (r.get('url') or '').startswith('https://') or not r.get('retrieved_at'):
                raise ValueError('Require HTTPS URL and retrieval time together')
            if datetime.fromisoformat(r['retrieved_at']).utcoffset() is None:
                raise ValueError('Missing time zone')
        if r['kind'] not in ('CVE','KEV','EPSS','NVD') or sha(r['path'])!=r['sha256']:
            raise ValueError(f"Invalid input or hash mismatch: {r['path']}")

def replay(plan,target,base=None,progress=None):
    target=Path(target)
    target.parent.mkdir(parents=True,exist_ok=True)
    with exclusive(str(target)+'.lock'):
        if target.exists(): raise FileExistsError(target)
        raw=Path(plan).read_bytes()
        rows=json.loads(raw)
        if progress: progress('Verifying downloaded files')
        verify(rows)
        stage=Path(str(target)+'.partial')
        if not stage.exists():
            if base:
                with closing(connect(base,True)) as src:
                    if not src.execute("SELECT 1 FROM sqlite_master WHERE name='ingest_features' AND type='table'").fetchone():
                        raise ValueError('Rebuild the CVE base with v0.11 for CVSS 2.0 support')
                    if src.execute('select count(*) from sources').fetchone()[0]!=1:
                        raise ValueError('Require CVE-only base')
                    tmp=Path(str(stage)+'.copy')
                    with closing(connect(tmp)) as dest: src.backup(dest)
                    os.replace(tmp,stage)
            else:
                if progress: progress('Reading CVE records')
                build(rows[0]['path'],stage,rows[0]['snapshot_date'],progress=progress)
        with closing(connect(stage)) as db:
            db.execute('PRAGMA cache_size=-65536')
            db.execute('CREATE TABLE IF NOT EXISTS refresh_run(plan BLOB,started TEXT,completed TEXT)')
            saved=db.execute('SELECT plan FROM refresh_run').fetchone()
            if saved and saved[0]!=raw: raise ValueError('Different plan for unfinished refresh')
            if not saved:
                with db: db.execute('INSERT INTO refresh_run VALUES (?,?,NULL)',(raw,utcnow()))
            existing=db.execute('select kind,path,sha256,snapshot_date from sources order by id').fetchall()
            expected=[(r['kind'],str(Path(r['path']).resolve()),r['sha256'],r['snapshot_date']) for r in rows]
            if not existing or existing!=expected[:len(existing)]: raise ValueError('Source checkpoint mismatch')
            for i,(k,p,h,d) in enumerate(expected[len(existing):],len(existing)+1):
                if progress: progress(f'Importing {k} · {d} · file {i} of {len(expected)}')
                start=time.monotonic()
                if k=='KEV': import_kev(db,p)
                elif k=='EPSS': import_epss(db,p,d)
                else: import_nvd(db,p,d)
                print(k,d,round(time.monotonic()-start,2),'seconds'+peak(),flush=True)
            if db.execute('select kind,path,sha256,snapshot_date from sources order by id').fetchall()!=expected:
                raise ValueError('Imported source metadata mismatch')
            from epss_cache import prepare
            if progress: progress('Calculating EPSS trends')
            prepare(db)
            if progress: progress('Checking the completed search database')
            audit(db)
            with db: db.execute('UPDATE refresh_run SET completed=?',(utcnow(),))
        publish_new(stage,target)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['freeze','replay'])
    parser.add_argument('source')
    parser.add_argument('output')
    parser.add_argument('--base')
    parser.add_argument('--summarize-from',help='Create a local watchlist digest after a successful replay')
    args=parser.parse_args()
    if args.action=='freeze':
        from library_paths import resolve
        rows=[dict(r,path=resolve(r['path'],r['sha256'])) for r in freeze(args.source)]
        verify(rows)
        with open(args.output,'x') as f: json.dump(rows,f,indent=2)
    else:
        replay(args.source,args.output,args.base)
        if args.summarize_from:
            from digest import generate
            try: print('Summary saved',generate(args.summarize_from,args.output))
            except Exception as exc: raise SystemExit(f'Snapshot published. Summary failed: {exc}. Retry with digest.py.')
