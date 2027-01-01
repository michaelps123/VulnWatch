"""Read-only reconciliation of a v0.4 snapshot."""
import json, sys
from contextlib import closing
from vulnerability_data import connect, sha

def audit(db):
    if db.execute('pragma quick_check').fetchall()!=[('ok',)] or db.execute('pragma foreign_key_check').fetchone():
        raise ValueError('SQLite consistency failure')
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='refresh_run'").fetchone():
        rows=json.loads(db.execute('SELECT plan FROM refresh_run').fetchone()[0])
        if [(r['kind'],r['path'],r['sha256'],r['snapshot_date']) for r in rows]!=db.execute(
                'SELECT kind,path,sha256,snapshot_date FROM sources ORDER BY id').fetchall():
            raise ValueError('Pinned manifest mismatch')
        for sid,details in db.execute("SELECT id,details FROM sources WHERE kind='NVD'"):
            if db.execute('SELECT count(*) FROM nvd_ids WHERE source_id=?',(sid,)).fetchone()[0]!=json.loads(details)['records']:
                raise ValueError('NVD record count mismatch')
        for sid,d,details in db.execute("SELECT id,snapshot_date,details FROM sources WHERE kind='EPSS'"):
            stats=json.loads(details)
            cache=db.execute('SELECT observed,model,length(probabilities) FROM epss_sorted WHERE source_id=?',(sid,)).fetchone()
            if cache!=(d,stats['model'],8*stats['rows']): raise ValueError('EPSS cache mismatch')
    counts={}
    for table in ('cves','products','scores','epss','kev'):
        counts[table]=dict(db.execute(f'select source_id,count(*) from {table} group by source_id'))
    for sid,kind,path,digest,details in db.execute('select id,kind,path,sha256,details from sources'):
        from library_paths import resolve
        if sha(resolve(path,digest))!=digest: raise ValueError(f'Hash mismatch {path}')
        stats=json.loads(details)
        expected={'CVE':{'cves':'published','products':'product_rows','scores':'score_rows'},'NVD':{'scores':'score_rows'},'KEV':{'kev':'rows'},'EPSS':{'epss':'rows'}}[kind]
        for table,rows in counts.items():
            if rows.pop(sid,0)!=(stats[expected[table]] if table in expected else 0):
                raise ValueError(f'Count mismatch {table} {path}')
        print(kind,path,details)
    if any(counts.values()): raise ValueError('Unattributed data')
if __name__=='__main__':
    with closing(connect(sys.argv[1],True)) as db: audit(db)
