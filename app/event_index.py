"""Build a compact event index from pinned inputs without changing the main snapshot."""
from pathlib import Path
from zipfile import ZipFile
import json, argparse
from datetime import date,timedelta
from vulnerability_data import connect,sha,open_text
from acquire import capture,publish
from nvd_stream import records

def fingerprint(db):
    return [list(r) for r in db.execute('select kind,snapshot_date,sha256 from sources order by id')]

def daily(path,day,ids):
    data={}
    with open_text(path) as stream:
        meta=dict(x.split(':',1) for x in stream.readline().strip().lstrip('#').split(','))
        if meta['score_date'][:10]!=day or stream.readline().strip()!='cve,epss,percentile':
            raise ValueError('Unexpected daily file')
        for line in stream:
            cid=line.partition(',')[0]
            if cid not in ids: continue
            p=float(line.split(',')[1])
            if cid in data or not 0<=p<=1: raise ValueError('Invalid EPSS observation')
            data[cid]=p
    if not data: raise ValueError('No KEV scores in daily archive')
    return dict(model=meta['model_version'],values=data)

def reconcile(db,root):
    paths={}
    for kind,path,digest in db.execute("select kind,path,sha256 from sources where kind in ('CVE','KEV','NVD')"):
        from library_paths import resolve
        path=resolve(path,digest)
        if sha(path)!=digest: raise ValueError(path)
        paths[Path(path).name if kind=='NVD' else kind]=(path,digest)
    issues={cid:dict(cve_id=cid,cna=cna,reserved=res,published=pub,added=added,days_early=int(days))
        for cid,cna,res,pub,added,days in db.execute("""select cve_id,cna,reserved,published,added,
        julianday(published)-julianday(added) from kev join cves using(cve_id) where published>added""")}
    catalog=json.loads(Path(paths['KEV'][0]).read_text(encoding='utf-8-sig'))['vulnerabilities']
    listings={r['cveID']:r['dateAdded'] for r in catalog}
    with ZipFile(paths['CVE'][0]) as z:
        for name in z.namelist():
            cid=name.rsplit('/',1)[-1].removesuffix('.json')
            if cid not in issues: continue
            raw=json.loads(z.read(name))
            m=raw['cveMetadata']
            row=issues[cid]
            if ('timestamp' in row or m['cveId']!=cid or m['datePublished'][:10]!=row['published']
                or listings[cid]!=row['added']): raise ValueError(cid)
            row.update(timestamp=m['datePublished'],cna_public=raw['containers']['cna'].get('datePublic'),
                       cve_sha256=paths['CVE'][1],kev_sha256=paths['KEV'][1])
    receipts=[]
    for year in sorted({cid.split('-')[1] for cid in issues}):
        name=f'nvdcve-2.0-{year}.json.gz'
        if name not in paths:
            r=capture(root/'nvd','NVD','https://nvd.nist.gov/feeds/json/cve/2.0/'+name,name)
            receipts.append(r)
            paths[name]=(r['path'],r['sha256'])
        path,digest=paths[name]
        with open_text(path) as stream:
            for obj in records(stream,{}):
                c=obj['cve']
                if c['id'] in issues:
                    issues[c['id']].update(nvd_published=c['published'],nvd_sha256=digest)
    for row in issues.values():
        if 'timestamp' not in row: raise ValueError(row['cve_id'])
        n=row.get('nvd_published','')[:10]
        row['nvd_timing']='Unavailable' if not n else ('By listing' if n<=row['added'] else 'After listing')
    return list(issues.values()),receipts

def build(database,root,output):
    from contextlib import closing
    with closing(connect(database,True)) as db:
        return build_index(db,root,output)

def build_index(db,root,output):
    ids={r[0] for r in db.execute('select cve_id from kev')}
    feeds={}
    for receipt in sorted((root/'daily').glob('*.receipt.json')):
        r=json.loads(receipt.read_text())
        d=r['snapshot_date']
        name=f'epss_scores-{d}.csv.gz'
        verified=capture(root/'daily','EPSS','https://epss.empiricalsecurity.com/'+name,name,d)
        if verified!=r or d in feeds: raise ValueError(d)
        feeds[d]=dict(source=r,**daily(r['path'],d,ids))
    print('Daily feeds',len(feeds),flush=True)
    issues,extra=reconcile(db,root)
    publish(output,dict(snapshot=fingerprint(db),feeds=feeds,issues=issues,nvd=extra))
    print('Reconciled',len(issues))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('database',type=Path)
    p.add_argument('root',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--start',type=date.fromisoformat)
    p.add_argument('--end',type=date.fromisoformat)
    args=p.parse_args()
    if args.output.exists(): p.error('Choose a new output path')
    if bool(args.start)!=bool(args.end) or (args.start and args.start>args.end):
        p.error('Provide an ordered start and end together')
    if args.start:
        base=connect(args.database,True)
        present={d for kind,d,_ in fingerprint(base) if kind=='EPSS'}
        for i in range((args.end-args.start).days+1):
            day=(args.start+timedelta(days=i)).isoformat()
            if day in present: continue
            name=f'epss_scores-{day}.csv.gz'
            capture(args.root/'daily','EPSS','https://epss.empiricalsecurity.com/'+name,name,day)
    build(args.database,args.root,args.output)
