"""Create a pinned refresh plan without writing to a database."""
import argparse,json,os,tempfile
from datetime import date,datetime,timezone
from pathlib import Path
from platform_io import publish_new,peak
from vulnerability_data import download,month_ends,open_text,sha,utcnow

def publish(path,data):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        temp=Path(f.name)
        json.dump(data,f,indent=2)
    try: publish_new(temp,path)
    finally: temp.unlink(missing_ok=True)

def capture(root,kind,url,name,snapshot=None):
    root.mkdir(parents=True,exist_ok=True)
    path=root/name
    receipt=root/(name+'.receipt.json')
    if receipt.exists():
        row=json.loads(receipt.read_text())
        if (row['url'],row['kind'],row['path'],row['sha256'])!=(url,kind,str(path.resolve()),sha(path)):
            raise ValueError(f'Capture conflict: {path}')
        if snapshot and snapshot!=row['snapshot_date']: raise ValueError('Different observation date')
        return row
    if path.exists(): raise ValueError(f'No receipt for {path}. Use a new capture directory.')
    download(url,path)
    retrieved=utcnow()
    if kind=='KEV':
        with open_text(path) as f: snapshot=json.load(f)['dateReleased'][:10]
    elif kind=='EPSS':
        with open_text(path) as f:
            meta=dict(part.split(':',1) for part in f.readline().strip().lstrip('#').split(',') if ':' in part)
        if snapshot and snapshot<'2022-02-04' and not meta.get('score_date'):
            with open_text(path) as f:
                if f.readline().strip() not in ('cve,epss','cve,epss,percentile'): raise ValueError('Unexpected legacy EPSS header')
        elif meta.get('score_date','')[:10]!=snapshot: raise ValueError('Wrong EPSS observation date')
    elif kind=='NVD': snapshot=retrieved[:10]
    row=dict(kind=kind,path=str(path.resolve()),sha256=sha(path),snapshot_date=snapshot,
             url=url,retrieved_at=retrieved)
    publish(receipt,row)
    return row

def main():
    p=argparse.ArgumentParser()
    p.add_argument('archive',type=Path)
    p.add_argument('directory',type=Path)
    p.add_argument('--snapshot',type=date.fromisoformat,required=True)
    p.add_argument('--start',required=True)
    p.add_argument('--end',required=True)
    p.add_argument('--years',nargs='+',type=int,required=True)
    a=p.parse_args()
    root=a.directory.resolve()
    output=root/'inputs.json'
    if output.exists(): raise FileExistsError(output)
    for month in (a.start,a.end):
        if date.fromisoformat(month+'-01').isoformat()[:7]!=month: p.error('Use YYYY-MM')
    dates=list(month_ends(a.start,a.end))
    if not dates or dates[-1]>datetime.now(timezone.utc).date().isoformat(): p.error('Invalid month range')
    rows=[dict(kind='CVE',path=str(a.archive.resolve()),sha256=sha(a.archive),
               snapshot_date=a.snapshot.isoformat(),url=None,retrieved_at=None)]
    rows.append(capture(root,'KEV','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','kev.json'))
    for d in dates:
        name=f'epss_scores-{d}.csv.gz'
        rows.append(capture(root,'EPSS','https://epss.empiricalsecurity.com/'+name,name,d))
    for year in sorted(set(a.years)):
        name=f'nvdcve-2.0-{year}.json.gz'
        rows.append(capture(root,'NVD','https://nvd.nist.gov/feeds/json/cve/2.0/'+name,name))
    publish(output,rows)

if __name__=='__main__': main()
