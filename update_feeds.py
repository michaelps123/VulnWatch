"""Prepare a new input plan from an existing snapshot and an optional new local CVE ZIP."""
from datetime import date,timedelta,datetime,timezone
import argparse,re,json
from pathlib import Path
from acquire import capture,publish
from refresh import freeze,verify
from vulnerability_data import sha

def make(database,directory,through,archive=None,snapshot=None,base_plan=None):
    output=directory/'inputs.json'
    if output.exists(): raise FileExistsError(output)
    rows=freeze(database)
    if base_plan:
        offline=json.loads(base_plan.read_text())
        if [{k:v for k,v in r.items() if k!='path'} for r in rows]!=[{k:v for k,v in r.items() if k!='path'} for r in offline]:
            raise ValueError('Portable plan does not match the database')
        rows=offline
    today=datetime.now(timezone.utc).date()
    last=max(date.fromisoformat(r['snapshot_date']) for r in rows if r['kind']=='EPSS')
    if not last<=through<=today: raise ValueError('Invalid EPSS end date')
    if bool(archive)!=bool(snapshot): raise ValueError('Provide both archive and snapshot date')
    if archive:
        if not date.fromisoformat(rows[0]['snapshot_date'])<=snapshot<=today: raise ValueError('Invalid CVE date')
        rows[0]=dict(kind='CVE',path=str(archive.resolve()),sha256=sha(archive),snapshot_date=snapshot.isoformat(),url=None,retrieved_at=None)
    for i,r in enumerate(rows):
        if r['kind']=='KEV':
            rows[i]=capture(directory,'KEV','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','kev.json')
        if r['kind']=='NVD':
            name=Path(r['path']).name
            if not re.fullmatch(r'nvdcve-2[.]0-[0-9]{4}[.]json[.]gz',name): raise ValueError('Unrecognized NVD year file')
            rows[i]=capture(directory,'NVD','https://nvd.nist.gov/feeds/json/cve/2.0/'+name,name)
        if rows[i]['snapshot_date']<r['snapshot_date']: raise ValueError('Feed date regressed')
    while last<through:
        last+=timedelta(days=1)
        name=f'epss_scores-{last}.csv.gz'
        rows.append(capture(directory,'EPSS','https://epss.empiricalsecurity.com/'+name,name,last.isoformat()))
    verify(rows)
    directory.mkdir(parents=True,exist_ok=True)
    publish(output,rows)
    print(output,'CVE archive dated',rows[0]['snapshot_date'],'EPSS through',through)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('database',type=Path)
    p.add_argument('directory',type=Path)
    p.add_argument('through',type=date.fromisoformat)
    p.add_argument('--archive',type=Path)
    p.add_argument('--snapshot',type=date.fromisoformat)
    p.add_argument('--base-plan',type=Path)
    make(**vars(p.parse_args()))
