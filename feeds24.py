"""Public feeds, dated observations and independent recent NVD headlines."""
import json, re, shutil, tempfile, urllib.request, gzip, os
from datetime import datetime, timezone, date, timedelta
from pathlib import Path
from zipfile import ZipFile
from acquire import capture,publish
from vulnerability_data import sha,utcnow,month_ends,download,CVE
from nvd_stream import records

FIRST=date(2021,4,14)
PROFILES=['Standard','Essential','Research','Custom','Compact']
def today():
    return datetime.now(timezone.utc).date()

def days(profile,end,start=None):
    if profile not in PROFILES or end<FIRST: raise ValueError('Unsupported EPSS selection')
    begin={'Compact':end,'Essential':end,'Standard':max(FIRST,end-timedelta(days=89)),'Research':FIRST,'Custom':start}[profile]
    if not begin or not FIRST<=begin<=end: raise ValueError('Choose a valid EPSS start date')
    result={(begin+timedelta(days=i)).isoformat() for i in range((end-begin).days+1)}
    if profile=='Standard':
        result.update(d for d in month_ends('2021-04',end.strftime('%Y-%m')) if d<=end.isoformat())
    return sorted(result)

def cve(root):
    api='https://api.github.com/repos/CVEProject/cvelistV5/releases/latest'
    with urllib.request.urlopen(api,timeout=45) as f: release=json.load(f)
    asset=next((a for a in release['assets'] if re.fullmatch(r'\d{4}-\d\d-\d\d_all_CVEs_at_midnight\.zip(?:\.zip)?',a['name'])),None)
    if not asset: raise ValueError('No full CVE archive in the latest release')
    url=asset['browser_download_url']
    if not url.startswith('https://github.com/CVEProject/cvelistV5/releases/download/'): raise ValueError('Unexpected CVE release URL')
    digest=asset.get('digest') or ''
    if not re.fullmatch('sha256:[a-f0-9]{64}',digest): raise ValueError('Missing archive checksum')
    folder=root/digest[7:]
    folder.mkdir(parents=True,exist_ok=True)
    path=folder/'cves.zip'
    meta=folder/'receipt.json'
    if meta.exists():
        row=json.loads(meta.read_text())
        if sha(path)!=row['sha256'] or row['outer_sha256']!=digest[7:]: raise ValueError('CVE archive changed')
        return row
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        outer=Path(tmp)/'outer.zip'
        with urllib.request.urlopen(url,timeout=180) as f,outer.open('wb') as out: shutil.copyfileobj(f,out)
        if 'sha256:'+sha(outer)!=digest: raise ValueError('CVE download checksum mismatch')
        with ZipFile(outer) as archive:
            inner=[n for n in archive.namelist() if n.endswith('.zip')]
            if len(inner)==1:
                with archive.open(inner[0]) as f,path.open('wb') as out: shutil.copyfileobj(f,out)
            elif not inner: os.replace(outer,path)
            else: raise ValueError('Ambiguous CVE archive')
    row=dict(kind='CVE',path=str(path.resolve()),url=url,snapshot_date=asset['name'][:10],sha256=sha(path),outer_sha256=digest[7:],retrieved_at=utcnow())
    publish(meta,row)
    return row

def instant(value):
    parsed=datetime.fromisoformat(value)
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

def recent(folder):
    name='nvdcve-2.0-recent.json.gz'
    url='https://nvd.nist.gov/feeds/json/cve/2.0/'+name
    path=folder/name
    download(url,path)
    meta={}; items={}
    with gzip.open(path,'rt') as f:
        for obj in records(f,meta):
            v=obj['cve']; cid=v['id']
            if not CVE.fullmatch(cid) or v.get('vulnStatus')=='Rejected': continue
            desc=next((d['value'] for d in v.get('descriptions',[]) if d['lang']=='en'),'')
            items[cid]=[instant(v['published']).isoformat(),cid,desc]
    return dict(asof=instant(meta['timestamp']).isoformat(),url=url,sha256=sha(path),retrieved=utcnow(),items=sorted(items.values(),reverse=True))

def window(data,hours,now):
    return [r for r in data['items'] if now-timedelta(hours=hours)<=instant(r[0])<=now]

def prepare(root,cfg,progress=print):
    root=root.resolve()
    end=today()-timedelta(days=1)
    dates=days(cfg['profile'],end,date.fromisoformat(cfg['start']))
    progress('Checking the latest CVE archive')
    archive=cve(root/'cve')
    folder=root/'daily'/today().isoformat()
    progress('Checking CISA KEV')
    rows=[archive,capture(folder,'KEV','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','kev.json')]
    for year in ([] if cfg['profile']=='Compact' else cfg['years']):
        progress(f'Checking NVD {year}')
        name=f'nvdcve-2.0-{int(year)}.json.gz'
        rows.append(capture(folder,'NVD','https://nvd.nist.gov/feeds/json/cve/2.0/'+name,name))
    previous={}
    if cfg.get('active'):
        from refresh import freeze
        previous={r['snapshot_date']:r for r in freeze(Path(cfg['active'])/'runs/latest.sqlite') if r['kind']=='EPSS'}
    for i,d in enumerate(dates,1):
        progress(f'EPSS {i} of {len(dates)} · {d}')
        name=f'epss_scores-{d}.csv.gz'
        cached=previous.get(d)
        if cached and Path(cached['path']).is_file() and sha(cached['path'])==cached['sha256']:
            rows.append(cached)
            continue
        rows.append(capture(root/'epss','EPSS','https://epss.empiricalsecurity.com/'+name,name,d))
    return rows
