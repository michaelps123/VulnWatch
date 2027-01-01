"""Public feeds, dated observations and independent recent NVD headlines."""
import urllib.error
import json, re, shutil, tempfile, urllib.request, os
from datetime import datetime, timezone, date, timedelta
from pathlib import Path
from zipfile import ZipFile
from acquire import capture,publish
from vulnerability_data import sha,utcnow,month_ends,download,CVE,open_text
from nvd_stream import records

FIRST=date(2021,4,14)
PROFILES=['Compact','Essential','Rolling 30','Standard','Research','Custom']
def today():
    return datetime.now(timezone.utc).date()

def days(profile,end,start=None):
    if profile not in PROFILES or end<FIRST: raise ValueError('Unsupported EPSS selection')
    begin={'Compact':end,'Essential':end,'Rolling 30':max(FIRST,end-timedelta(days=29)),'Standard':max(FIRST,end-timedelta(days=89)),'Research':FIRST,'Custom':start}[profile]
    if not begin or not FIRST<=begin<=end: raise ValueError('Choose a valid EPSS start date')
    result={(begin+timedelta(days=i)).isoformat() for i in range((end-begin).days+1)}
    if profile=='Standard':
        result.update(d for d in month_ends('2021-04',end.strftime('%Y-%m')) if d<=end.isoformat())
    return sorted(result)

def cve(root,previous=None):
    api='https://api.github.com/repos/CVEProject/cvelistV5/releases/latest'
    with urllib.request.urlopen(api,timeout=45) as f: release=json.load(f)
    asset=next((a for a in release['assets'] if re.fullmatch(r'\d{4}-\d\d-\d\d_all_CVEs_at_midnight\.zip(?:\.zip)?',a['name'])),None)
    if not asset: raise ValueError('No full CVE archive in the latest release')
    url=asset['browser_download_url']
    if not url.startswith('https://github.com/CVEProject/cvelistV5/releases/download/'): raise ValueError('Unexpected CVE release URL')
    digest=asset.get('digest') or ''
    if not re.fullmatch('sha256:[a-f0-9]{64}',digest): raise ValueError('Missing archive checksum')
    if previous and previous.get('outer_sha256')==digest[7:] and previous['snapshot_date']==asset['name'][:10]:
        from library_paths import resolve
        cached=Path(resolve(previous['path'],previous['sha256']))
        if cached.is_file() and sha(cached)==previous['sha256']:
            return dict(previous,path=str(cached))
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
    with open_text(path) as f:
        for obj in records(f,meta):
            v=obj['cve']; cid=v['id']
            if not CVE.fullmatch(cid) or v.get('vulnStatus')=='Rejected': continue
            desc=next((d['value'] for d in v.get('descriptions',[]) if d['lang']=='en'),'')
            items[cid]=[instant(v['published']).isoformat(),cid,desc]
    return dict(asof=instant(meta['timestamp']).isoformat(),url=url,sha256=sha(path),retrieved=utcnow(),items=sorted(items.values(),reverse=True))

def window(data,hours,now):
    return [r for r in data['items'] if now-timedelta(hours=hours)<=instant(r[0])<=now]

def refresh_mutable(folder,kind,url,name):
    """Recheck mutable feeds every time. Keep prior captures immutable."""
    folder.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        fresh=capture(Path(tmp),kind,url,name)
        destination=folder/fresh['sha256'][:24]
        destination.mkdir(exist_ok=True)
        path=destination/name
        receipt=path.with_name(name+'.receipt.json')
        if receipt.exists():
            saved=capture(destination,kind,url,name)
            if saved['sha256']!=fresh['sha256']: raise ValueError('Conflicting feed digest')
            return saved
        if path.exists() and sha(path)!=fresh['sha256']: raise ValueError('Conflicting feed file')
        if not path.exists(): Path(fresh['path']).rename(path)
        fresh['path']=str(path.resolve())
        publish(receipt,fresh)
        return fresh

def nvd_years(cfg,day=None):
    """Resolve the current UTC year without changing the selected years."""
    if cfg['profile']=='Compact': return []
    year=(day or today()).year
    selected=set(cfg['years'])
    if any(type(y) is not int or not 2002<=y<=year for y in selected):
        raise ValueError('Check the NVD years and system date in Configuration.')
    if cfg.get('auto_year',False): selected.add(year)
    return sorted(selected)

def prepare(root,cfg,progress=print):
    root=root.resolve()
    day=today()
    end=day-timedelta(days=1)
    dates=days(cfg['profile'],end,date.fromisoformat(cfg['start']))
    progress('Checking the latest CVE archive')
    from refresh import freeze
    history=freeze(Path(cfg['active'])/'runs/latest.sqlite') if cfg.get('active') else []
    archive=cve(root/'cve',history[0] if history else None)
    folder=root/'daily'/day.isoformat()
    progress('Checking CISA KEV')
    rows=[archive,refresh_mutable(folder,'KEV','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json','kev.json')]
    for year in nvd_years(cfg,day):
        progress(f'Checking NVD {year}')
        name=f'nvdcve-2.0-{int(year)}.json.gz'
        try:
            rows.append(refresh_mutable(folder,'NVD','https://nvd.nist.gov/feeds/json/cve/2.0/'+name,name))
        except urllib.error.HTTPError as exc:
            # An annual feed may not exist yet. Never drop an existing source.
            had_feed=any(r['kind']=='NVD' and Path(r['path']).name==name for r in history)
            if exc.code!=404 or year in cfg['years'] or had_feed: raise
            progress(f'NVD {year} unavailable. Retrying on the next refresh.')
    previous={r['snapshot_date']:r for r in history if r['kind']=='EPSS'}
    for i,d in enumerate(dates,1):
        progress(f'EPSS {i} of {len(dates)} · {d}')
        name=f'epss_scores-{d}.csv.gz'
        cached=previous.get(d)
        if cached:
            from library_paths import resolve
            cached=dict(cached,path=resolve(cached['path'],cached['sha256']))
        if cached and Path(cached['path']).is_file() and sha(cached['path'])==cached['sha256']:
            rows.append(cached)
            continue
        rows.append(capture(root/'epss','EPSS','https://epss.empiricalsecurity.com/'+name,name,d))
    return rows
