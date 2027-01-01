"""Generate one immutable local HTML/CSV digest per input set and watchlist configuration."""
import argparse,hashlib,json,os,tempfile
from pathlib import Path
from platform_io import publish_new,peak
from contextlib import closing
from html import escape
from io import BytesIO
from zipfile import ZipFile,ZIP_DEFLATED
import pandas as pd
import csv_export
from vulnerability_data import connect,utcnow
from snapshots import inspect,dates
from signals import signals,members,correlation,changes
from workspace import load,root

def collect(left,right,watches,step=1.0):
    if not 0<=step<=100: raise ValueError('Use a percentage-point threshold from 0 to 100')
    a,ad,am=signals(left)
    b,bd,bm=signals(right)
    if ad['CVE']>bd['CVE']: raise ValueError('Reversed snapshot dates')
    info=dict(version='1.0.0',generated=utcnow(),before=ad,after=bd,minimum_pp=step,watchlists=watches)
    tables={'sources_before':am,'sources_after':bm}
    tables['correlations'],tables['kev_groups']=correlation(b,bd)
    catalogs=[dict(db.execute('SELECT cve_id,added FROM kev')) for db in (left,right)]
    stats=[]
    for i,(name,rule) in enumerate([('All published CVEs',None),*watches.items()]):
        label=f'changes_{i:03}'
        try:
            if rule is not None:
                for key,kind in [('kev','KEV'),('min_epss','EPSS')]:
                    if rule.get(key) is not None and ad[kind] and bd[kind] and ad[kind]>bd[kind]:
                        raise ValueError('Reversed '+kind+' dates')
            old=a.index if rule is None else members(left,a,ad,rule)
            new=b.index if rule is None else members(right,b,bd,rule)
        except ValueError as exc:
            stats.append(dict(watchlist=name,status=str(exc))); continue
        events=changes(a,b,ad,bd,old,new,step,catalogs)
        tables[label]=events
        comparable=ad['EPSS'] and bd['EPSS'] and ad['EPSS']<bd['EPSS'] and ad['model']==bd['model'] and ad['model'] not in (None,'unknown','')
        kev_ok=ad['KEV'] and bd['KEV'] and ad['KEV']<=bd['KEV']
        stats.append(dict(watchlist=name,status='Compared',before=len(old),after=len(new),
            entered=int(events.membership.eq('entered').sum()),left=int(events.membership.eq('left').sum()),
            ratings=int(events.rating_changed.sum()),kev_added=int(events.kev_change.eq('added').sum()) if kev_ok else None,
            kev_removed=int(events.kev_change.eq('removed').sum()) if kev_ok else None,
            epss_moves=int(events.epss_moved.sum()) if comparable else None,distinct_changes=len(events),file=label+'.csv'))
    tables['summary']=pd.DataFrame(stats)
    tables['rating_events']=pd.DataFrame([dict(watchlist=r['watchlist'],**{
        category:int(tables[r['file'][:-4]].rating_event.eq(category).sum())
        for category in ['first score','lost score','numeric revision','role or version change']})
        for r in stats if r['status']=='Compared'])
    return info,tables

def html(info,t):
    def table(frame):
        f=frame.copy()
        f.columns=[c.replace('_',' ').capitalize().replace('Epss','EPSS').replace('Kev','KEV').replace('cvss','CVSS').replace('Severity','CVSS Severity') for c in f.columns]
        return '<section><small>Original report order</small>'+f.to_html(index=False,na_rep='—',float_format=lambda x:f'{x:,.4f}',border=0)+'</section>'
    d=info['after']
    s=t['summary'].iloc[0]
    return ''.join(['''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>VulnWatch Trends | Change summary</title><style>
body{margin:0;background:#f4f7fa;color:#153248;font:16px/1.55 system-ui}main{max-width:1250px;margin:auto;padding:4%}
header{background:#12354b;color:white;padding:28px;border-left:8px solid #19b69b}
h1{margin:.25em 0}h2{margin:1.5em 0 .4em}section{overflow:auto;background:white;border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:10px;text-align:left;border-bottom:1px solid #dae3eb}th{background:#dbece9}
pre{white-space:pre-wrap;overflow-wrap:anywhere}small{letter-spacing:1px}tr:nth-child(even){background:#f8fafb}
@media print{main{padding:0}td,th{font-size:9px;padding:3px}section{overflow:visible}tr{break-inside:avoid}}</style><main>
<header><small>VULNWATCH TRENDS / 1.0.0</small><h1>''',
    escape(info['before']['CVE']+' → '+d['CVE']),'</h1>',
    f"{s.entered:,} additions to the published set · {s.left:,} departures · {s.ratings:,} preferred rating changes</header>",
    '<h2>Watchlist changes</h2>',table(t['summary']),
    f"<p>Lists are evaluated independently at each endpoint. Changes can overlap. Rating changes include first and lost scores, version, role or CVSS severity changes. EPSS movements require at least {info['minimum_pp']:g} percentage points across distinct dates with the same known model. A dash means unavailable.</p>",
    '<h2>Preferred score changes</h2>',table(t['rating_events']),
    '<p>Numeric revisions require scores on both dates and include changes across providers or versions. Each changed rating appears in one category. Changes to the vector alone are available in Change history.</p>',
    '<h2>Cross-source associations</h2><p>All published records in the later snapshot. Each coefficient uses complete pairs. Spearman uses average ranks for ties. Fewer than three pairs or a constant variable leaves the coefficient blank.</p>',
    table(t['correlations']),'<h2>KEV membership and score coverage</h2>',table(t['kev_groups']),
    '<p>EPSS is a probability from 0 to 1. NVD uses the maximum independent 3.1 score per CVE. Publication cohorts and source capture dates differ. These retrospective associations do not establish causation or forecast accuracy.</p>',
    '<h2>Source dates and watchlist rules</h2><pre>',escape(json.dumps(info,indent=2)),'</pre><p>The ZIP includes per-list changes and source manifests with local paths.</p></main></html>'])

def package(info,t):
    buf=BytesIO()
    with ZipFile(buf,'w',ZIP_DEFLATED) as z:
        csv_export.mark(z)
        z.writestr('summary.html',html(info,t))
        z.writestr('settings.json',json.dumps(info,indent=2))
        for key,frame in t.items(): z.writestr(key+'.csv',csv_export.export(frame))
    return buf.getvalue()

def generate(before,after,directory=None,step=1.,watches=None):
    directory=Path(directory or root()/'summaries')
    directory.mkdir(parents=True,exist_ok=True)
    if watches is None: watches=load('watch')
    with closing(connect(before,True)) as a,closing(connect(after,True)) as b:
        for db in (a,b): db.execute('BEGIN')
        am,bm=inspect(a),inspect(b)
        signature=json.dumps(['1.0.0',csv_export.raw_mode.get(),am.to_json(),bm.to_json(),watches,step],sort_keys=True)
        token=hashlib.sha256(signature.encode()).hexdigest()[:16]
        target=directory/csv_export.filename(f"{dates(am)['CVE']}_{dates(bm)['CVE']}_{token}.zip")
        if target.exists(): return target
        content=package(*collect(a,b,watches,step))
    with tempfile.NamedTemporaryFile(dir=directory,delete=False) as f:
        temp=Path(f.name)
        f.write(content)
    try:
        try: publish_new(temp,target)
        except FileExistsError: pass
    finally: temp.unlink(missing_ok=True)
    return target

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('before');p.add_argument('after')
    p.add_argument('--output');p.add_argument('--step',type=float,default=1.)
    p.add_argument('--rules',type=Path)
    args=p.parse_args()
    print(generate(args.before,args.after,args.output,args.step,json.loads(args.rules.read_text()) if args.rules else None))
