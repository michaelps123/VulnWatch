"""Ordered, read-only observation history for VulnWatch Trends."""
from contextlib import closing
from datetime import date,timedelta
from pathlib import Path
from zipfile import ZipFile
import json
import numpy as np
import pandas as pd
from snapshots import inspect,dates,compare,summary
from vulnerability_data import connect,sha,utcnow
from trends_analytics import query

def inventory(paths):
    if len(paths)<2: raise ValueError('Select at least two completed snapshots')
    frames=[]
    feeds={'EPSS':{},'KEV':{}}
    previous=''
    for path in paths:
        with closing(connect(path,True)) as db:
            m=inspect(db)
        stamp=dates(m)['CVE']
        if stamp<=previous: raise ValueError('CVE dates must be strictly increasing')
        previous=stamp
        frames.append(m.assign(cutoff=stamp,database=str(path)))
        for r in m.itertuples():
            if r.kind not in feeds: continue
            group=feeds[r.kind]
            if r.snapshot_date in group and group[r.snapshot_date][1]!=r.sha256:
                raise ValueError(f'Conflicting {r.kind} inputs for {r.snapshot_date}')
            group[r.snapshot_date]=(path,r.sha256)
    return pd.concat(frames,ignore_index=True),feeds

def lookup(paths,cid):
    cid=cid.strip().upper()
    m,feeds=inventory(paths)
    cves=[]; kev=[]; epss=[]
    for path in paths:
        with closing(connect(path,True)) as db:
            day=dates(inspect(db))['CVE']
            row=query(db,"""SELECT c.cve_id,c.published,c.reserved,c.updated,c.cna,
                   s.score,s.severity,s.version,s.role,s.provider,s.vector FROM cves c
                   LEFT JOIN scores s ON s.id=(SELECT id FROM scores WHERE cve_id=? AND role IN ('CNA','CISA_ADP','ADP')
                   ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,version DESC,score DESC,id LIMIT 1)
                   WHERE c.cve_id=?""",(cid,cid))
            cves.append(dict(cutoff=day,state='absent' if row.empty else 'published',**({} if row.empty else row.iloc[0].to_dict())))
            for d,(p,_) in feeds['KEV'].items():
                if p!=path: continue
                r=db.execute('SELECT added,due,ransomware FROM kev WHERE cve_id=?',(cid,)).fetchone()
                kev.append(dict(catalog=d,member=bool(r),added=r[0] if r else None,due=r[1] if r else None,ransomware=r[2] if r else None))
            for d,(p,_) in feeds['EPSS'].items():
                if p!=path: continue
                r=db.execute('SELECT probability,percentile,model FROM epss WHERE observed=? AND cve_id=?',(d,cid)).fetchone()
                epss.append(dict(observed=d,probability=r[0] if r else None,percentile=r[1] if r else None,model=r[2] if r else None))
    return pd.DataFrame(cves),pd.DataFrame(sorted(kev,key=lambda x:x['catalog'])),pd.DataFrame(sorted(epss,key=lambda x:x['observed']))

def catalogs(feeds):
    previous=None; earlier=None; seen=set(); changes=[]; counts=[]
    for d,(p,_) in sorted(feeds.items()):
        with closing(connect(p,True)) as db:
            current={r[0]:r[1:] for r in db.execute('SELECT cve_id,added,vendor,product,ransomware FROM kev')}
        if previous is not None:
            for cid in sorted(current.keys() ^ previous.keys()):
                status=('re-added' if cid in seen else 'added') if cid in current else 'removed'
                changes.append([earlier,d,cid,status,*(current.get(cid) or previous[cid])])
        counts.append([d,len(current)])
        seen.update(current)
        previous=current; earlier=d
    return (pd.DataFrame(changes,columns=['from_catalog','to_catalog','cve_id','change','date_added','vendor','product','ransomware']),
            pd.DataFrame(counts,columns=['catalog','members']))

def daily_feeds(feeds,window):
    for d in sorted(feeds)[-window:]:
        with closing(connect(feeds[d][0],True)) as db:
            row=db.execute('SELECT model FROM epss WHERE observed=? LIMIT 1',(d,)).fetchone()
            if not row: raise ValueError('Empty EPSS observation '+d)
            series=query(db,'SELECT cve_id,probability FROM epss WHERE observed=?',(d,)).set_index('cve_id').probability
        yield d,row[0],series

def streaks(observations,threshold=.1,minimum=3):
    """Current streaks only. Up/down count daily changes, high counts observed days."""
    prior=None; last=None; model=None; daily=[]
    columns=['cve_id','observed','probability','up_steps','down_steps','high_days','net_pp']
    for d,v,values in observations:
        current=date.fromisoformat(d)
        linked=last is not None and current-last==timedelta(days=1) and v==model and v not in (None,'','unknown')
        state=pd.DataFrame({'probability':values})
        if linked:
            prev=prior.reindex(values.index)
            delta=values-prev.probability
            for name,cond in [('up_steps',delta>0),('down_steps',delta<0),('high_days',values>=threshold)]:
                state[name]=np.where(cond,prev[name].fillna(0)+1,0).astype('int32')
            state['net_pp']=np.where(delta!=0,delta.fillna(0)*100+np.where(
                ((delta>0)&(prev.up_steps>0)) | ((delta<0)&(prev.down_steps>0)),prev.net_pp,0),0)
        else:
            state['up_steps']=state['down_steps']=0
            state['high_days']=(values>=threshold).astype('int32') if v and v!='unknown' else 0
            state['net_pp']=0.
        daily.append(dict(observed=d,model=v,scored=len(values),linked=linked,
                          rising=int((state.up_steps>=minimum).sum()),falling=int((state.down_steps>=minimum).sum()),
                          elevated=int((state.high_days>=minimum).sum())))
        prior=state;last=current;model=v
    if not daily: return pd.DataFrame(columns=columns),pd.DataFrame(columns=['observed','model','scored','linked','rising','falling','elevated'])
    keep=state[['up_steps','down_steps','high_days']].max(axis=1)>=minimum
    selected=state.loc[keep].copy()
    selected['observed']=d
    selected['net_pp']=selected.net_pp.round(8)
    return selected.rename_axis('cve_id').reset_index()[columns].sort_values('net_pp',key=lambda x:x.abs(),ascending=False),pd.DataFrame(daily)

def resolve_absences(frame,source):
    frame=frame.copy()
    frame['state']='unresolved'
    if frame.empty or not Path(source.path).is_file(): return frame
    if sha(source.path)!=source.sha256: raise ValueError('CVE archive checksum mismatch')
    wanted=set(frame.cve_id)
    states={}
    with ZipFile(source.path) as z:
        for n in z.namelist():
            cid=n.rsplit('/',1)[-1].removesuffix('.json')
            if cid in wanted:
                meta=json.loads(z.read(n))['cveMetadata']
                if cid!=meta['cveId'] or cid in states: raise ValueError('Ambiguous archive member')
                states[cid]=meta['state']
    frame['state']=frame.cve_id.map(states).fillna('unresolved')
    return frame

def consolidate(paths,threshold=.1,minimum=3,window=7):
    if not 0<=threshold<=1 or minimum<2 or window<=minimum: raise ValueError('Check threshold and streak window')
    sources,feeds=inventory(paths)
    intervals=[]; parts={k:[] for k in ['publications','absent_cves','scores','coverage']}
    for left,right in zip(paths,paths[1:]):
        info,data=compare(left,right,threshold,skip_epss=True)
        s=summary(info,data)
        old,new=info['before']['CVE'],info['after']['CVE']
        src=sources[(sources.kind=='CVE')&(sources.cutoff==new)].iloc[0]
        data['absent_cves']=resolve_absences(data['absent_cves'],src)
        intervals.append(dict(start=old,end=new,new_publications=s['publications'].get('new publication',0),
                              outside_cutoff=s['publications'].get('outside cutoff',0),backfills=s['publications'].get('backfill',0),absent=s['absent_cves'],
                              rejected=int((data['absent_cves'].state=='REJECTED').sum()),first_scores=s['scores'].get('first score',0),
                              numeric_changes=s['numeric_changes'],band_changes=s['severity_band_changes']))
        for name in parts: parts[name].append(data[name].assign(start=old,end=new))
    out={name:pd.concat(frames,ignore_index=True) for name,frames in parts.items()}
    out['intervals']=pd.DataFrame(intervals)
    with closing(connect(paths[-1],True)) as db:
        db.execute('ATTACH DATABASE ? AS baseline',(Path(paths[0]).resolve().as_uri()+'?mode=ro',))
        out['window']=query(db,"""SELECT count(*) first_to_last_additions,
            sum(case when n.published>=? and n.published<? then 1 else 0 end) published_in_window
            FROM main.cves n LEFT JOIN baseline.cves o USING(cve_id) WHERE o.cve_id IS NULL""",
            (intervals[0]['start'],intervals[-1]['end'])).fillna(0)
    out['sources']=sources
    out['kev'],out['catalogs']=catalogs(feeds['KEV'])
    out['persistent'],out['daily']=streaks(daily_feeds(feeds['EPSS'],window),threshold,minimum)
    return dict(generated=utcnow(),threshold=threshold,minimum=minimum,window=window),out
