"""Compare saved rules across two immutable snapshots and their daily scores."""
from contextlib import closing
from pathlib import Path
from datetime import date,timedelta
import os
import pandas as pd
import streamlit as st
from workspace import load,validate
from snapshots import inspect,dates
from vulnerability_data import connect

def matches(db,d,r):
    validate(r)
    where=[];args=[d['EPSS']]
    for key,sql in [('ids','c.cve_id'),('cna','c.cna'),('severity',"coalesce(p.severity,'Unscored')"),('kev','(k.cve_id IS NOT NULL)'),('min_score','p.score'),('min_epss','e.probability')]:
        if key not in r: continue
        if key=='ids':
            where.append(sql+' IN ('+','.join('?' for _ in r[key])+')')
            args.extend(r[key])
        else:
            where.append(sql+('>=?' if key.startswith('min_') else '=?'))
            args.append(r[key])
    from watch_match import clause
    filtered=any(t.get('filters') for t in r.get('targets',[]))
    for t in r.get('targets',[]):
        for field,kind in [('kev','KEV'),('min_epss','EPSS')]:
            if field in t.get('filters',{}) and not d[kind]: raise ValueError('Missing '+kind+' input')
    condition,values=clause(db,r)
    if condition:
        where.append('c.cve_id IN (SELECT cve_id FROM products WHERE '+condition+')')
        args.extend(values)
    if filtered:
        condition,values=clause(db,r,'a.',True)
        where.append('EXISTS (SELECT 1 FROM products a WHERE a.cve_id=c.cve_id AND ('+condition+'))')
        args.extend(values)
    return {x[0] for x in db.execute("""SELECT c.cve_id FROM cves c
      LEFT JOIN kev k USING(cve_id)
      LEFT JOIN epss e ON e.cve_id=c.cve_id AND e.observed=?
      LEFT JOIN scores p ON p.id=(SELECT id FROM scores s WHERE s.cve_id=c.cve_id
      AND role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,
      version DESC,score DESC,id LIMIT 1) WHERE """+' AND '.join(where),args)}

def details(db,ids):
    db.execute('CREATE TEMP TABLE focus(cve_id TEXT PRIMARY KEY)')
    db.executemany('INSERT INTO focus VALUES (?)',((i,) for i in ids))
    sql="""SELECT f.cve_id,c.published,c.updated,c.description,p.score,p.version,p.severity,p.vector,p.provider,p.role
    FROM focus f CROSS JOIN cves c ON c.cve_id=f.cve_id
    LEFT JOIN scores p ON p.id=(SELECT id FROM scores s WHERE s.cve_id=f.cve_id
      AND role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,
      version DESC,score DESC,id LIMIT 1)"""
    rows={cid:values for cid,*values in db.execute(sql)}
    import hashlib
    products={}
    for cid,v,p,versions in db.execute('''SELECT f.cve_id,vendor,product,versions_json FROM focus f
        CROSS JOIN products p ON p.cve_id=f.cve_id ORDER BY f.cve_id,vendor,product,versions_json'''):
        products.setdefault(cid,hashlib.sha256()).update(repr((v,p,versions)).encode())
    for cid,row in rows.items():
        row.append(products[cid].hexdigest() if cid in products else None)
    return rows

def movements(series,threshold,steps,end):
    prior=None; rising=0; events=[]
    for day,model,p in series:
        if prior and model and model!='unknown' and model==prior[1] and date.fromisoformat(day)-date.fromisoformat(prior[0])==timedelta(days=1):
            old=prior[2]
            rising=rising+1 if p>old else 0
            if old<threshold<=p: events.append(('Up',day,old,p))
            if old>=threshold>p: events.append(('Down',day,old,p))
        else: rising=0
        prior=(day,model,p)
    current=bool(prior and prior[0]==end)
    return events,rising if current and rising>=steps else 0,prior[2] if current else None

def product_labels(db,rule,ids,day):
    """Show only product rows that actually satisfy this Watchlist."""
    if not ids: return {}
    from watch_match import clause
    condition,params=clause(db,rule,'a.',True)
    db.execute('CREATE TEMP TABLE IF NOT EXISTS changed(cve_id TEXT PRIMARY KEY)')
    db.execute('DELETE FROM changed')
    db.executemany('INSERT INTO changed VALUES (?)',((i,) for i in ids))
    sql="""SELECT DISTINCT f.cve_id,a.vendor,a.product FROM changed f
        CROSS JOIN products a ON a.cve_id=f.cve_id
        JOIN cves c ON c.cve_id=f.cve_id
        LEFT JOIN kev k ON k.cve_id=f.cve_id
        LEFT JOIN epss e ON e.cve_id=f.cve_id AND e.observed=?
        LEFT JOIN scores p ON p.id=(SELECT id FROM scores s WHERE s.cve_id=f.cve_id
        AND role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,
        version DESC,score DESC,id LIMIT 1) WHERE """+(condition or '1')+' ORDER BY 1,2,3'
    labels={}
    for cid,v,p in db.execute(sql,[day,*params]):
        label=' · '.join(s for s in (v,p) if s)
        if label: labels.setdefault(cid,[]).append(label)
    return {cid:' | '.join(names) for cid,names in labels.items()}

def evaluate(old,new,rules,window=None):
    a,b=[dates(inspect(db)) for db in (old,new)]
    if a['CVE']>=b['CVE']: raise ValueError('Choose an earlier CVE snapshot.')
    for key in ('EPSS','KEV'):
        if not a[key] or not b[key] or a[key]>b[key]: raise ValueError(f'Both snapshots need ordered {key} feeds.')
    def shift(day,n): return (date.fromisoformat(day)-timedelta(days=n)).isoformat()
    period_start=shift(b['CVE'],window) if window else a['CVE']
    end=shift(b['CVE'],1)
    ep_start=shift(period_start,1) if window else a['EPSS']
    # A baseline outside the requested window cannot date revisions or exits.
    compare=not window or a['CVE']>=period_start
    if window:
        b.update(window_start=period_start,window_end=end,ep_start=ep_start,compare=compare)
    groups={}; ids=set()
    for name,r in rules.items():
        first,last=matches(old,a,r),matches(new,b,r)
        groups[name]=(first,last)
        ids.update(first|last)
    before,after=[details(db,ids) for db in (old,new)]
    ka,kb=[dict(db.execute('SELECT cve_id,added FROM kev')) for db in (old,new)]
    daily={}
    for cid,day,m,p in new.execute("""SELECT f.cve_id,e.observed,e.model,e.probability
      FROM focus f CROSS JOIN epss e ON e.cve_id=f.cve_id WHERE e.observed BETWEEN ? AND ? ORDER BY f.cve_id,e.observed""",(ep_start,min(end,b['EPSS']) if window else b['EPSS'])):
        daily.setdefault(cid,[]).append((day,m,p))
    rows=[]
    for name,(first,last) in groups.items():
        rule=rules[name]; t=rule.get('alert_threshold',.1); steps=rule.get('rise_days',3)
        start=len(rows)
        for cid in first|last:
            prev,cur=before.get(cid),after.get(cid)
            flags=[]
            kev_new=(cid in kb and period_start<=kb[cid]<=end) if window else (cid in kb and cid not in ka)
            if rule.get('alert_kev',True) and kev_new: flags.append('KEV addition')
            ev,n,score=movements(daily.get(cid,[]),t,steps,b['EPSS'])
            if any(e[0]=='Up' for e in ev): flags.append('Crossed up')
            if n: flags.append('Persistent rise')
            if window and cur and cur[0] and period_start<=cur[0]<=end:
                flags.append('New publication')
            elif cur and not prev and compare:
                flags.append('New publication' if cur[0] and a['CVE']<=cur[0]<b['CVE'] else 'New to snapshot')
            if compare and prev and cur:
                if prev[3:-1]!=cur[3:-1]: flags.append('CVSS revised')
                if prev[-1]!=cur[-1]: flags.append('Products revised')
                if prev[0]!=cur[0] or prev[2]!=cur[2]: flags.append('Record revised')
                if prev[1]!=cur[1] and not any('revised' in flag for flag in flags): flags.append('Update date changed')
            if any(e[0]=='Down' for e in ev): flags.append('Crossed down')
            if not compare and cid not in last: continue
            if cid not in last: flags.append('Left watchlist')
            if compare and cid not in first and prev: flags.append('Entered watchlist')
            if not flags: continue
            rows.append(dict(CVE=cid,Watchlist=name,Reasons=' · '.join(flags),KEV=kb.get(cid),
                EPSS=score,Threshold=t,Rises=n,Required=steps,
                RiseStart=daily[cid][-n-1][0] if n else None,
                RisePoints=round((score-daily[cid][-n-1][2])*100,6) if n else None,
                Model=daily[cid][-1][1] if score is not None else None,
                Crossings=' | '.join(f'{d} {direction} {x:.5%} → {y:.5%}' for direction,d,x,y in ev),
                CVSS=cur[3] if cur else None,Previous=prev[3] if prev else None,
                Published=cur[0] if cur else None,Updated=cur[1] if cur else None,
                PriorUpdated=prev[1] if prev else None,Version=cur[4] if cur else None,
                PriorVersion=prev[4] if prev else None,InScope=cid in last,
                priority=min((ORDER.index(s) for s in flags),default=99)))
        changed={r['CVE'] for r in rows[start:]}
        names=product_labels(new,rule,changed & last,b['EPSS'])
        names.update(product_labels(old,rule,changed-last,a['EPSS']))
        for r in rows[start:]: r['Products']=names.get(r['CVE'],'No product recorded')
    f=pd.DataFrame(rows)
    if len(f): f=f.sort_values(['priority','EPSS','CVSS','CVE'],ascending=[True,False,False,True]).drop(columns='priority')
    days={r[0] for r in new.execute("select snapshot_date from sources where kind='EPSS' and snapshot_date between ? and ?",(ep_start,min(end,b['EPSS']) if window else b['EPSS']))}
    return f,a,b,len(set().union(*(v[1] for v in groups.values()))),len(days)

ORDER=['KEV addition','Crossed up','Persistent rise','CVSS revised','New publication','Products revised','Record revised','New to snapshot','Entered watchlist','Left watchlist','Crossed down','Update date changed']

@st.cache_data(max_entries=6,show_spinner='Comparing watchlists and daily observations…')
def cached(previous,current,rules,stamp,window):
    with closing(connect(previous,True)) as old,closing(connect(current,True)) as new:
        f,a,b,count,days=evaluate(old,new,rules,window)
        from preview_scores import enrich
        if len(f): f=enrich(new,f,b['KEV'])
        return f,a,b,count,days

def go(page,cid=None):
    st.session_state.analysis=page
    if cid: st.session_state.explore_id=cid

def change_label(row):
    labels=[]
    for reason in row.Reasons.split(' · '):
        if reason in ('Crossed up','Crossed down'):
            direction='Up' if reason=='Crossed up' else 'Down'
            dates=[s.split()[0] for s in row.Crossings.split(' | ') if ' '+direction+' ' in s]
            labels.append(f"EPSS {'≥' if direction=='Up' else '<'} {row.Threshold:.1%} on {dates[-1]}" if dates else reason)
        elif reason=='Persistent rise': labels.append(f'EPSS rose {row.Rises} days')
        elif reason=='KEV addition': labels.append('KEV added '+str(row.KEV))
        else: labels.append(reason)
    return ' · '.join(labels)

def render(db,path,filters,period):
    rules=load('watch')
    import onboarding
    if not rules:
        return onboarding.starter(db,go)
    created=st.session_state.pop('first_watch',None)
    if created: st.success('Watchlist saved. You can edit it under Watchlists.')
    baseline=os.getenv('VULNWATCH_BEFORE','../v0.11/runs/before.sqlite')
    if not baseline:
        window=period.segmented_control('Look Back',[7,14,30,0],format_func=lambda n:f'{n}d' if n else 'All',
            default=0,key='initial_period',label_visibility='collapsed') or 0
        with filters:
            selected=st.multiselect('Watchlists',list(rules),default=list(rules))
            query=st.text_input('Find a CVE').strip().upper()
            st.button('Manage Watchlists',on_click=go,args=('Watchlists',))
        if not selected: return st.info('Choose a Watchlist under Filters.')
        return onboarding.current(db,selected,rules,query,window,go)
    def keep_period():
        if st.session_state.brief_period is None:
            st.session_state.brief_period=7
    window=period.segmented_control('Look Back',[7,14,30],format_func=lambda n:f'{n} days',
        default=7,key='brief_period',on_change=keep_period,label_visibility='collapsed') or 7
    with filters:
        selected=st.multiselect('Watchlists',list(rules),default=list(rules))
        reason_slot=st.empty()
        query=st.text_input('Find a CVE').strip().upper()
        include=st.checkbox('Include update-date-only changes')
        st.button('Manage Watchlists',on_click=go,args=('Watchlists',))
        previous=st.text_input('Earlier Snapshot',os.getenv('VULNWATCH_BEFORE','../v0.11/runs/before.sqlite'))
    if not selected: return st.info('Choose a Watchlist under Filters.')
    if not Path(previous).is_file(): return st.warning('Select an earlier database under Filters.')
    try:
        files=[Path(p).resolve() for p in (previous,path)]
        f,a,b,count,days=cached(*map(str,files),{n:rules[n] for n in selected},[(p.stat().st_mtime_ns,p.stat().st_size) for p in files],window)
    except ValueError as exc: return st.warning(str(exc))
    expected=window+1
    if not f.empty and not include: f=f[f.Reasons!='Update date changed']
    if f.empty:
        st.info(f'{count:,} current matches and no changes to show for {b["window_start"]} through {b["window_end"]}.')
        st.caption(f'EPSS coverage {days}/{expected} · revision baseline {a["CVE"]}')
        return
    reason=reason_slot.selectbox('Change Type',['All changes']+[s for s in ORDER if f.Reasons.str.contains(s).any()],
        format_func=lambda s: {'Crossed up':'EPSS crossed upward','Crossed down':'EPSS crossed downward','Persistent rise':'Sustained EPSS increase'}.get(s,s))
    if reason!='All changes': f=f[f.Reasons.str.contains(reason)]
    if query: f=f[f.CVE.str.contains(query,regex=False)]
    if f.empty: return st.info('No CVEs match this search. Clear the search under Filters.')
    kev=f.loc[f.Reasons.str.contains('KEV addition'),'CVE'].nunique()
    flags=[]
    if days<expected: flags.append(f'EPSS {days}/{expected} dates')
    if not b['compare']: flags.append('Revisions unavailable')
    elif a['CVE']>b['window_start']: flags.append('Revisions since '+a['CVE'])
    if b['KEV']<b['window_end']: flags.append('KEV through '+b['KEV'])
    if len(selected)<len(rules): flags.append(f'{len(selected)}/{len(rules)} Watchlists')
    if reason!='All changes': flags.append(reason)
    if query: flags.append(query)
    st.caption('  ·  '.join([f"{f.CVE.nunique():,} CVEs",f"{kev:,} KEV additions",f"{b['window_start']} to {b['window_end']}",*flags]))
    display=f[['CVE','Products','Reasons','KEV Status','CVSS 3.x','CVSS 4.0','EPSS','KEV','Published','Watchlist']].copy()
    display['EPSS']=display.EPSS.map(lambda x:f'{x:.3%}' if pd.notna(x) else 'No score')
    display['Reasons']=f.apply(change_label,axis=1)
    display=display.rename(columns={'Products':'Vendor and Product','Reasons':'Why It Appeared','KEV':'KEV Added','KEV Status':'KEV'})
    import hashlib
    key=hashlib.sha256(pd.util.hash_pandas_object(display,index=False).values.tobytes()).hexdigest()
    event=st.dataframe(display,hide_index=True,width='stretch',height=min(458,38+35*len(display)),
        on_select='rerun',selection_mode='single-row-required',key='review_'+key,
        column_config={'CVE':st.column_config.TextColumn(width=145,pinned=True),
            'Vendor and Product':st.column_config.TextColumn(width=200),
            'Why It Appeared':st.column_config.TextColumn(width=275),
            'CVSS 3.x':st.column_config.NumberColumn(format='%.1f',width=88),
            'CVSS 4.0':st.column_config.NumberColumn(format='%.1f',width=88)})
    pos=event.selection.rows[0] if event.selection.rows else 0
    cid=display.iloc[pos].CVE
    detail=f[f.CVE==cid]
    first=f.iloc[pos]
    def number(x): return f'{x:.1f}' if pd.notna(x) else 'Unavailable'
    st.caption('Select a row to review the change below · one row per CVE and Watchlist.')
    left,right=st.columns([3,1],vertical_alignment='center')
    left.subheader(cid)
    right.button('Open in CVE Explorer',on_click=go,args=('CVE Explorer',cid))
    st.write(' | '.join(dict.fromkeys(detail.Products)))
    desc=db.execute('SELECT description FROM cves WHERE cve_id=?',(cid,)).fetchone()

    for row in detail.itertuples():
        st.write(f'{row.Watchlist} · {change_label(row)}')
        if not row.InScope: st.caption('This CVE left the Watchlist, so the product names come from the earlier snapshot.')
        if row.Crossings:
            st.caption(f'Published {row.Published} · EPSS threshold {row.Threshold:.1%} · {row.Crossings}')
        if row.Rises: st.caption(f'EPSS increased {row.Rises} days in a row, gaining {row.RisePoints:.3f} percentage points.')
    if desc and desc[0]: st.text(desc[0])
    x,y,z,k=st.columns(4)
    x.metric('CVSS 3.x',number(first['CVSS 3.x']))
    y.metric('CVSS 4.0',number(first['CVSS 4.0']))
    k.metric('KEV Status',first['KEV Status'])
    k.caption('Added '+first.KEV if pd.notna(first.KEV) else 'As of '+b['KEV'])
    for col,key in [(x,'CVSS 3.x Source'),(y,'CVSS 4.0 Source')]:
        if pd.notna(first[key]): col.caption(first[key])
    st.caption('Scores use CNA, CISA ADP, other ADP and then NVD within each family, while Watchlist filters still use the preferred score.')
    if pd.notna(first.Previous): st.caption(f'Preferred CVSS · {number(first.Previous)} previously → {number(first.CVSS)} now')
    z.metric('EPSS',f'{first.EPSS:.3%}' if pd.notna(first.EPSS) else 'No score')
    if pd.isna(first.EPSS): st.caption(f'No EPSS observation was available for this CVE on {b["EPSS"]}.')
    with st.expander('Full Change Details'):
        evidence=detail.copy()
        for field in ['Threshold','EPSS']:
            evidence[field]=evidence[field].map(lambda v:f'{v:.3%}' if pd.notna(v) else 'No score')
        st.dataframe(evidence.set_index('Watchlist').T.astype(object).where(lambda t:t.notna(),'—').astype(str))
    with st.expander('Summary and Coverage'):
        st.caption(f'{count:,} current matches · {days} of {expected} EPSS dates available including the comparison day.')
        st.dataframe(pd.DataFrame([{'Source':key,'Earlier':a[key],'Latest':b[key]} for key in ['CVE','KEV','EPSS']]),hide_index=True)
        cols=st.columns(4)
        for col,label,pattern in zip(cols,['KEV Additions','EPSS Crossed Up','Sustained EPSS Increases','New or Revised CVEs'],ORDER[:3]+['New publication|CVSS revised|Record revised|Products revised']):
            col.metric(label,f'{f.loc[f.Reasons.str.contains(pattern),"CVE"].nunique():,}')
    with st.expander('How Changes Are Counted'):
        st.caption('Publication and KEV counts use their recorded dates, while revisions compare available snapshots.')
        st.caption('Record revisions compare descriptions and publication dates, and product revisions compare affected names and versions.')
        st.caption('CVSS revisions include preferred score, CVSS severity, version, vector, provider and role changes.')
        st.caption('Crossings compare consecutive daily scores, and persistent rises must continue through the last EPSS date.')
        st.caption('Each metric counts distinct CVEs across the selected Watchlists, including those that left.')
        st.caption('EPSS and threshold values in the CSV are fractions between zero and one.')
    out=f.assign(window_start=b["window_start"],window_end=b["window_end"],epss_comparison_start=b["ep_start"],**{key+'_'+suffix:d[key] for key in ('CVE','EPSS','KEV') for d,suffix in [(a,'start'),(b,'end')]})
    st.download_button('Download Changes',out.to_csv(index=False),'watchlist_changes.csv','text/csv')
