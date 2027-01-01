import drilldown
"""Compare saved rules across two immutable snapshots and their daily scores."""
from contextlib import closing
from pathlib import Path
from datetime import date,timedelta
import os,json
import pandas as pd
import csv_export
import streamlit as st
from workspace import load,validate
from snapshots import inspect,dates
from vulnerability_data import connect

def review_rows(f):
    # Keep selection indices aligned and preserve the original priority for ties.
    f=f.sort_values('Published',ascending=False,kind='stable',na_position='last')
    display=f[['CVE','Products','Reasons','KEV Status','CVSS 3.x','CVSS 4.0','EPSS','KEV','Published','Watchlist']].copy()
    display['EPSS']=pd.to_numeric(display.EPSS).astype(float)*100
    display['Reasons']=f.apply(change_label,axis=1)
    display=display.rename(columns={'Products':'Vendor and Product','Reasons':'Why It Appeared','KEV':'KEV Added','KEV Status':'KEV'})
    return f,display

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
    from watch_match import clause,candidate_clause
    filtered=any(t.get('filters') for t in r.get('targets',[]))
    for t in r.get('targets',[]):
        for field,kind in [('kev','KEV'),('min_epss','EPSS')]:
            if field in t.get('filters',{}) and not d[kind]: raise ValueError('Missing '+kind+' input')
    condition,values=candidate_clause(db,r)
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

def product_rows(db,rule,ids,day):
    """Reuse the Watchlist entry predicates for both evidence and display."""
    if not ids: return ()
    from watch_match import clause
    condition,params=clause(db,rule,'a.',True)
    db.execute('CREATE TEMP TABLE IF NOT EXISTS revisions(cve_id TEXT PRIMARY KEY)')
    db.execute('DELETE FROM revisions')
    db.executemany('INSERT INTO revisions VALUES (?)',((i,) for i in ids))
    sql="""SELECT f.cve_id,a.vendor,a.product,a.versions_json FROM revisions f
        CROSS JOIN products a ON a.cve_id=f.cve_id
        JOIN cves c ON c.cve_id=f.cve_id
        LEFT JOIN kev k ON k.cve_id=f.cve_id
        LEFT JOIN epss e ON e.cve_id=f.cve_id AND e.observed=?
        LEFT JOIN scores p ON p.id=(SELECT id FROM scores s WHERE s.cve_id=f.cve_id
        AND role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,
        version DESC,score DESC,id LIMIT 1) WHERE """+(condition or '1')
    return db.execute(sql+' ORDER BY 1,2,3',[day,*params])

def scoped_products(db,rule,ids,day):
    result={}
    for cid,vendor,product,raw in product_rows(db,rule,ids,day):
        label=' · '.join(x.strip() for x in (vendor,product) if x and x.strip()) or 'Unknown product'
        key=tuple((x or '').strip().casefold() for x in (vendor,product))
        versions=result.setdefault(cid,{}).setdefault(key,(label,set()))[1]
        try:
            data=json.loads(raw)
            for item in data if isinstance(data,list) else [data]:
                versions.add(json.dumps(item,sort_keys=True,ensure_ascii=False))
        except (ValueError,TypeError):
            versions.add(raw)
    return result

def product_delta(old,new):
    changes=[]
    for key in sorted(old.keys()|new.keys()):
        if key not in old: changes.append('Added '+new[key][0])
        elif key not in new: changes.append('Removed '+old[key][0])
        elif old[key][1]!=new[key][1]: changes.append('Version data changed for '+new[key][0])
    if not changes: return '', ''
    return ('Products revised' if old.keys()!=new.keys() else 'Versions revised'), ' | '.join(changes)

def visible_changes(frame,include_dates,include_products):
    if frame.empty: return frame,0
    if not include_dates: frame=frame[frame.Reasons!='Update date changed']
    if include_products: return frame,0
    only=frame.Reasons.isin(['Products revised','Versions revised'])
    visible=frame[~only]
    return visible,len(set(frame.CVE)-set(visible.CVE))

def product_labels(db,rule,ids,day):
    """Show only product rows that actually satisfy this Watchlist."""
    labels={}
    for cid,v,p,_ in product_rows(db,rule,ids,day):
        label=' · '.join(s for s in (v,p) if s)
        if label: labels.setdefault(cid,{})[label]=None
    return {cid:' | '.join(names) for cid,names in labels.items()}

def kev_window(feeds,window):
    end=feeds.get('KEV')
    if not window or not end: return None,None
    return (date.fromisoformat(end)-timedelta(days=window-1)).isoformat(),end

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
        b['kev_start'],b['kev_end']=kev_window(b,window)
        b.update(window_start=period_start,window_end=end,ep_start=ep_start,compare=compare)
    if window and not ep_start <= b['EPSS'] <= end:
        row=new.execute("SELECT max(snapshot_date) FROM sources WHERE kind='EPSS' AND snapshot_date BETWEEN ? AND ?",(ep_start,end)).fetchone()
        b['score_day']=row[0]
    else: b['score_day']=b['EPSS']
    score_dates=dict(b,EPSS=b['score_day'])
    groups={}; ids=set()
    for name,r in rules.items():
        first,last=matches(old,a,r),matches(new,score_dates,r)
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
        candidates={cid for cid in first|last if compare and cid in before and cid in after
                    and before[cid][-1]!=after[cid][-1]}
        earlier=scoped_products(old,rule,candidates,a['EPSS'])
        latest=scoped_products(new,rule,candidates,b['score_day'])
        start=len(rows)
        for cid in first|last:
            prev,cur=before.get(cid),after.get(cid)
            flags=[]
            product_change=''
            kev_new=(kb.get(cid) is not None and b['kev_start']<=kb[cid]<=b['kev_end']) if window else (cid in kb and cid not in ka)
            if rule.get('alert_kev',True) and kev_new: flags.append('KEV addition')
            ev,n,score=movements(daily.get(cid,[]),t,steps,b['score_day'])
            if any(e[0]=='Up' for e in ev): flags.append('Crossed up')
            if n: flags.append('Persistent rise')
            if window and cur and cur[0] and period_start<=cur[0]<=end:
                flags.append('New publication')
            elif cur and not prev and compare:
                flags.append('New publication' if cur[0] and a['CVE']<=cur[0]<b['CVE'] else 'New to snapshot')
            if compare and prev and cur:
                if prev[3:-1]!=cur[3:-1]: flags.append('CVSS revised')
                if cid in candidates:
                    revision,product_change=product_delta(earlier.get(cid,{}),latest.get(cid,{}))
                    if revision: flags.append(revision)
                if prev[0]!=cur[0] or prev[2]!=cur[2]: flags.append('Record revised')
                if prev[1]!=cur[1] and not any('revised' in flag for flag in flags): flags.append('Update date changed')
            if any(e[0]=='Down' for e in ev): flags.append('Crossed down')
            if not compare and cid not in last: continue
            if cid not in last: flags.append('Left watchlist')
            if compare and cid not in first and prev: flags.append('Entered watchlist')
            if not flags: continue
            rows.append(dict(CVE=cid,Watchlist=name,ProductChange=product_change,Reasons=' · '.join(flags),KEV=kb.get(cid),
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
        names=product_labels(new,rule,changed & last,b['score_day'])
        names.update(product_labels(old,rule,changed-last,a['EPSS']))
        for r in rows[start:]: r['Products']=names.get(r['CVE'],'No product recorded')
    f=pd.DataFrame(rows)
    if len(f): f=f.sort_values(['priority','EPSS','CVSS','CVE'],ascending=[True,False,False,True]).drop(columns='priority')
    days={r[0] for r in new.execute("select snapshot_date from sources where kind='EPSS' and snapshot_date between ? and ?",(ep_start,min(end,b['EPSS']) if window else b['EPSS']))}
    return f,a,b,len(set().union(*(v[1] for v in groups.values()))),len(days)

ORDER=['KEV addition','Crossed up','Persistent rise','CVSS revised','New publication','Products revised','Versions revised','Record revised','New to snapshot','Entered watchlist','Left watchlist','Crossed down','Update date changed']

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
    from workspace import BRIEF_DAYS,briefing_days,set_briefing_days
    import sqlite3
    def keep_period():
        chosen=st.session_state.brief_period
        if chosen is None:
            st.session_state.brief_period=briefing_days()
            return
        try:
            set_briefing_days(chosen)
        except (OSError,sqlite3.Error):
            st.warning('Unable to save your date range. Please check access to your preferences folder.')
    window=period.segmented_control('Look Back',list(BRIEF_DAYS),format_func=lambda n:f'{n} days',
        default=briefing_days(),key='brief_period',on_change=keep_period,label_visibility='collapsed')
    if window is None: window=briefing_days()
    if not baseline:
        with filters:
            selected=st.multiselect('Watchlists',list(rules),default=list(rules))
            query=st.text_input('Find a CVE').strip().upper()
            st.button('Manage Watchlists',on_click=go,args=('Watchlists',))
        if not selected: return st.info('Choose a Watchlist under Filters.')
        return onboarding.current(db,selected,rules,query,window,go)
    with filters:
        selected=st.multiselect('Watchlists',list(rules),default=list(rules))
        reason_slot=st.empty()
        query=st.text_input('Find a CVE').strip().upper()
        include_products=st.checkbox('Include product and version-only changes',
            help='Show CVEs where only the matching products or their version ranges changed.')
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
    bounds=f"CVE {b['window_start']} to {b['window_end']} · KEV additions {b['kev_start']} to {b['kev_end']}"
    f,hidden=visible_changes(f,include,include_products)
    if hidden:
        st.caption(f'Product or version changes only · {hidden:,} hidden · Show under Filters.')
    if f.empty:
        st.info(f'{count:,} current matches and no changes to show · {bounds}.')
        st.caption(f'EPSS coverage {days}/{expected} · revision baseline {a["CVE"]}')
        return
    reason=reason_slot.selectbox('Change Type',['All changes']+[s for s in ORDER if f.Reasons.str.contains(s).any()],
        format_func=lambda s: {'Crossed up':'EPSS crossed upward','Crossed down':'EPSS crossed downward','Persistent rise':'Sustained EPSS increase'}.get(s,s))
    if reason!='All changes': f=f[f.Reasons.str.contains(reason)]
    if query: f=f[f.CVE.str.contains(query,regex=False)]
    if f.empty: return st.info('No CVEs match this search. Clear the search under Filters.')
    kev=f.loc[f.Reasons.str.contains('KEV addition'),'CVE'].nunique()
    flags=[]
    if b['score_day']!=b['EPSS']:
        flags.append('EPSS as of '+b['score_day'] if b['score_day'] else 'No EPSS in window')
    if days<expected: flags.append(f'EPSS {days}/{expected} dates')
    if not b['compare']: flags.append('Revisions unavailable')
    elif a['CVE']>b['window_start']: flags.append('Revisions since '+a['CVE'])
    if len(selected)<len(rules): flags.append(f'{len(selected)}/{len(rules)} Watchlists')
    if reason!='All changes': flags.append(reason)
    if query: flags.append(query)
    st.caption('  ·  '.join([f"{f.CVE.nunique():,} CVEs",f"{kev:,} KEV additions",bounds,*flags]))
    f,display=review_rows(f)
    import hashlib
    key=hashlib.sha256(pd.util.hash_pandas_object(display,index=False).values.tobytes()).hexdigest()
    event=drilldown.table(display,hide_index=True,width='stretch',height=min(458,38+35*len(display)),
        on_select='rerun',selection_mode='single-row-required',key='review_'+key,
        column_config={'CVE':st.column_config.TextColumn(width=145,pinned=True),
            'Vendor and Product':st.column_config.TextColumn(width=200),
            'EPSS':st.column_config.NumberColumn(format='%.3f%%',width=95),
            'Why It Appeared':st.column_config.TextColumn(width=275),
            'CVSS 3.x':st.column_config.NumberColumn(format='%.1f',width=88),
            'CVSS 4.0':st.column_config.NumberColumn(format='%.1f',width=88)},order='Published ↓ Descending')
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
        if getattr(row,'ProductChange',''): st.text(row.ProductChange)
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
    if pd.isna(first.EPSS): st.caption(f'No EPSS observation was available for this CVE on {b["score_day"]}.' if b['score_day'] else 'No EPSS date was available in this period.')
    with st.expander('Full Change Details'):
        evidence=detail.copy()
        for field in ['Threshold','EPSS']:
            evidence[field]=evidence[field].map(lambda v:f'{v:.3%}' if pd.notna(v) else 'No score')
        drilldown.table(evidence.set_index('Watchlist').T.astype(object).where(lambda t:t.notna(),'—').astype(str))
    with st.expander('Summary and Coverage'):
        st.caption(f'{count:,} current matches · {days} of {expected} EPSS dates available including the comparison day.')
        drilldown.table(pd.DataFrame([{'Source':key,'Earlier':a[key],'Latest':b[key]} for key in ['CVE','KEV','EPSS']]),hide_index=True)
        cols=st.columns(4)
        for col,label,pattern in zip(cols,['KEV Additions','EPSS Crossed Up','Sustained EPSS Increases','New or Revised CVEs'],ORDER[:3]+['New publication|CVSS revised|Record revised|Products revised|Versions revised']):
            col.metric(label,f'{f.loc[f.Reasons.str.contains(pattern),"CVE"].nunique():,}')
    with st.expander('How Changes Are Counted'):
        st.caption('KEV dates mark catalog additions. Exploitation may have started earlier.')
        st.caption('Product revisions compare only matching products and versions. Use Filters to include changes limited to these fields.')
        st.caption('CVSS revisions include preferred score, CVSS severity, version, vector, provider and role changes.')
        st.caption('Crossings compare consecutive daily scores, and persistent rises must continue through the last EPSS date.')
        st.caption('Each metric counts distinct CVEs across the selected Watchlists, including those that left.')
        st.caption('EPSS and threshold values in the CSV are fractions between zero and one.')
    out=f.assign(kev_window_start=b['kev_start'],kev_window_end=b['kev_end'],epss_score_date=b['score_day'],window_start=b["window_start"],window_end=b["window_end"],epss_comparison_start=b["ep_start"],**{key+'_'+suffix:d[key] for key in ('CVE','EPSS','KEV') for d,suffix in [(a,'start'),(b,'end')]})
    st.download_button('Download Changes',csv_export.export(out),csv_export.download_name('watchlist_changes.csv'),'text/csv')
