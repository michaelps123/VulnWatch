def cvss_columns(frame):
    return frame.rename(columns={'severity':'CVSS Severity','severity_before':'Previous CVSS Severity','severity_after':'Current CVSS Severity'})

"""Exact lookup is independent of scoped publication results."""
import json,os
from pathlib import Path
from zipfile import ZipFile
import pandas as pd
import csv_export
import plotly.express as px
from sort_status import grid
import streamlit as st
from vulnerability_data import CVE,sha
from trends_analytics import query
from scoring import evidence,compare_rows
from attribution import mappings
from history import lookup

def record(db,cid):
    return query(db,"""SELECT c.*,t.snapshot_date,t.path,t.sha256,
        EXISTS(SELECT 1 FROM selected s WHERE s.cve_id=c.cve_id) in_selection
        FROM cves c JOIN sources t ON t.id=c.source_id WHERE c.cve_id=?""",(cid,))

def original(path,digest,cid):
    from library_paths import resolve
    path=resolve(path,digest)
    if sha(path)!=digest: raise ValueError('Archive checksum mismatch')
    with ZipFile(path) as z:
        names=[n for n in z.namelist() if n.rsplit('/',1)[-1]==cid+'.json']
        if len(names)!=1: raise ValueError('Expected one matching source record')
        raw=z.read(names[0])
        if json.loads(raw)['cveMetadata']['cveId']!=cid: raise ValueError('Source identifier mismatch')
        return raw

def ratings(f,cid):
    st.subheader('CVSS Assessments')
    st.caption('Each rating names its scoring provider and uses its own version’s CVSS severity scale.')
    if f.empty:
        st.info('No supported assessments are available for this record.')
        return
    grid(st.dataframe,f[['role','provider','version','score','severity','snapshot_date']].rename(columns={'role':'Role','provider':'Score Provider','version':'Version','score':'Base Score','severity':'CVSS Severity','snapshot_date':'Source Date'}),hide_index=True,order='Role (CNA first) · Version ↓ · Base Score ↓')
    versions=sorted(f.version.unique(),reverse=True)
    if len(versions)>1:
        chosen=st.radio('Assessment Version',['All Versions',*versions],horizontal=True,key='assessment_'+cid)
        if chosen!='All Versions': f=f[f.version==chosen].reset_index(drop=True)
    options=list(f.index)
    labels={i:f"{r.role} · {r.provider or 'Unknown'} · v{r.version} · {r.score:.1f} · #{r.id}" for i,r in f.iterrows()}
    if len(options)>1:
        requested=st.session_state.pop('requested_pair',None)
        matched=next((i for i in options if f.loc[i,'role']=='CNA' and
                      ((f.version==f.loc[i,'version'])&(f.role!='CNA')).any()),0)
        if requested and requested[0]==cid:
            matched=next((i for i in options if f.loc[i,'id']==requested[1]),matched)
            st.session_state['a_'+cid+'_'+str(len(options))]=matched
            st.session_state[f'b_{cid}_{matched}_{len(options)}']=next(i for i in options if f.loc[i,'id']==requested[2])
        a=st.selectbox('First Assessment',options,index=matched,format_func=labels.get,key='a_'+cid+'_'+str(len(options)))
        other=[i for i in options if i!=a]
        other.sort(key=lambda i:(f.loc[i,'version']!=f.loc[a,'version'],f.loc[i,'role']==f.loc[a,'role']))
        b=st.selectbox('Second Assessment',other,format_func=labels.get,key=f'b_{cid}_{a}_{len(options)}')
        compare_rows(f.loc[a],f.loc[b],f'only_{cid}_{a}_{b}')
    else: st.code(f.iloc[0].vector or 'Vector unavailable',language=None,wrap_lines=True)
    with st.expander('Original Score Observations'):
        st.caption('Inspect each source assessment, including its provider identifier and original metric fields.')
        for row in f.itertuples():
            st.text(f'{row.provider} · {row.provider_id} · {row.kind} · {row.snapshot_date}')
            st.json(json.loads(row.context or '{}'),expanded=False)
        st.download_button('Download assessments',csv_export.export(f),csv_export.download_name(cid+'-scores.csv'),'text/csv')

def detail(db,cid,current):
    if not CVE.fullmatch(cid):
        st.warning('Enter a complete identifier such as CVE-2026-145708.')
        return
    hit=record(db,cid)
    if hit.empty:
        st.info('This CVE is absent from the published set in the active snapshot.')
        st.markdown(f'[Check NVD for {cid}](https://nvd.nist.gov/vuln/detail/{cid})')
        return
    r=hit.iloc[0]
    st.subheader(cid)
    if not r.in_selection: st.info('This record is outside your active filters and is shown by exact ID.')
    st.caption(f"Assigned by {r.cna or 'Unknown'} · Published {r.published or 'Unknown'} · Updated {r.updated or 'Unknown'}")
    st.text(r.description or 'No English description available.')
    st.markdown(f'[CVE.org record](https://www.cve.org/CVERecord?id={cid}) · [NVD record](https://nvd.nist.gov/vuln/detail/{cid})')
    scores=evidence(db,cid)
    product=mappings(db,cid)
    ep=query(db,'SELECT observed,probability,percentile,model FROM epss WHERE cve_id=? ORDER BY observed',(cid,))
    kev=query(db,'SELECT * FROM kev WHERE cve_id=?',(cid,))
    dates=dict(db.execute('SELECT kind,max(snapshot_date) FROM sources GROUP BY kind'))
    pref=scores[scores.role.isin(['CNA','CISA_ADP','ADP'])].copy()
    pref['rank']=pref.role.map({'CNA':0,'CISA_ADP':1,'ADP':2})
    pref=pref.sort_values(['rank','version','score','id'],ascending=[True,False,False,True])
    cols=st.columns(3)
    cols[0].metric('Preferred CVSS',f'{pref.iloc[0].score:.1f} · {pref.iloc[0].severity}' if len(pref) else 'Unscored')
    cols[0].caption(f'v{pref.iloc[0].version} · {pref.iloc[0].role}' if len(pref) else 'No CNA or ADP rating')
    cols[1].metric('KEV','Listed' if len(kev) else 'Unlisted' if 'KEV' in dates else 'Unavailable')
    cols[1].caption('Catalog · '+dates.get('KEV','Unavailable'))
    latest=ep[ep.observed==dates.get('EPSS')]
    cols[2].metric('EPSS',f'{latest.iloc[0].probability:.3%}' if len(latest) else 'Unavailable')
    cols[2].caption('Observation · '+dates.get('EPSS','Unavailable'))
    ratings(scores,cid)
    st.subheader('Affected Vendors & Products')
    st.caption('Source vendor names and mapping providers are preserved alongside display groups.')
    if len(product):
        grid(st.dataframe,product[['vendor_group','vendor','product','provider','role']].drop_duplicates(),hide_index=True,order='vendor ↑ · product ↑')
        with st.expander('Affected Versions and Original Entries'):
            idx=st.selectbox('Affected Entry',list(product.index),format_func=lambda i:f"{i+1} · {product.loc[i,'vendor']} · {product.loc[i,'product']}",key='prod_'+cid)
            st.json(json.loads(product.loc[idx,'raw_json']))
            st.download_button('Download affected entries',csv_export.export(product),csv_export.download_name(cid+'-affected.csv'),'text/csv')
    else: st.info('No affected entries were supplied.')
    st.subheader('Exploitation Indicators')
    st.caption('EPSS shows dated probability estimates and KEV records the catalog addition date.')
    if len(kev):
        st.write('Added to KEV',kev.iloc[0].added)
        from ssvc_view import details
        details(db,cid,'explorer')
        st.text(kev.iloc[0].action or 'No action text supplied.')
    if len(ep):
        gaps=pd.to_datetime(ep.observed).diff().dt.days.gt(35)
        ep['segment']=(gaps | ep.model.ne(ep.model.shift())).cumsum()
        fig=px.line(ep,render_mode='svg',x='observed',y='probability',color='model',line_group='segment',markers=True,hover_data=['percentile'])
        fig.update_yaxes(tickformat='.2%',title='EPSS')
        from chart_coverage import individual
        individual(ep,fig,'explorer_epss')
        st.download_button('Download EPSS history',csv_export.export(ep),csv_export.download_name(cid+'-epss.csv'),'text/csv')
    else: st.info('No EPSS observations for this CVE.')
    st.subheader('CVE Lifecycle')
    st.caption('Snapshot dates bound observed changes and may differ from the actual revision dates.')
    earlier=os.getenv('VULNWATCH_HISTORY','../v0.11/runs/before.sqlite\n../v0.11/runs/mid.sqlite').splitlines()
    paths=[p for p in earlier if Path(p).is_file() and Path(p).resolve()!=Path(current).resolve()]+[current]
    if len(paths)>1:
        try:
            c,k,_=lookup(paths,cid)
            grid(st.dataframe,cvss_columns(c.drop(columns=['vector'],errors='ignore')),hide_index=True,order='cutoff ↑')
            if len(k): grid(st.dataframe,k,hide_index=True,order='catalog ↑')
        except ValueError as exc: st.info(str(exc))
    else: st.info('Add earlier snapshots to see rating history.')
    with st.expander('Source Record & References'):
        st.caption('Load the original JSON from the checksum-verified CVE archive.')
        st.code(r.sha256,language=None,wrap_lines=True)
        if st.button('Load original CVE record'):
            try:
                raw=original(r.path,r.sha256,cid)
                data=json.loads(raw)
                for ref in data.get('containers',{}).get('cna',{}).get('references',[]):
                    st.text(ref.get('url',''))
                st.json(data,expanded=False)
                st.download_button('Download original JSON',raw,csv_export.download_name(cid+'-Record.json',raw=False),'application/json')
            except (OSError,ValueError) as exc: st.warning(str(exc))

def render(db,current):
    st.caption('Exact ID searches the entire snapshot, while the browse list follows your filters.')
    cid=st.text_input('Global CVE Search',placeholder='CVE-2026-145708',key='explore_id').strip().upper()
    if cid: return detail(db,cid,current)
    f=query(db,'SELECT * FROM selected ORDER BY published DESC,cve_id LIMIT 500')
    if f.empty: st.info('No records match these filters.');return
    st.caption('Select a row to open one of the 500 most recent matches.')
    import drilldown
    event=drilldown.table(cvss_columns(f),hide_index=True,on_select='rerun',selection_mode='single-row',key='browse',order='published ↓ · CVE ↑')
    st.download_button('Download preview',csv_export.export(f),csv_export.download_name('explorer.csv'),'text/csv')
    if event.selection.rows: detail(db,f.iloc[event.selection.rows[0]].cve_id,current)
