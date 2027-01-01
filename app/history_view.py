import drilldown
def cvss_columns(frame):
    return frame.rename(columns={'severity':'CVSS Severity','severity_before':'Previous CVSS Severity','severity_after':'Current CVSS Severity'})

import os
from pathlib import Path
import streamlit as st
import pandas as pd
import csv_export
import plotly.express as px
from history import consolidate,lookup
from history_report import package

@st.cache_data(max_entries=3,show_spinner=False)
def calculate(paths,fingerprints,threshold,minimum,window):
    return consolidate(paths,threshold,minimum,window)

def render(current,filters):
    st.subheader('Historical Trends')
    st.caption('Follow CVE records and catalog membership across consecutive observations.')
    with filters.expander('Snapshot Files'):
        earlier=st.text_area('Earlier databases · one per line',os.getenv('VULNWATCH_HISTORY','../v0.11/runs/before.sqlite\n../v0.11/runs/mid.sqlite'))
    paths=[x.strip() for x in earlier.splitlines() if x.strip()]+[current]
    if len(paths)<2 or not all(Path(p).is_file() for p in paths):
        st.info('Choose at least one earlier database and check that each file exists.')
        return
    with filters.form('streak'):
        threshold=st.number_input('EPSS threshold (%)',0.,100.,10.,.5)/100
        minimum=st.number_input('Minimum days or changes',2,30,3)
        window=st.number_input('Latest observation dates',3,366,7)
        st.form_submit_button('Apply history settings')
    if window<=minimum:
        st.warning('Include at least one more observation than the required changes.')
        return
    keys=[(Path(p).resolve().as_posix(),Path(p).stat().st_mtime_ns,Path(p).stat().st_size) for p in paths]
    with st.spinner('Reading successive snapshots and checking publication states'):
        meta,d=calculate(paths,keys,threshold,minimum,window)
    i=d['intervals']
    k=d['kev']
    for col,(label,value) in zip(st.columns(4),[
        ('New publications',d['window'].iloc[0].published_in_window),('Numeric changes',i.numeric_changes.sum()),
        ('CVSS Severity Band Changes',i.band_changes.sum()),('KEV additions incl. returns',k.change.isin(['added','re-added']).sum())]):
        col.metric(label,f'{value:,.0f}')
    st.download_button('Consolidated HTML report and CSVs',package(meta,d),csv_export.download_name('Historical-Trends.zip'),'application/zip')
    st.caption('The export includes local paths and counts score changes between adjacent snapshots.')
    st.subheader('CVE Lifecycle')
    cid=st.text_input('CVE identifier','CVE-2024-3157').strip().upper()
    if cid:
        cves,kev,epss=lookup(paths,cid)
        absent=d['absent_cves']
        evidence=absent[absent.cve_id==cid].set_index('end').state.to_dict()
        cves['state']=[evidence.get(r.cutoff,r.state) for r in cves.itertuples()]
        st.caption('Only a verified archive record confirms rejection when a CVE disappears.')
        drilldown.table(cvss_columns(cves),order='cutoff ↑')
        revisions=d['scores'].query('cve_id==@cid')
        if len(revisions): drilldown.table(cvss_columns(revisions),order='start ↑')
        if len(kev): drilldown.table(kev,order='catalog ↑')
        if len(epss) and epss.probability.notna().any():
            dates=pd.to_datetime(epss.observed)
            epss['segment']=((dates.diff().dt.days!=1)|(epss.model!=epss.model.shift())).cumsum().astype(str)
            from chart_coverage import individual
            individual(epss,px.line(epss,render_mode='svg',x='observed',y='probability',color='model',line_group='segment',markers=True,title='EPSS Observations by Date'),'history_epss')
            st.download_button('CVE probability history',csv_export.export(epss),csv_export.download_name(cid+'-epss.csv'))
        else: st.info('No EPSS observations for this identifier.')
    st.subheader('Publication and Scoring Intervals')
    drilldown.table(i,order='start ↑')
    st.caption('Each interval tracks publications and rating changes between adjacent snapshots.')
    scores=d['scores']
    categories=filters.multiselect('Revision categories',sorted(scores.category.unique()))
    drilldown.table(cvss_columns(scores[scores.category.isin(categories)] if categories else scores),order='start ↑ · CVE ↑')
    st.subheader('KEV Transitions')
    st.caption('The first catalog sets the baseline for subsequent membership changes.')
    drilldown.table(d['catalogs'],order='catalog ↑')
    drilldown.table(k,order='to_catalog ↑ · CVE ↑')
    st.subheader('Persistent EPSS Movements')
    st.caption(f'Streaks require {minimum} daily moves or {minimum} days at or above {threshold:.1%} within one uninterrupted model series.')
    drilldown.table(d['daily'],order='observed ↑')
    p=d['persistent']
    st.caption('Net change measures percentage points over the active directional streak.')
    if filters.checkbox('Only rising or falling streaks',True):
        p=p[(p.up_steps>=minimum)|(p.down_steps>=minimum)]
    drilldown.table(p.head(500),order='net_pp ↓ (absolute change)')
    with st.expander('Source Coverage and provenance'):
        drilldown.table(d['coverage'],order='start ↑')
        drilldown.table(d['sources'],order='cutoff ↑')
