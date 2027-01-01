import csv_export
import drilldown
def cvss_columns(frame):
    return frame.rename(columns={'severity':'CVSS Severity','severity_before':'Previous CVSS Severity','severity_after':'Current CVSS Severity'})

"""Streamlit comparison view for complete snapshots, independent of cohort filters."""
from pathlib import Path
import os
import streamlit as st
from snapshots import compare,summary,bundle,inspect,connect,closing

def render(current,filters):
    st.subheader('Compare Periods')
    st.caption('Compare complete snapshots using each feed’s own cutoff date.')
    history=os.getenv('VULNWATCH_HISTORY','../v0.11/runs/before.sqlite\n../v0.11/runs/mid.sqlite')
    files=[os.getenv('VULNWATCH_BEFORE','../v0.11/runs/before.sqlite'),*history.splitlines(),current]
    with filters.expander('Snapshot Files'):
        paths=st.text_area('One database per line','\n'.join(dict.fromkeys(files))).splitlines()
    available={}
    for path in paths:
        if not Path(path).is_file(): continue
        with closing(connect(path,True)) as db:
            stamp=db.execute("SELECT snapshot_date FROM sources WHERE kind='CVE'").fetchone()[0]
            label=stamp if stamp not in available else stamp+' · '+Path(path).name
            available[label]=path
    if len(available)<2:
        st.info('Add a second snapshot under Snapshot Files.')
        return
    labels=sorted(available)
    left=right=filters
    earlier=left.selectbox('From Snapshot',labels[:-1])
    later=right.selectbox('To Snapshot',labels[labels.index(earlier)+1:],index=len(labels)-labels.index(earlier)-2)
    previous,current=available[earlier],available[later]
    if not Path(previous).is_file():
        st.info('Select an earlier SQLite snapshot to compare.')
        return
    with filters:
        days=[]
        for label,path in [('Earlier',previous),('Later',current)]:
            with closing(connect(path,True)) as db:
                m=inspect(db)
                dates=sorted(m.loc[m.kind=='EPSS','snapshot_date'],reverse=True)
                days.append(st.selectbox(label+' EPSS observation',dates or [None]))
        t=st.number_input('EPSS crossing threshold (%)',0.,100.,10.,.5)/100
    st.caption(f'{earlier} → {later} · EPSS crossing threshold {t:.1%}')
    if not st.button('Compare snapshots'): return
    with st.spinner('Comparing records and preparing CSVs'):
        info,data=compare(previous,current,t,*days)
        s=summary(info,data)
    st.write(f"CVE snapshots {info['before']['CVE']} → {info['after']['CVE']}")
    cols=st.columns(4)
    cols[0].metric('New publications',s['publications'].get('new publication',0))
    cols[1].metric('Changed numeric scores',s['numeric_changes'])
    cols[2].metric('CVSS Severity Band Changes',s['severity_band_changes'])
    cols[3].metric('KEV additions',s['kev'].get('added',0) if 'kev' in s else 'Unavailable')
    st.download_button('Download summary, CSVs and manifests',bundle(info,data),csv_export.download_name('snapshot-changes.zip'),'application/zip',on_click='ignore')
    st.caption('The ZIP includes all rows and local paths beyond the 100-row previews.')
    st.subheader('Publications')
    st.write(s['publications'])
    st.caption('Records first seen with an earlier publication date are counted as backfills.')
    drilldown.table(data['publications'].head(100),order='published ↑ · CVE ↑')
    if s['absent_cves']: st.write('Absent from later snapshot',s['absent_cves'])
    st.subheader('Preferred CVSS Changes')
    st.write(s['scores'])
    st.caption('Numeric changes include provider and version switches between two scored records.')
    scores=data['scores']
    if len(scores):
        drilldown.table(scores.groupby(['severity_before','severity_after']).size().reset_index(name='CVEs').rename(columns={'severity_before':'Previous CVSS Severity','severity_after':'Current CVSS Severity'}),order='Previous CVSS Severity ↑ · Current CVSS Severity ↑')
        drilldown.table(cvss_columns(scores.sort_values('delta',key=lambda x:x.abs(),ascending=False).head(100)),order='delta ↓ (absolute value)')
    st.subheader('KEV Membership')
    st.caption('Catalog dates bound the observed additions and removals.')
    st.write(info['before']['KEV'],'→',info['after']['KEV'],info['kev_status'])
    if 'kev' in data:
        st.write(s['kev'])
        drilldown.table(data['kev'].head(100),order='added ↑')
    st.subheader('EPSS Movements')
    st.write(info['epss_status'])
    if 'epss' in data:
        st.write(' → '.join(info['epss_days']), ' · models ', ' → '.join(info['models']))
        if len(set(info['models']))>1 or 'unknown' in info['models']:
            st.warning('Model changed or unknown. Probability shifts may reflect the model.')
        st.write(s['epss'])
        st.write('Threshold crossings',s['threshold_crossings'])
        st.caption('Changes are measured in percentage points for CVEs observed on both dates.')
        drilldown.table(data['epss'].dropna(subset=['delta_pp']).sort_values('delta_pp',key=lambda x:x.abs(),ascending=False).head(100),order='delta_pp ↓ (absolute value)')
    st.subheader('Source Coverage')
    st.caption('Percent of each published CVE population with dates, preferred scores, independent NVD scores, KEV Membership or latest EPSS observations. Blank means unavailable. Coverage uses the latest feed even if different observation dates were selected above.')
    drilldown.table(data['coverage'])
