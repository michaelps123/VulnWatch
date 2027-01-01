"""Keep requested settings distinct from the snapshot currently on screen."""
from pathlib import Path
from sort_status import grid
import streamlit as st
import manager as m
from storage_view import size

PROFILES={
    'Compact':('Latest day','Lowest storage. No NVD enrichment, saved comparison snapshots or supplemental history.'),
    'Essential':('Latest day','Current scores with configured NVD years. No daily EPSS trends.'),
    'Rolling 30':('Last 30 daily dates','Default for new installs. Recent EPSS changes and crossings with less storage than Standard.'),
    'Standard':('90 daily dates + earlier month ends','Recent changes and KEV comparisons where dates overlap. Older history is sampled.'),
    'Research':('Daily since April 2021','Long-term analysis. The first build can take hours and exceed 100 GiB.'),
    'Custom':('Daily from a chosen date','Control history and disk usage by selecting the start date.'),
}

def active_profile(c):
    return (c.get('applied') or {}).get('profile') or 'Imported or restored'

def pending_profile(c):
    a=c.get('applied') or {}
    if a.get('profile')!=c['profile']: return c['profile']
    if (c['profile']=='Custom' and c['start']!=a.get('start')) or (c['profile']!='Compact' and m.nvd_years(c,m.today())!=sorted(a.get('years',[]))):
        return c['profile']+' with new settings'
    return ''

def compare_profiles(c):
    st.caption('All profiles include the full published CVE and current KEV catalogs.')
    data=[]
    for name,(history,effect) in PROFILES.items():
        estimate='By date'
        if name!='Custom':
            _,raw,db=m.required(dict(c,profile=name))
            estimate=size(raw+db)
        data.append({'Profile':name,'EPSS history':history,'Est. new data':estimate,'What changes':effect})
    grid(st.table,data,order='Profile (setup order)')
    st.caption('Estimates include downloads and a new database, before backups and temporary files.')

def sidebar(c,path,sources,tab):
    def compare():
        st.session_state.analysis='Data Sources & Methodology'
        st.session_state.data_section='Configuration'
        st.session_state.compare_profiles=True
    current=Path(path).resolve()==(Path(c['active'])/m.CURRENT).resolve()
    profile=active_profile(c) if current else 'Other database'
    n=sources.loc[sources.kind=='EPSS','snapshot_date'].nunique()
    st.markdown('**Data Profile · '+profile+'**')
    st.caption('No EPSS dates' if not n else '1 EPSS date · Current scores only' if n==1 else f'{n:,} EPSS dates · History available')
    if current and (p:=pending_profile(c)):
        st.caption('Next refresh · '+p)
    if tab!='Data Sources & Methodology':
        st.button('Compare Profiles',key='profile_guide',on_click=compare,width='stretch')
