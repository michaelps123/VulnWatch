"""Local links for display frames only. Preserve raw identifiers in data and exports."""
from sort_status import grid
from urllib.parse import urlsplit
import pandas as pd
import streamlit as st
from vulnerability_data import CVE

def route():
    cid=st.query_params.get('cve','').upper()
    if cid and cid!=st.session_state.get('_opened_cve'):
        st.session_state['_opened_cve']=cid
        if CVE.fullmatch(cid):
            st.session_state.analysis='CVE Explorer'
            st.session_state.explore_id=cid
        else:
            st.warning('This link needs a complete CVE identifier.')
    if cid and st.session_state.get('analysis')!='CVE Explorer':
        del st.query_params['cve']
        st.session_state.pop('_opened_cve',None)

def link(cid):
    if not isinstance(cid,str) or not CVE.fullmatch(cid): return None
    url=urlsplit(st.context.url or 'http://127.0.0.1:8537/')
    return url._replace(query='cve='+cid.upper(),fragment='').geturl()

def table(frame,renderer=None,**kwargs):
    if isinstance(frame,pd.DataFrame) and len(frame):
        if frame.index.name in ('cve_id','CVE') and frame.index.name not in frame.columns:
            frame=frame.reset_index()
            kwargs.setdefault('hide_index',True)
        for col in ('CVE','cve_id','CVE ID'):
            if col not in frame.columns:continue
            ids=frame[col].dropna()
            if ids.empty or not ids.map(lambda v:isinstance(v,str) and bool(CVE.fullmatch(v))).all():continue
            frame=frame.copy()
            frame[col]=frame[col].map(link)
            config=dict(kwargs.get('column_config') or {})
            config[col]=st.column_config.LinkColumn('CVE',display_text=r'.*cve=(CVE-[0-9]+-[0-9]+)$',
                help='Open in CVE Explorer',width=160,pinned=True)
            kwargs['column_config']=config
            break
    return grid(renderer or st.dataframe,frame,**kwargs)

def chart(fig,key):
    """Route only an explicit point selection with a validated CVE identifier."""
    def open_point():
        points=st.session_state.get(key,{}).get('selection',{}).get('points',[])
        if len(points)!=1:return
        custom=points[0].get('customdata') or []
        if custom and isinstance(custom[0],str) and CVE.fullmatch(custom[0]):
            st.session_state.analysis='CVE Explorer'
            st.session_state.explore_id=custom[0]
    st.plotly_chart(fig,key=key,on_select=open_point,selection_mode='points')
