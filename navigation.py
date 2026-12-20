"""One navigation control and one page-local filter surface for every view."""
import os
from pathlib import Path
import streamlit as st
from presentation import PAGES

def header():
    pending=st.session_state.pop('pending_view',None)
    if pending:
        st.session_state.update(pending)
    if 'analysis' in st.session_state and st.session_state.analysis is None:
        st.session_state.analysis='Data Sources & Methodology'
    tab=st.sidebar.radio('View',list(PAGES),key='analysis')
    quick=None
    if tab=='My Briefing':
        title,quick,actions=st.columns([4.5,3.1,1.55],vertical_alignment='center')
    else:
        title,actions=st.columns([7.6,1.55],vertical_alignment='center')
    title.title(tab)
    st.sidebar.caption('VulnWatch Trends · 0.27 Beta 2')
    menu=actions.popover('Filters',icon=':material/tune:',width='stretch')
    with menu:
        page=st.container()
        cohort=st.container()
        saved=st.container()
        with st.expander('Data Snapshot'):
            path=st.text_input('Database file',os.environ.get('VULNWATCH_DB','runs/latest.sqlite'),key='snapshot_file')
            st.caption('This database supplies all views.')
            st.caption('VulnWatch Trends v0.27-beta.2 · Local dashboard')
    if not Path(path).is_file():
        st.error('Choose an existing database under Filters → Data Snapshot.')
        st.stop()
    return tab,path,quick,page,cohort,saved
