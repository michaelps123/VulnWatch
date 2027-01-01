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
    menu=actions.popover('Filters',icon=':material/tune:',width='stretch')
    with menu:
        page=st.container()
        cohort=st.container()
        saved=st.container()
        import csv_export
        csv_export.page.set(tab)
        with st.expander('CSV Exports'):
            raw=st.checkbox('Raw research CSV',key='raw_csv_export')
            csv_export.raw_mode.set(bool(raw))
            if raw:
                st.warning('Raw files preserve formula-like text. Do not open them directly in a spreadsheet.')
            else:
                st.caption('CSV downloads prefix potential formulas with an apostrophe. Import text columns as text.')
            st.caption('Saved reports retain their original format. Use the app download buttons. Direct table export and clipboard copy are disabled.')
        with st.expander('Data Snapshot'):
            path=st.text_input('Database file',os.environ.get('VULNWATCH_DB','runs/latest.sqlite'),key='snapshot_file')
            st.caption('This database supplies all views.')
            st.caption('VulnWatch Trends v1.0.0 · Local dashboard')
    if not Path(path).is_file():
        st.error('Choose an existing database under Filters → Data Snapshot.')
        st.stop()
    return tab,path,quick,page,cohort,saved
