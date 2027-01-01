"""Report unique disk use and external hard links without counting the same file twice."""
from pathlib import Path
import os
import streamlit as st
import manager as m
from storage_view import size
from platform_io import disk_bytes,redirected

def usage(roots):
    files={}
    folders=set(Path(r).resolve() for r in roots)
    for root in folders:
        if any(root!=p and root.is_relative_to(p) for p in folders):continue
        if not root.is_dir():continue
        def fail(exc): raise exc
        for folder,dirs,names in os.walk(root,onerror=fail):
            dirs[:]=[d for d in dirs if not redirected(Path(folder)/d)]
            for name in names:
                p=Path(folder)/name
                if redirected(p) or not p.is_file():continue
                stat=p.stat()
                item=files.setdefault((stat.st_dev,stat.st_ino),[disk_bytes(stat),stat.st_nlink,0])
                item[2]+=1
    return sum(v[0] for v in files.values()),sum(n for n,links,count in files.values() if links>count)

def panel(c):
    st.subheader('Shared Data Library')
    st.caption('Compatible releases use the same snapshots, Watchlists and backup settings here.')
    st.code(str(m.BASE),language=None,wrap_lines=True)
    with st.container(border=True):
        st.caption('This inventory includes retained snapshots, source archives, reports and backups across the configured folders.')
        st.text('Data · '+c['data']+'\nBackups · '+c['backups'])
        if m.busy():
            st.info('Storage is changing. Reopen this view when the operation finishes.')
            return
        try:
            total,shared=usage([m.BASE,c['data'],c['backups']])
        except OSError:
            st.warning('Some folders could not be read. Check your storage locations.')
            return
        a,b,d=st.columns(3)
        a.metric('Library Files',size(total))
        b.metric('Shared With Other Folders',size(shared))
        d.metric('Library Only',size(total-shared))
        st.caption('Each file counts once. Shared files have other hard links and are not independent backups.')
        info=m.read(Path(c['active'])/'library-import.json')
        if info:
            st.caption(f"Imported {len(info['databases'])} databases and {info['inputs']} distinct source files. Earlier releases keep separate Watchlists and schedules.")
        if st.button('Verify Library Evidence',disabled=m.busy()):
            m.launch('verify-library')
            st.session_state.waiting=True
            st.rerun()
