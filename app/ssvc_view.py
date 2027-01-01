"""Read CISA ADP evidence on demand from the exact local CVE archive."""
import json,os,sqlite3
from contextlib import closing
from pathlib import Path
from zipfile import BadZipFile
from sort_status import grid
import streamlit as st
from vulnerability_data import CVE
from drilldown import link

def assessments(record,cid):
    if record.get('cveMetadata',{}).get('cveId')!=cid: raise ValueError('Wrong CVE record')
    rows=[]
    for adp in record.get('containers',{}).get('adp',[]):
        if adp.get('providerMetadata',{}).get('shortName','').upper()!='CISA-ADP':continue
        for metric in adp.get('metrics',[]):
            other=metric.get('other') or {}
            if other.get('type','').lower()!='ssvc':continue
            item=other.get('content') or {}
            if item.get('id',cid)!=cid:continue
            fields={k:v for pair in item.get('options',[]) if isinstance(pair,dict) for k,v in pair.items()}
            rows.append({'Assessed':item.get('timestamp') or 'Undated',
                         **{k:fields.get(k,'Unavailable') for k in ('Exploitation','Automatable','Technical Impact')},
                         'Version':item.get('version','Unknown'),'Role':item.get('role','Unknown')})
    return rows

def read_one(row,cid):
    from explorer import original
    day,path,digest=row
    try:
        results=assessments(json.loads(original(path,digest,cid)),cid)
        if not results:return [dict(Snapshot=day,Status='No CISA SSVC recorded')]
        return [dict(Snapshot=day,Status='Reported',**item) for item in results]
    except (OSError,ValueError,BadZipFile,KeyError,TypeError,AttributeError,RuntimeError):
        return [dict(Snapshot=day,Status='Record unavailable or failed verification')]

def source(db):
    return db.execute("SELECT snapshot_date,path,sha256 FROM sources WHERE kind='CVE' ORDER BY snapshot_date DESC LIMIT 1").fetchone()

def details(db,cid,key):
    if not CVE.fullmatch(cid):return
    row=source(db)
    if not row:return
    st.caption('CISA SSVC describes exploitation, whether attacks can be automated and the technical impact at the assessment date.')
    token=(cid,row[2])
    if st.button('View CISA SSVC',key='ssvc_'+key):
        with st.spinner('Verifying the local CVE archive…'):
            st.session_state[key+'_ssvc_data']=(token,read_one(row,cid))
    cached=st.session_state.get(key+'_ssvc_data')
    if not cached or cached[0]!=token:return
    result=cached[1]
    for entry in result:
        if entry['Status']=='Reported':
            for col,label in zip(st.columns(3),('Exploitation','Automatable','Technical Impact')):
                col.metric(label,str(entry[label]).capitalize())
            st.caption(f"CISA-ADP · {entry['Role']} · SSVC {entry['Version']} · Assessed {entry['Assessed']} · CVE snapshot {entry['Snapshot']}")
        else:st.info(entry['Status']+' · '+entry['Snapshot'])
    history=[Path(p) for p in os.getenv('VULNWATCH_HISTORY','').splitlines() if p]
    if history and st.button('Compare Saved SSVC Assessments',key='compare_ssvc_'+key):
        rows=[]
        with st.spinner('Checking retained archives…'):
            for path in history:
                try:
                    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as old:
                        ref=source(old)
                        if not ref: raise ValueError()
                        rows.extend(read_one(ref,cid))
                except (sqlite3.Error,OSError,ValueError):
                    rows.append({'Snapshot':path.name,'Status':'Snapshot unavailable'})
        st.session_state[key+'_ssvc_history']=(token,rows+result)
    previous=st.session_state.get(key+'_ssvc_history')
    if previous and previous[0]==token:
        st.caption('Saved snapshots show what was recorded on each date. They cannot establish every change between dates.')
        grid(st.dataframe,previous[1],hide_index=True)

def picker(db,k):
    with st.expander('KEV Details & CISA SSVC'):
        cid=st.selectbox('Find a listed CVE',k.cve_id.tolist(),index=None,placeholder='Search by CVE ID',key='kev_ssvc_id')
        if cid:
            item=k[k.cve_id==cid].iloc[0]
            st.markdown(f'[{cid}]({link(cid)}) · Open in CVE Explorer')
            st.text(f'{item.vendor} · {item["product"]} · KEV added {item.added}')
            details(db,cid,'kev')
