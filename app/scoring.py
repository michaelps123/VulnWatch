"""Human-readable base metrics for same-version comparisons."""
import pandas as pd
from sort_status import grid
import streamlit as st
from components import parse
from trends_analytics import query
from vulnerability_data import severity

LABELS={'AV':'Attack Vector','AC':'Attack Complexity','Au':'Authentication','PR':'Privileges Required',
        'UI':'User Interaction','S':'Scope','AT':'Attack Requirements','C':'Confidentiality',
        'I':'Integrity','A':'Availability','VC':'Vulnerable System Confidentiality','VI':'Vulnerable System Integrity',
        'VA':'Vulnerable System Availability','SC':'Subsequent System Confidentiality',
        'SI':'Subsequent System Integrity','SA':'Subsequent System Availability'}
VALUES={'AV':dict(N='Network',A='Adjacent',L='Local',P='Physical'),'AC':dict(L='Low',M='Medium',H='High'),
        'Au':dict(M='Multiple',S='Single',N='None'),'UI':dict(N='None',R='Required',P='Passive',A='Active'),
        'AT':dict(N='None',P='Present'),'S':dict(U='Unchanged',C='Changed')}
IMPACT=dict(N='None',P='Partial',C='Complete',L='Low',H='High')

def differences(a,b,version):
    x,y=parse(a,version),parse(b,version)
    if x is None or y is None: return None
    labels=LABELS if version!='2.0' else {**LABELS,'AV':'Access Vector','AC':'Access Complexity'}
    return pd.DataFrame([dict(metric=labels[k],left=VALUES.get(k,IMPACT)[x[k]],
                              right=VALUES.get(k,IMPACT)[y[k]],changed=x[k]!=y[k]) for k in x])

def evidence(db,cid):
    return query(db,"""SELECT s.id,s.role,s.provider,s.provider_id,s.version,s.score,s.severity,s.vector,
        t.kind,t.snapshot_date,t.sha256,s.context FROM scores s JOIN sources t ON t.id=s.source_id
        WHERE s.cve_id=? ORDER BY CASE s.role WHEN 'CNA' THEN 0 WHEN 'NVD' THEN 1 ELSE 2 END,
        s.version DESC,s.score DESC,s.id""",(cid,))

def compare_rows(left,right,key):
    version=left.version
    labels=[]
    for col,item in zip(st.columns(2),(left,right)):
        name=f"{item.role} · {item.provider or 'Unknown'}"
        labels.append(name)
        col.metric(name,f'{item.score:.1f} · {item.severity}')
        col.caption(f'CVSS {item.version} · {item.kind} {item.snapshot_date}')
        col.code(item.vector or 'Vector unavailable',language=None,wrap_lines=True)
    if version!=right.version:
        st.info('Base metrics differ across versions, so these assessments are shown without a component comparison.')
        return
    table=differences(left.vector,right.vector,version)
    if table is None:
        st.info('A complete, valid base vector is required from both sources.')
        return
    changed=int(table.changed.sum())
    st.caption(f'{changed} of {len(table)} base metrics differ · score difference {right.score-left.score:+.1f}')
    table['Status']=table.changed.map({True:'◆ Different',False:'Same'})
    if st.checkbox('Only Show Differences',key=key):table=table[table.changed]
    if table.empty: st.info('All base metrics match.');return
    table=table.drop(columns='changed').rename(columns={'metric':'Base Metric','left':'① '+labels[0],'right':'② '+labels[1]})
    grid(st.dataframe,table.style.apply(lambda row:['background-color: rgba(214,160,27,0.22); font-weight: bold' if row.Status=='◆ Different' else '']*len(row),axis=1),hide_index=True,width='stretch')

def version_frames(db,family):
    v="CASE WHEN version IN ('3.0','3.1') THEN '3.x' ELSE version END" if family else "version"
    pref=query(db,f"""SELECT substr(published,1,7) month,coalesce({v},'Unscored') version,count(*) count
                    FROM selected GROUP BY 1,2 ORDER BY 1,2""")
    avail=query(db,f"""SELECT substr(c.published,1,7) month,{v.replace('version','s.version')} version,
                  count(distinct s.cve_id) count FROM scores s JOIN selected c USING(cve_id)
                  WHERE s.role!='NVD' GROUP BY 1,2 ORDER BY 1,2""")
    means=query(db,f"""SELECT substr(published,1,7) month,{v} version,avg(score) mean_score
                  FROM selected WHERE score IS NOT NULL GROUP BY 1,2 ORDER BY 1,2""")
    mix=query(db,f"""SELECT {v} version,severity,count(*) count FROM selected WHERE version IS NOT NULL GROUP BY 1,2""")
    return pref,avail,means,mix
