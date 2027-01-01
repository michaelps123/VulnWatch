import drilldown
"""Exact daily event comparisons and source-date reconciliation."""
import json
from pathlib import Path
import pandas as pd
import plotly.express as px
import streamlit as st
from event_index import fingerprint

def load(db):
    path=Path(db.execute('pragma database_list').fetchone()[2]).with_name('events.json')
    if path.is_file():
        data=json.loads(path.read_text())
        if data['snapshot']==fingerprint(db): return data
    return {}

def transitions(e,t):
    x=e.sort_values(['cve_id','offset']).copy()
    prev=x.groupby('cve_id')[['offset','probability','model','target']].shift()
    valid=(x.offset-prev.offset).eq(1)&x.probability.notna()&prev.probability.notna()
    valid &= x.model.notna() & ~x.model.isin(['','unknown']) & x.model.eq(prev.model)
    x['previous']=prev.probability
    x['from_date']=prev.target
    x=x[valid].copy()
    x['change_pp']=(x.probability-x.previous)*100
    x['period']='Listing day'
    x.loc[x.offset<0,'period']='Before'
    x.loc[x.offset>0,'period']='After'
    x['crossing']='None'
    x.loc[(x.previous<t)&(x.probability>=t),'crossing']='Up'
    x.loc[(x.previous>=t)&(x.probability<t),'crossing']='Down'
    x['threshold']=t
    return x

def exceptions(k,data,download):
    neg=k[k.days<0].sort_values('days')
    if neg.empty: return
    with st.expander(f'Listed Before CVE Publication · {len(neg):,}'):
        st.caption('These dates describe separate publication systems and cannot establish when exploitation began.')
        if not data:
            st.info('Source verification unavailable for this snapshot.')
            drilldown.table(neg,hide_index=True,order='days ↑')
            return
        f=neg[['cve_id','vendor','product']].merge(pd.DataFrame(data['issues']),on='cve_id',validate='one_to_one')
        if len(f)!=len(neg): raise ValueError('Incomplete source reconciliation')
        st.caption('CISA listing dates and CVE publication dates were checked against the original files.')
        public=f.cna_public.str[:10]
        f['public_timing']='Not provided'
        f.loc[public.notna(),'public_timing']='After listing'
        f.loc[public.notna() & public.le(f.added),'public_timing']='By listing'
        st.info(f"{int((f.public_timing=='By listing').sum())} of {len(f)} records have an assigning authority’s public date on or before listing, and {public.isna().sum()} lack that date.")
        drilldown.table(f.groupby('nvd_timing').size().rename('CVEs').reset_index(),hide_index=True,order='nvd_timing ↑')
        st.caption('NVD timing compares the NVD publication day with CISA’s listing day.')
        drilldown.table(f[['cve_id','days_early','added','published','nvd_published','cna_public','reserved','cna','vendor','product']],hide_index=True,order='days_early ↓')
        download('Download Verified Dates and Source Hashes',f,'listing_review.csv')

def study(e,data,download,filters):
    st.subheader('Daily Threshold Crossings')
    st.caption('Each comparison uses adjacent days in the same model and assigns the change to the later day.')
    t=filters.slider('KEV EPSS Threshold (%)',0.,100.,10.,.5,key='kev_threshold')/100
    st.caption(f'EPSS threshold · {t:.1%}')
    x=transitions(e,t)
    if x.empty: return st.info('No consecutive same-model observations in this window.')
    rows=[]
    for period in ['Before','Listing day','After']:
        g=x[x.period==period]
        rows.append({'Period':period,'CVEs compared':g.cve_id.nunique(),'Daily pairs':len(g),
                     'CVEs crossing up':g[g.crossing=='Up'].cve_id.nunique(),
                     'CVEs crossing down':g[g.crossing=='Down'].cve_id.nunique()})
    drilldown.table(pd.DataFrame(rows),hide_index=True)
    st.caption('An upward crossing moves from below the threshold to at least the threshold, with each CVE counted once per direction per period.')
    crossed=x[x.crossing!='None']
    if len(crossed):
        drilldown.table(crossed[['cve_id','added','target','offset','period','crossing','change_pp']].sort_values('target',ascending=False),hide_index=True,order='target ↓')
    else: st.info('No crossings at this threshold.')
    download('Download Every Daily Comparison',x,'daily_kev_changes.csv')
    st.subheader('EPSS Before and After Listing')
    from chart_notes import note
    note('window','The median line uses only CVEs scored on all 15 days by one known model.')
    complete=x.groupby('cve_id').size()
    ids=complete[complete==14].index
    panel=e[e.cve_id.isin(ids)]
    if len(ids):
        wide=panel.pivot(index='cve_id',columns='offset',values='probability')
        same=x[x.cve_id.isin(ids)]
        comparison=[]
        for label,start,end in [('Before',-7,-1),('After',1,7)]:
            steps=same[(same.offset>start)&(same.offset<=end)]
            comparison.append(dict(Window=label,**{'CVEs':len(ids),'Median change (pp)':round(float((wide[end]-wide[start]).median()*100),3),
                'Crossed up':steps[steps.crossing=='Up'].cve_id.nunique(),'Crossed down':steps[steps.crossing=='Down'].cve_id.nunique()}))
        st.caption('Compare the same CVEs over six daily steps before listing (−7 to −1) and six afterward (+1 to +7).')
        drilldown.table(pd.DataFrame(comparison),hide_index=True)
        download('Download Complete Windows',panel,'complete_windows.csv')
        median=panel.groupby('offset',as_index=False).probability.median()
        fig=px.line(median,render_mode='svg',x='offset',y='probability',markers=True,labels={'offset':'Days from listing','probability':'Median EPSS'})
        st.plotly_chart(fig.add_vline(x=0,line_dash='dot').update_yaxes(tickformat='.1%').update_xaxes(dtick=1))
        st.caption(f'{len(ids):,} of {e.cve_id.nunique():,} additions have a complete window, so this trend describes that subset only.')
    else: st.info('No complete 15-day windows.')
    options=list(e.loc[e.probability.notna(),'cve_id'].unique())
    cid=st.selectbox('Inspect Daily Scores',sorted(options,key=lambda c:c not in ids))
    points=e[e.cve_id==cid].sort_values('offset')
    fig=px.scatter(points,render_mode='svg',x='offset',y='probability',color='model',hover_data=['target'],labels={'offset':'Days from listing','probability':'EPSS'})
    if points.probability.count()<2:
        from chart_coverage import observation_rows
        observation_rows(points.dropna(subset=['probability']))
    else:
        note('offset','Dots show the selected CVE’s daily EPSS around listing and the dashed line marks the threshold.')
        st.plotly_chart(fig.add_vline(x=0,line_dash='dot').add_hline(y=t,line_dash='dash').update_yaxes(tickformat='.1%').update_xaxes(range=[-7.5,7.5],dtick=1))
    with st.expander('Daily Scores and Missing Dates'):
        drilldown.table(points.drop(columns='sha256'),hide_index=True,order='offset ↑')
