import drilldown
"""Compare observed CVEs only, without filling missing scores."""
import pandas as pd
import streamlit as st
import plotly.express as px
from history import streaks
from trends_analytics import query

def scores(db,day,scope):
    join='JOIN selected s USING(cve_id)' if scope=='cohort' else ''
    where='AND s.published<=?' if join else ''
    return query(db,f'SELECT e.cve_id,e.probability FROM epss e {join} WHERE e.observed=? {where}',
                 (day,day) if join else (day,)).set_index('cve_id').probability

def compare(a,b,t):
    x=pd.concat([a.rename('Before'),b.rename('After')],axis=1,join='inner').dropna()
    x['Change (pp)']=((x.After-x.Before)*100).round(8)
    x['Crossing']=''
    x.loc[(x.Before<t)&(x.After>=t),'Crossing']='Up'
    x.loc[(x.Before>=t)&(x.After<t),'Crossing']='Down'
    return x

def movement(db,f,scope,t,day,download,filters):
    history=f[f.observed<=day].set_index('observed')
    row=history.loc[day]
    c=st.columns(3)
    c[0].metric('Scored',f'{row.scored:,}')
    c[1].metric(f'At or Above {t:.1%}',f'{row.above_threshold:,}')
    c[2].metric('Share at or Above',f'{row.above_threshold/row.scored:.2%}' if row.scored else '—')
    if len(f)==1:
        st.caption('One EPSS date is available. Choose Rolling 30 or Standard in Data Sources & Methodology for daily trends and threshold crossings.')
        return
    st.subheader('EPSS Movement')
    st.caption('Changes are percentage points for CVEs scored on both dates under the same model.')
    if len(history)<2: return st.info('Choose a later observation to compare scores.')
    prior=filters.selectbox('Compare With',list(history.index[:-1])[::-1],key='epss_prior')
    model=row.model
    if not model or model=='unknown' or history.loc[prior,'model']!=model:
        return st.warning('Choose dates with the same known EPSS model.')
    a=scores(db,prior,scope)
    b=scores(db,day,scope)
    x=compare(a,b,t)
    st.caption(f'{prior} → {day} · {model} · {len(x):,} paired · {len(a)-len(x):,} earlier only · {len(b)-len(x):,} later only')
    if x.empty: return st.info('No shared observations.')
    c=st.columns(2)
    for col,dr,label in zip(c,['Up','Down'],['Reached Threshold','Fell Below Threshold']):
        col.metric(label,f'{(x.Crossing==dr).sum():,}')
    choice=filters.radio('Show',['Largest Increases','Largest Decreases','Reached Threshold','Fell Below Threshold'],horizontal=True,key='movement')
    st.caption(choice)
    up=choice in ('Largest Increases','Reached Threshold')
    delta=x['Change (pp)']
    mask={'Reached Threshold':x.Crossing=='Up','Fell Below Threshold':x.Crossing=='Down'}.get(choice,delta>0 if up else delta<0)
    top=x[mask].sort_values('Change (pp)',ascending=not up)
    if len(top):
        plot=top.head(12).iloc[::-1].reset_index()
        fig=px.bar(plot,custom_data=['cve_id'],x='Change (pp)',y='cve_id',orientation='h',color_discrete_sequence=['#bd462d' if up else '#147d78'])
        from chart_notes import note
        note('moves','Bars show the largest matching EPSS changes in percentage points between dates. Select a bar to open CVE Explorer.')
        drilldown.chart(fig.update_yaxes(title=None),'movement_point')
        display=top.head(100).copy()
        display[['Before','After']]*=100
        drilldown.table(display.rename(columns={'Before':'Before (%)','After':'After (%)'}).round(4),order=('Change (pp) ↓' if up else 'Change (pp) ↑'))
        if st.button('Prepare Full Movement CSV'):
            out=top.reset_index().assign(start=prior,end=day,model=model,threshold=t)
            download('Download Matching Changes',out,'epss_changes.csv')
    else: st.info('No changes in this category.')
    with st.expander('Persistent Movement'):
        st.caption('Count consecutive daily changes or days at threshold over the last seven calendar days, resetting at gaps and model changes.')
        if st.button('Calculate Daily Streaks'):
            recent=history.loc[(pd.Timestamp(day)-pd.Timedelta(days=6)).date().isoformat():]
            events=((d,r.model,scores(db,d,scope)) for d,r in recent.iterrows())
            detail,daily=streaks(events,t,minimum=3)
            st.caption('Rising and falling require three daily changes, while elevated requires three consecutive scores at or above threshold.')
            drilldown.table(daily,hide_index=True,order='observed ↑')
            if len(detail):
                drilldown.table(detail.head(100),hide_index=True,order='net_pp ↓ (absolute change)')
                download('Download All Streaks',detail,'epss_streaks.csv')
            else: st.info('No qualifying streaks ending on this date.')
