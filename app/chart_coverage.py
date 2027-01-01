"""Show only comparisons supported by actual observations."""
import pandas as pd
import plotly.express as px
from sort_status import grid
import streamlit as st

def date_axis(fig):
    return fig.update_xaxes(type='date',tickformat='%b %d\n%Y',hoverformat='%b %d, %Y',title='EPSS observation date')

def individual(frame,fig,key):
    points=frame.dropna(subset=['probability']).drop_duplicates('observed')
    if len(points)==1:
        row=points.iloc[0]
        st.metric('EPSS on '+str(row.observed),f'{row.probability:.3%}')
    elif len(points)==2:
        grid(st.dataframe,points[['observed','probability','model']].rename(columns={'observed':'Date','model':'Model'}).assign(EPSS=points.probability.map('{:.3%}'.format)).drop(columns='probability'),hide_index=True,order='Date ↑')
    elif len(points)>2:
        from chart_notes import note
        note('individual','Each point is this CVE’s EPSS forecast on the observation date.')
        st.plotly_chart(date_axis(fig).update_yaxes(tickformat='.2%',title='EPSS'),key=key)

def four_dates(events):
    obs=events[events.offset.isin([-7,-1,0,7]) & events.probability.notna() &
               events.model.notna() & ~events.model.isin(['','unknown'])]
    g=obs.groupby('cve_id')
    return obs.loc[g.offset.transform('nunique').eq(4) & g.model.transform('nunique').eq(1)].copy()

def kev_summary(e,total):
    obs=e[e.probability.notna()]
    panel=four_dates(obs)
    n=panel.cve_id.nunique()
    if not n:
        if obs.empty:
            st.info('No exact EPSS scores overlap these listing dates at the four checkpoints.')
        else:
            st.write(f'{obs.cve_id.nunique():,} of {total:,} additions have a score at a checkpoint, but none have all four under one known model.')
            if len(obs)<=10: observation_rows(obs)
        st.caption('Standard adds 90 daily EPSS dates for recent listings. Older listings may need Custom history.')
        return
    st.caption(f'{n:,} of {total:,} additions have all four exact observations under a consistent model for each CVE.')
    if n==1:
        observation_rows(panel)
        return
    med=panel.groupby('offset',as_index=False).probability.median()
    fig=px.line(med,x='offset',y='probability',render_mode='svg',markers=True,
                labels={'offset':'Days from KEV addition','probability':'Median EPSS'})
    fig.update_xaxes(tickvals=[-7,-1,0,7],ticktext=['−7 days','−1 day','Listed','+7 days'])
    fig.update_traces(hovertemplate='%{x:+d} days · %{y:.3%}<extra></extra>')
    st.plotly_chart(fig.update_yaxes(tickformat='.1%').update_layout(height=320))
    st.caption('Each point is the median for the same set of CVEs. Listing does not establish when exploitation began.')

def observation_rows(obs):
    f=obs.sort_values(['added','cve_id','offset'])[['cve_id','added','target','offset','probability']].copy()
    f['probability']=f.probability.map('{:.3%}'.format)
    f['offset']=f.offset.map(lambda x: f'{x:+d}' if x else 'Listed')
    import drilldown
    drilldown.table(f.rename(columns=dict(cve_id='CVE',added='KEV Added',target='EPSS Date',offset='Day',probability='EPSS')),renderer=st.dataframe,hide_index=True,order='KEV Added ↑ · CVE ↑ · Day ↑')
