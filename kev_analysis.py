"""Catalog event time is independent of publication time."""
import pandas as pd
import plotly.express as px
import streamlit as st
from trends_analytics import query,kev_cohorts
from presentation import chart,COLORS

BANDS=['Before publication','0–29 days','30–90 days','91–365 days','366–1,095 days',
       '1,096–1,825 days','1,826–3,649 days','3,650+ days','Unknown']
OFFSETS=(-7,-1,0,7)

def catalog(db,filtered=False):
    join='JOIN selected s USING(cve_id)' if filtered else ''
    k=query(db,f"""SELECT k.cve_id,k.added,k.vendor,k.product,c.published,
        p.score,p.version,p.severity,p.provider,p.role,k.source_id AS kev_source_id
        FROM kev k {join} LEFT JOIN cves c USING(cve_id)
        LEFT JOIN scores p ON p.id=(SELECT s.id FROM scores s WHERE s.cve_id=k.cve_id
        AND s.role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE s.role WHEN 'CNA' THEN 0
        WHEN 'CISA_ADP' THEN 1 ELSE 2 END,s.version DESC,s.score DESC,s.id LIMIT 1) ORDER BY k.added DESC,k.cve_id""")
    k['days']=(pd.to_datetime(k.added,errors='coerce')-pd.to_datetime(k.published,errors='coerce')).dt.days
    k['age']=pd.cut(k.days,[-float('inf'),0,30,91,366,1096,1826,3650,float('inf')],
                    labels=BANDS[:-1],right=False).cat.add_categories(['Unknown']).fillna('Unknown')
    k['severity']=k.severity.fillna('Unscored')
    return k

def around(db,k,extra=None,offsets=OFFSETS):
    extra=extra or {}
    feeds=dict(db.execute("SELECT snapshot_date,sha256 FROM sources WHERE kind='EPSS'"))
    last=max(set(feeds)|set(extra),default='')
    rows=[]
    for offset in offsets:
        targets=(pd.to_datetime(k.added)+pd.Timedelta(days=offset)).dt.strftime('%Y-%m-%d')
        for cid,added,target in zip(k.cve_id,k.added,targets):
            found=None
            digest=feeds.get(target)
            if target in extra and target not in feeds:
                feed=extra[target]
                digest=feed['source']['sha256']
                if cid in feed['values']: found=(feed['values'][cid],feed['model'])
                status='Observed' if found else 'CVE absent'
            elif target in feeds:
                found=db.execute('SELECT probability,model FROM epss WHERE cve_id=? AND observed=?',(cid,target)).fetchone()
                status='Observed' if found else 'CVE absent'
            else:
                status='Beyond latest feed' if last and target>last else 'No feed'
            prob,model=found or (None,None)
            rows.append(dict(cve_id=cid,added=added,offset=offset,target=target,status=status,
                             probability=prob,model=model,sha256=digest))
    return pd.DataFrame(rows)

def pairs(events):
    a,b=[events[events.offset==n].set_index('cve_id') for n in (-1,7)]
    ok=a.model.notna() & ~a.model.isin(['','unknown']) & a.model.eq(b.model)
    return pd.DataFrame({'added':a.added,'model':a.model,'before':a.probability,'after':b.probability,
                         'change_pp':(b.probability.astype(float)-a.probability.astype(float))*100})[ok].reset_index()

def render(db,download,filters):
    filtered=filters.toggle('Apply Publication Filters',key='kev_filtered')
    st.caption('The full catalog includes older CVEs regardless of publication dates.' if not filtered else 'Only CVEs matching the publication filters are included.')
    k=catalog(db,filtered)
    if k.empty: return st.info('No catalog entries match.')
    bounds=tuple(pd.Timestamp(x).date() for x in (k.added.min(),k.added.max()))
    dates=filters.date_input('KEV Addition Dates',bounds,key='kev_range')
    if len(dates)!=2: return st.info('Choose both KEV dates under Filters.')
    st.caption(f'KEV additions · {dates[0]} to {dates[1]}')
    k=k[k.added.between(*map(str,dates))].copy()
    if k.empty: return st.info('No additions in this window.')
    days=k.days[k.days>=0]
    cols=st.columns(4)
    for col,title,value in zip(cols,['Additions','Median Age in Days','At Least 3,650 Days Old','Missing or Negative Age'],
                               [len(k),round(days.median()) if len(days) else '—',sum(days>=3650),len(k)-len(days)]):
        col.metric(title,value)
    from event_view import load,exceptions,study
    data=load(db)
    exceptions(k,data,download)
    st.subheader('Age at KEV Addition')
    st.caption('Age measures days from publication to listing, excluding missing or negative intervals from the median.')
    unit=filters.radio('Group Additions By',['Month','Year'],horizontal=True,key='kev_unit')
    period='month' if unit=='Month' else 'year'
    k[period]=k.added.str[:7 if period=='month' else 4]
    field=filters.radio('Stack Bars By',['age','severity'],format_func=lambda x:'CVSS Severity' if x=='severity' else 'Age',horizontal=True,key='kev_stack')
    g=k.groupby([period,field],observed=True).size().reset_index(name='Additions')
    fig=px.bar(g,x=period,y='Additions',color=field,labels={'severity':'CVSS Severity'},category_orders={'age':BANDS,'severity':list(COLORS)},
               color_discrete_map=COLORS if field=='severity' else None,color_discrete_sequence=px.colors.qualitative.Safe)
    st.plotly_chart(fig.update_xaxes(type='category',title=None).update_layout(legend_title_text=''))
    st.subheader('CVSS by KEV Addition Date')
    scored=k.dropna(subset=['score'])
    st.caption(f'{len(scored):,} of {len(k):,} entries have a preferred score in this snapshot, which may differ from the score at listing.')
    if len(scored):
        fig=px.scatter(scored,x='added',y='score',color='severity',color_discrete_map=COLORS,
                       hover_name='cve_id',hover_data=['vendor','product','published','days','version','provider'],
                       opacity=.65,labels={'severity':'CVSS Severity','score':'CVSS','added':'KEV addition'})
        st.plotly_chart(fig.update_yaxes(range=[-.3,10.3]).update_traces(marker_size=9))
    download('Download Additions and Ages',k,'kev_additions.csv')
    st.subheader('EPSS Around KEV Addition')
    st.caption('Each point uses the exact calendar date relative to listing, with no substitution for missing scores.')
    extra=data.get('feeds',{})
    if extra:
        st.caption(f'{len(extra)} additional daily files supplement the standard snapshots for KEV analysis only.')
        with st.expander('Supplemental Sources'):
            sources=pd.DataFrame([v['source'] for v in extra.values()]+data['nvd'])
            st.dataframe(sources[['kind','snapshot_date','url','sha256']],hide_index=True)
            download('Download Supplemental Sources',sources,'event_sources.csv')
    else: st.info('Using only the main database because no matching supplemental history was found.')
    daily=around(db,k,extra,range(-7,8))
    e=daily[daily.offset.isin(OFFSETS)]
    obs=e[e.status=='Observed']
    if len(obs):
        fig=px.scatter(obs,x='added',y='probability',color=obs.offset.map({-7:'−7 days',-1:'−1 day',0:'Listing day',7:'+7 days'}),
                       hover_name='cve_id',hover_data=['target','model'],labels={'added':'KEV addition','probability':'EPSS','color':'Observation'})
        st.plotly_chart(fig.update_yaxes(tickformat='.0%'))
    else: st.info('No exact observations for these additions.')
    st.dataframe(pd.crosstab(daily.offset,daily.status).reindex(columns=['Observed','CVE absent','No feed','Beyond latest feed'],fill_value=0))
    matched=pairs(e)
    if len(matched):
        st.info(f'{len(matched):,} of {len(k):,} additions have both scores under one known model, so the change applies only to those pairs.')
        st.metric('Median Change From Day −1 to Day +7',f'{matched.change_pp.median():+.2f} pp')
        with st.expander('Inspect Paired CVEs'):
            st.dataframe(matched,hide_index=True)
        download('Download Paired Changes',matched,'kev_pairs.csv')
    else: st.info('No same-model pairs for day −1 and day +7.')
    download('Download All Observation Dates and Gaps',daily,'kev_epss.csv')
    study(daily,data,download,filters)
    with st.expander('Catalog Records'):
        st.dataframe(k.rename(columns={'severity':'CVSS Severity'}),hide_index=True)
    with st.expander('Publication Cohorts'):
        st.caption('This analysis uses publication filters across the entire imported catalog.')
        c=kev_cohorts(db)
        if len(c):
            chart(px.line(c,x='month',y='catalog_share',markers=True),'kevshare')
            download('KEV cohort CSV',c,'kev_cohorts.csv')
