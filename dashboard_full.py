"""Expanded local dashboard. Run with streamlit run dashboard_full.py."""
from pathlib import Path
from presentation import PAGES,chart,overview,preset_range
from snapshots import dates as feed_dates
from datetime import date,timedelta
from contextlib import closing
import os
import pandas as pd
import plotly.express as px
import streamlit as st
from trends_analytics import (connect,query,select_cohort,monthly,versions,available_versions,score_means,pair_scores,pair_summary,kev_cohorts,epss_summary,annual_aligned)

st.set_page_config(page_title='VulnWatch Trends · Beta 2',layout='wide')
managed=os.getenv('VULNWATCH_MANAGED')=='1'
if managed:
    import manage_view
    manage_view.setup()
from navigation import header
tab,path,quick,filters,cohort,saved=header()

def download(label,df,name):
    st.download_button(label,df.to_csv(index=False).encode(),name,'text/csv',key='download_'+name)


def view(df,label):
    if df.empty: st.info('No data for this selection.'); return False
    return True


def options(db,sql,args=()): return [r[0] for r in db.execute(sql,args) if r[0]]


def render(db):
    import personal,storage_view
    storage_info=storage_view.sidebar(db,path)
    with saved: personal.saved_views(db,path)
    from trends_analytics import manifest
    sources=manifest(db)
    feeds=feed_dates(sources)
    src=sources[sources.kind=='CVE'].iloc[0]
    if tab!='Watchlists': st.session_state.pop('watch_draft',None)
    if tab!='My Briefing':
        st.caption(PAGES[tab])
        saved.caption(' · '.join(f"{k}  {feeds[k] or 'Unavailable'}" for k in ('CVE','KEV','EPSS','NVD')))
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ingest_features'").fetchone():
        st.warning('This older database was built without CVSS v2.0 ingestion. Rebuild separately before comparing historical coverage.')
    if tab=='My Briefing':
        import briefing
        briefing.render(db,path,filters,quick)
        if managed: manage_view.awareness()
        return
    if tab=='Watchlists': return personal.watchlists(db,filters)
    if tab=='Change Intelligence':
        mode=st.radio('Activity',['Summary','Compare Periods','Historical Trends','Saved Reports'],horizontal=True,key='activity')
        if mode=='Compare Periods':
            from snapshot_view import render as comparisons
            return comparisons(path,filters)
        if mode=='Historical Trends':
            from history_view import render as history
            return history(path,filters)
        return personal.summaries(path,mode,filters)
    if managed and tab=='Data Sources & Methodology':
        manage_view.configure()
    snapshot=date.fromisoformat(src.snapshot_date)
    # Day of midnight snapshot not assumed complete.
    last=snapshot-timedelta(days=1)
    first_raw=db.execute('SELECT MIN(published) FROM cves').fetchone()[0]
    if not first_raw: st.error('No dated CVEs'); return
    first=date.fromisoformat(first_raw)
    default=max(first,date(2025,1,1)); default=min(default,last)
    def reset():
        for key in ('dates_range','cna_filter','vendor_filter','product_filter','sev_filter','version_filter'):
            st.session_state.pop(key,None)
        st.session_state.dates_range=(default,last)
        for key in ('cna_filter','vendor_filter','product_filter','sev_filter','version_filter'):st.session_state[key]=None
        st.session_state.period='Custom Range'
    def apply_period():
        if st.session_state.period!='Custom Range':
            st.session_state.dates_range=preset_range(st.session_state.period,first,last)
    def custom():
        st.session_state.period='Custom Range'
    cohort.markdown('**Publication Filters**')
    cohort.button('Reset Filters',on_click=reset,help='Reset the publication dates, vendor, product, CNA and CVSS filters.')
    presets=['Custom Range','Last 7 Days','Last 30 Days','Last 90 Days','Last 365 Days','Year to Date','All Available History']
    if first.year<last.year: presets.append('Previous Year')
    cohort.selectbox('Date Range',presets,key='period',on_change=apply_period)
    selected_dates=cohort.date_input('Publication Dates (UTC)',value=(default,last),min_value=first,max_value=last,key='dates_range',on_change=custom)
    if len(selected_dates)!=2: st.info('Choose both dates.'); return
    start,end=map(str,selected_dates)
    if start>end: st.error('Invalid range'); return
    cna=cohort.selectbox('Assigning Organization', [None]+options(db,'SELECT DISTINCT cna FROM cves ORDER BY cna'),format_func=lambda x:x or 'All',key='cna_filter')
    def reset_product():
        st.session_state.product_filter=None
    vendor=cohort.selectbox('Affected Vendor',[None]+options(db,'SELECT DISTINCT vendor FROM products ORDER BY vendor'),format_func=lambda x:x or 'All',key='vendor_filter',on_change=reset_product)
    products=options(db,'SELECT DISTINCT product FROM products WHERE vendor=? ORDER BY product',(vendor,)) if vendor else []
    product=cohort.selectbox('Affected Product',[None]+products,format_func=lambda x:x or 'All',disabled=not vendor,key='product_filter')
    sev=cohort.selectbox('CVSS Severity',[None,'Critical','High','Medium','Low','None','Unscored'],format_func=lambda x:x or 'All',key='sev_filter')
    ver=cohort.selectbox('CVSS Version',[None,'2.0','3.0','3.1','4.0'],format_func=lambda x:x or 'All',key='version_filter')
    select_cohort(db,start,end,cna,vendor,product,sev,ver)
    total=db.execute('SELECT COUNT(*) FROM selected').fetchone()[0]
    cohort.caption('Publication dates end on the last complete day before the CVE snapshot.')
    selected_labels=[f'{label} {value}' for label,value in [('CNA',cna),('Vendor',vendor),('Product',product),('CVSS severity',sev),('CVSS version',ver)] if value]
    st.caption(' · '.join([f'Published {start} to {end}',f'{total:,} selected CVEs',*selected_labels]))
    if tab in ('Scoring Variations','Known Exploited Vulnerabilities','Exploitation Probability (EPSS)'):
        section=st.radio('Analysis',['Trends','Cross-Source Analysis'],horizontal=True,key='section')
    else: section='Trends'
    with saved: personal.save_view(snapshot,tab)
    if section=='Cross-Source Analysis': return personal.analysis(db,filters)
    if tab=='Overview': return overview(db,start,end,feeds,download)
    elif tab=='CVSS Severity':
        m=monthly(db)
        if view(m,'severity'):
            m['share']=100*m['count']/m.groupby('month')['count'].transform('sum')
            order=['Critical','High','Medium','Low','None','Unscored']
            chart(px.bar(m,x='month',y='count',color='severity',labels={'severity':'CVSS Severity'},category_orders={'severity':order},title='Monthly CVSS severity counts'),'sev_count')
            chart(px.bar(m,x='month',y='share',color='severity',labels={'severity':'CVSS Severity'},category_orders={'severity':order},title='CVSS severity share of all published CVEs (%)'),'sev_share')
            wide=m.pivot(index='month',columns='severity',values='count').fillna(0).reindex(columns=order,fill_value=0)
            scored=wide.sum(axis=1)-wide.Unscored; rates=pd.DataFrame({'coverage_pct':100*scored/wide.sum(axis=1),'critical_pct_of_scored':100*wide.Critical/scored.where(scored>0)}).reset_index()
            for metric in ['coverage_pct','critical_pct_of_scored']:
                chart(px.line(rates,x='month',y=metric,markers=True),metric)
            download('Download CVSS severity data',m,'severity.csv')
        st.caption('CVSS severity follows the preferred base score described under Data Sources & Methodology.')
    elif tab=='CVSS Versions':
        from scoring import version_frames
        family=filters.radio('Version Detail',['Families','Exact Versions'],horizontal=True,key='version_detail')=='Families'
        st.caption('Families combine 3.0 and 3.1, counting each CVE once per family and month.' if family else 'Exact versions show CVSS 3.0 and 3.1 separately.')
        v,a,means,mix=version_frames(db,family)
        if view(v,'versions'):
            v['share']=100*v['count']/v.groupby('month')['count'].transform('sum')
            chart(px.bar(v,x='month',y='share',color='version',title='Preferred CVSS version share (including unscored)'),'vshare'); download('Preferred versions CSV',v,'versions.csv')
        if view(a,'available'):
            chart(px.line(a,x='month',y='count',color='version',markers=True,title='CVEs with each available CVSS version (overlapping)'),'avail'); download('Available versions CSV',a,'available_versions.csv')
        if view(means,'means'): chart(px.line(means,x='month',y='mean_score',color='version',markers=True,title='Mean preferred base score by version'),'means')

        if not mix.empty:
            mix['share']=100*mix['count']/mix.groupby('version')['count'].transform('sum')
            mix['version']=mix.version.astype(str)
            chart(px.bar(mix,x='version',y='share',color='severity',labels={'severity':'CVSS Severity'},title='CVSS severity composition by preferred CVSS version (%)'),'vmix')
            download('CVSS severity by version CSV',mix,'severity_by_version.csv')
        st.caption('Versions reflect the current snapshot and may have been assigned after publication.')
    elif tab=='Scoring Variations':
        comp=filters.selectbox('Comparison',['CNA vs NVD','CNA vs CISA ADP','CNA v3.1 vs v4.0'],key='comparison')
        version='3.1'
        if comp!='CNA v3.1 vs v4.0':
            role='NVD' if comp=='CNA vs NVD' else 'CISA_ADP'
            counts=dict(db.execute('''SELECT version,count(*) FROM (
                SELECT s.version,s.cve_id FROM scores s JOIN selected USING(cve_id)
                WHERE s.role IN ('CNA',?) GROUP BY s.version,s.cve_id HAVING count(distinct s.role)=2
                ) GROUP BY version''',(role,)))
            choices=[v for v in ['3.1','4.0','3.0','2.0'] if counts.get(v)]
            st.caption('Comparable CVEs · '+' · '.join(f'{v} — {counts.get(v,0):,}' for v in ['2.0','3.0','3.1','4.0']))
            if not choices:
                st.info('No CVEs in the selection have both assessments at the same version.')
                return
            version=filters.selectbox('Shared CVSS Version',choices,key='same_version')
        st.caption(f'{comp} · {version}')
        f=pair_scores(db,comp,version); s=pair_summary(f,version); p=f.dropna(subset=['a','b'])
        left,right=comp.split(' vs ')
        st.write(f"{left} · {s['a_available']:,}   |   {right} · {s['b_available']:,}   |   Paired · {s['paired']:,} of {total:,}")
        if len(p):
            c=st.columns(4); c[0].metric('Mean B − A',f"{s['mean_delta']:+.2f}"); c[1].metric('Mean absolute difference',f"{s['mean_absolute']:.2f}"); c[2].metric('Population variance',f"{s['variance']:.2f}"); c[3].metric('Exact agreement',f"{s['exact_pct']:.1f}%")
            if version=='2.0':
                st.caption('CVSS v2.0 has no Critical band and classifies scores of 7.0 or higher as High.')
            else:
                st.write(f"Crossings at 9.0 · {s['up_critical']:,} upward · {s['down_critical']:,} downward")
            from scoring import evidence,compare_rows
            st.subheader('Compare Individual Assessments')
            st.caption('Choose a paired CVE to inspect the stored vectors and highlighted base metric differences.')
            choices=p.sort_values('delta',key=lambda x:x.abs(),ascending=False).cve_id.tolist()
            selected_id=st.selectbox('Paired CVE',choices,index=None,placeholder='Search by CVE ID',key='pair_'+comp+version)
            if selected_id:
                rows=evidence(db,selected_id)
                cross=comp.endswith('v4.0')
                first=rows[(rows.role=='CNA')&(rows.version==version)].iloc[0]
                second=rows[(rows.role==('CNA' if cross else role))&(rows.version==('4.0' if cross else version))].iloc[0]
                compare_rows(first,second,'pair_diff_'+selected_id)
                def investigate():
                    st.session_state.analysis='CVE Explorer'
                    st.session_state.explore_id=selected_id
                    st.session_state['assessment_'+selected_id]='All Versions' if cross else version
                    st.session_state.requested_pair=(selected_id,int(first.id),int(second.id))
                st.button('Open in CVE Explorer',on_click=investigate)
            chart(px.histogram(p,x='delta',title='Score difference B − A'),'delta'); chart(px.density_heatmap(p,x='a',y='b',nbinsx=20,nbinsy=20,title='Paired score density'),'pairs')
            st.dataframe(p.sort_values('delta',key=lambda x:x.abs(),ascending=False).head(500)); download('Download paired scores',p,'score_pairs.csv')
            if not comp.endswith('v4.0'):
                from components import components
                stats,detail=components(db,'NVD' if comp.endswith('NVD') else 'CISA_ADP',version)
                st.subheader('Base Vector Differences')
                st.caption('Each percentage uses complete base vectors at the same version and excludes invalid pairs.')
                st.dataframe(stats)
                download('Download vector evidence',detail,'vector_pairs.csv')
        else: st.info('No selected CVEs have both CNA versions.')
        st.caption('Each assessment uses the highest score per CVE, role and version.')
    elif tab=='Known Exploited Vulnerabilities':
        if not (sources.kind=='KEV').any(): st.info('Refresh the KEV catalog under Data Sources & Methodology.'); return
        from kev_analysis import render
        return render(db,download,filters)
    elif tab=='Exploitation Probability (EPSS)':
        if not (sources.kind=='EPSS').any(): st.info('Refresh EPSS under Data Sources & Methodology.'); return
        scope=filters.radio('Population',['all','cohort'],key='scope',format_func=lambda x:'All CVEs in each EPSS file' if x=='all' else 'Selected CVEs published by score date (retrospective cohort)')
        threshold=filters.slider('EPSS threshold (%)',0.0,100.0,10.0,0.5,key='epss_threshold')/100
        st.caption(('All EPSS records' if scope=='all' else 'Selected publications')+f' · Threshold {threshold:.1%}')
        f=epss_summary(db,threshold,scope)
        from probability import movement
        observed=filters.selectbox('EPSS Observation Date',list(f.observed),index=len(f)-1,key='observation')
        movement(db,f,scope,threshold,observed,download,filters)
        st.divider()
        st.caption('The trend below uses all imported observation dates.')
        download('Download EPSS summary',f,'epss_summary.csv')
        # Segment consecutive model runs and break at missing calendar months.
        dates=pd.to_datetime(f.observed); periods=dates.dt.year*12+dates.dt.month
        f['segment']=((f.model!=f.model.shift()) | (periods.diff()>1)).cumsum().astype(str)
        def show_metric(metric):
            chart(px.line(f,x='observed',y=metric,color='model',line_group='segment',markers=True),'epss_'+metric)
        show_metric('above_threshold')
        with st.expander('Advanced Statistics'):
            st.caption('Separate lines mark model changes or missing calendar months.')
            st.dataframe(f)
            for metric in ['mean','median','p90','expected','scored']+(['coverage_pct'] if scope=='cohort' else []):
                show_metric(metric)
        observed_dates=set(pd.period_range(f.observed.min(),f.observed.max(),freq='M').astype(str))
        missing=observed_dates-set(f.observed.str[:7])
        if missing: st.warning('Missing months · '+', '.join(sorted(missing)))
        if scope=='cohort':
            dist=query(db,'SELECT probability FROM epss JOIN selected USING(cve_id) WHERE observed=? AND published<=?',(observed,observed))
        else: dist=query(db,'SELECT probability FROM epss WHERE observed=?',(observed,))
        if not dist.empty:
            bins=pd.cut(dist.probability,bins=[-0.0000001,.001,.01,.05,.1,.25,.5,.75,1],include_lowest=True)
            counts=bins.value_counts(sort=False).reset_index(); counts.columns=['probability_range','count']; counts['probability_range']=['0–0.1%','>0.1–1%','>1–5%','>5–10%','>10–25%','>25–50%','>50–75%','>75–100%']
            chart(px.bar(counts,x='probability_range',y='count',title=f'EPSS probability distribution — {observed}'),'epss_dist')
            download('EPSS distribution CSV',counts,'epss_distribution.csv')
    elif tab=='Vendors & Products':
        a=query(db,'SELECT COALESCE(cna,\'Unknown\') cna,COUNT(*) count FROM selected GROUP BY 1 ORDER BY 2 DESC'); b=query(db,'SELECT COALESCE(a.vendor,\'Unknown\') vendor,COALESCE(a.product,\'Unknown\') product,COUNT(DISTINCT c.cve_id) count FROM selected c JOIN products a USING(cve_id) GROUP BY 1,2 ORDER BY 3 DESC')
        vendor_page,product_page,cna_page=st.tabs(['Affected Vendors','Affected Products','Assigning Organizations'])
        with vendor_page:
            from attribution import vendor_panel
            vendor_panel(db,download,filters)
        with product_page:
            st.caption('One selected CVE can affect multiple products, so these counts overlap.')
            st.dataframe(b.head(200))
            download('Download product counts',b,'products.csv')
        with cna_page:
          if not a.empty:
            chart(px.bar(a.head(30),x='count',y='cna',orientation='h',title='Top CNAs by publication count'),'cna'); download('CNA CSV',a,'cna.csv')
            top=list(a.cna.head(10)); trend=query(db,"SELECT substr(published,1,7) month,COALESCE(cna,'Unknown') cna,COUNT(*) count FROM selected GROUP BY 1,2")
            chart(px.line(trend[trend.cna.isin(top)],x='month',y='count',color='cna',title='Monthly publication trends — top ten CNAs'),'cnatrend')
    elif tab=='CVE Explorer':
        from explorer import render as inspect_cve
        inspect_cve(db,path)
    else:
        from reports import report
        storage_view.details(db,path,storage_info)
        st.subheader('Analysis Report')
        st.caption('The offline report includes your filters and local source paths.')
        if st.button('Prepare cohort report'):
            with st.spinner('Building report'):
                data=report(db,dict(start=start,end=end,cna=cna,vendor=vendor,product=product,severity=sev,version=ver))
            st.download_button('Download offline HTML',data,f'VulnWatch-{start}-{end}.html','text/html')
        st.subheader('Data Sources')
        st.caption('Each row identifies an input file, its observation date and its checksum.')
        st.dataframe(sources)
        download('Download source manifest',sources,'sources.csv')
        st.subheader('Publication Coverage')
        st.caption('Records without publication dates are excluded from date filters.')
        count,missing=db.execute('SELECT count(*),count(*)-count(published) FROM cves').fetchone()
        st.write(f'{count:,} published records · {missing:,} missing publication dates')
        st.subheader('Scoring Method')
        st.caption('The preferred rating prioritizes CNA, CISA ADP and then other ADPs, choosing the highest supported version and score within each group.')
        st.subheader('Version Coverage')
        st.caption('CVSS 2.0 uses Low (0–3.9), Medium (4–6.9) and High (7–10), with no Critical band.')
        st.caption('NVD scores remain separate from the preferred CNA and ADP assessment.')
        st.subheader('NVD Assessments')
        st.caption('Independent NVD ratings are used for comparison only.')
        with st.expander('Selected Filters'):
            st.json(dict(start=start,end=end,cna=cna,vendor=vendor,product=product,severity=sev,preferred_version=ver))

try:
    with closing(connect(path,readonly=True)) as db:
        db.execute("BEGIN")
        render(db)
except Exception as exc:
    st.exception(exc)
