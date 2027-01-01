"""Offline report with escaped tables and self-contained interactive charts."""
from html import escape
import json
import pandas as pd
import plotly.express as px
import trends_analytics as ta
from components import components
from vulnerability_data import utcnow

def report(db,filters):
    sources=ta.manifest(db)
    kinds=set(sources.kind)
    count=db.execute('select count(*) from selected').fetchone()[0]
    parts=['<!doctype html><meta charset="utf-8"><title>VulnWatch Trends</title>',
           '<style>body{font:16px system-ui;margin:4%;color:#163452}table{border-collapse:collapse;font-size:13px}td,th{padding:5px;border:1px solid #ccd;overflow-wrap:anywhere}section{overflow:auto}pre{white-space:pre-wrap}@media print{section{overflow:visible}table{font-size:8px;width:100%;table-layout:fixed}tr{break-inside:avoid}}</style>',
           '<h1>VulnWatch Trends · 1.0.0</h1>',f'Generated {utcnow()} · {count:,} selected CVEs',
           '<pre>'+escape(json.dumps(filters,indent=2))+'</pre>',
           'Inclusive publication dates. Preferred score uses CNA, CISA ADP, then other ADP, highest version then score. Missing scores remain unscored. Snapshots differ in date. Import time does not establish retrieval time.']
    def table(title,frame,order=None):
        status='<small>'+('Sorted by '+escape(order) if order else 'Original report order')+'</small>'
        parts.append('<h2>'+escape(title)+'</h2><section>'+status+frame.to_html(index=False,na_rep='—',float_format=lambda v:f'{v:.4f}')+'</section>')
    m=ta.monthly(db)
    if len(m):
        totals=m.groupby('month',as_index=False)['count'].sum()
        totals['cumulative']=totals['count'].cumsum()
        parts.append(px.bar(m,x='month',y='count',color='severity',labels={'severity':'CVSS Severity'},title='Publications by CVSS severity · boundary months may be partial').to_html(full_html=False,include_plotlyjs=True))
        table('Monthly publications',totals,order='month ↑')
        table('Year totals within selection · may be partial',totals.groupby(totals.month.str[:4])['count'].sum().rename_axis('year').reset_index(),order='year ↑')
        m['share_pct']=100*m['count']/m.groupby('month')['count'].transform('sum')
        table('CVSS Severity',m.rename(columns={'severity':'CVSS Severity'}),order='month ↑ · CVSS Severity ↑')
        table('Preferred versions',ta.versions(db),order='month ↑ · version ↑')
        table('Available versions · non-additive',ta.available_versions(db),order='month ↑ · version ↑')
        table('Preferred score means',ta.score_means(db),order='month ↑ · version ↑')
        table('Top 20 CNAs',ta.query(db,'select cna,count(*) publications from selected group by cna order by publications desc,cna limit 20'),order='publications ↓ · cna ↑')
        table('Top 20 affected products · all mappings for selected CVEs',ta.query(db,'select vendor,product,count(distinct cve_id) publications from selected join products using(cve_id) group by vendor,product order by publications desc,vendor,product limit 20'),order='publications ↓ · vendor ↑ · product ↑')
    parts.append('<p>B minus CNA, highest score per role/version. CNA does not imply vendor. Variance uses the paired population. Critical starts at 9.0 for v3 and v4. Legacy v2 uses Low, Medium and High only. Component percentages use complete matching-version base vectors only, ties by earliest score row ID. CISA components require the CISA provider UUID.</p>')
    summaries=[]
    for comp,role in [('CNA vs NVD','NVD'),('CNA vs CISA ADP','CISA_ADP'),('CNA v3.1 vs v4.0',None)]:
        if role=='NVD' and role not in kinds: continue
        for version in (['2.0','3.0','3.1','4.0'] if role else ['']):
            summaries.append(dict(comparison=comp,version=version,**ta.pair_summary(ta.pair_scores(db,comp,version),version)))
            if role: table(comp+' '+version+' base components',components(db,role,version)[0])
    table('Score comparisons',pd.DataFrame(summaries))
    if 'KEV' in kinds:
        table('KEV membership by publication cohort · current catalog',ta.kev_cohorts(db),order='month ↑')
        table('KEV additions · entire catalog, not exploitation onset',ta.query(db,'select substr(added,1,7) month,count(*) additions from kev group by 1 order by 1'),order='month ↑')
    if 'EPSS' in kinds:
        table('EPSS · retrospective cohort published by observation date · threshold ≥ 0.1 · expected CVEs per 30-day forecast, do not sum dates',ta.epss_summary(db,scope='cohort'),order='observed ↑')
    parts.append('<p>Missing feeds: '+(', '.join(sorted({'KEV','NVD','EPSS'}-kinds)) or 'none by type. Check individual feed dates and years below for coverage.')+'</p>')
    table('Local source manifest · includes filesystem paths',sources,order='id ↑')
    return ''.join(parts).encode()
