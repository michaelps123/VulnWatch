"""Presentation helpers for the local dashboard."""
import calendar
from datetime import date,timedelta
from html import escape
import pandas as pd
import plotly.express as px
from sort_status import grid
import streamlit as st
from trends_analytics import annual_aligned,monthly,query

PAGES={
'My Briefing':'Review changes affecting your Watchlists since an earlier snapshot.',
'Overview':'Track CVE publications, CVSS severity and exploitation indicators for the selected period.',
'CVSS Severity':'See how CVSS severity changes over time and how often published CVEs have a supported score.',
'CVSS Versions':'Explore which CVSS versions appear on records published in each month.',
'Scoring Variations':'Compare assessments of the same CVEs by scoring authority or CVSS version.',
'Known Exploited Vulnerabilities':'Explore when CISA added vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog.',
'Exploitation Probability (EPSS)':'Explore estimates of exploitation in the next 30 days, grouped by observation date.',
'Vendors & Products':'Distinguish affected vendors and products from the organizations assigning CVE identifiers.',
'CVE Explorer':'Investigate a CVE’s assessments, affected products and history across snapshots.',
'Watchlists':'Monitor CVEs that match your saved rules across the entire snapshot.',
'Change Intelligence':'Review changes to published CVEs, scores and exploitation indicators across snapshots.',
'Data Sources & Methodology':'Manage startup, refreshes and backups, or review sources and export reports.'}
COLORS={'Critical':'#ac1740','High':'#e35628','Medium':'#d6a01b','Low':'#3574bb','None':'#238263','Unscored':'#8995a4'}
VERSIONS={'2.0':'#8a6b41','3.x':'#2274aa','3.0':'#9671ba','3.1':'#2274aa','4.0':'#008575','Unscored':'#8995a4'}
CHARTS={
'monthly':('Monthly CVE Publications','Each point counts CVEs by publication month.'),
'cum':('Cumulative CVE Publications','Each line accumulates selected publications from the first included month of that year.'),
'aligned':('Year-over-Year Publication Growth','Only years covering the same complete months from January are compared.'),
'urgent':('Monthly Critical and High Publications','These counts use the preferred rating available in the current snapshot.'),
'additions':('Monthly KEV Additions','Counts all catalog additions by date added during the selected period, independent of publication filters.'),
'annual':('Annual CVE Publications','Each bar includes only the selected months and days of that year.'),
'sev_count':('Monthly CVSS Severity Counts','Each CVE contributes once, including records without a supported score.'),
'sev_share':('Monthly CVSS Severity Distribution','Each band is a percentage of all selected publications that month.'),
'coverage_pct':('Percentage of CVEs With a CVSS Score','The denominator includes all selected CVEs published that month.'),
'critical_pct_of_scored':('Percentage of Scored CVEs Rated Critical','Only CVEs with a supported score contribute to this percentage.'),
'vshare':('Preferred CVSS Versions','Each CVE contributes its preferred version or appears as unscored.'),
'avail':('Available CVSS Versions','A CVE with several versions appears once in each applicable series.'),
'means':('Average Preferred Score by Version','Each point averages the preferred scores of CVEs published that month.'),
'vmix':('CVSS Severity Distribution by Version','Each column shows how CVSS severity is distributed within one preferred version.'),
'delta':('Score Differences','Positive values mean the second assessment was higher than the first.'),
'pairs':('Paired Score Density','Larger dots represent more CVEs at the same scores, and the dashed line marks agreement.'),
'kev_month':('Monthly KEV Additions','Counts catalog entries by month added across the full catalog.'),
'kev_year':('Annual KEV Additions','Counts catalog entries by year added across the full catalog.'),
'kevshare':('KEV Membership by Publication Month','Shows the share of each publication month’s CVEs listed in the current catalog.'),
'delay':('Time From Publication to KEV Addition','Each bar groups selected CVEs by the delay in days before catalog addition.'),
'cna':('Top Assigning Organizations','Ranks CVE Numbering Authorities by the number of selected CVEs they assigned.'),
'cnatrend':('Monthly Publications by Assigning Organization','Tracks the ten most frequent assigning organizations in the selection.'),
'epss_dist':('EPSS Distribution','Each bar counts CVEs in one probability range on the selected date.'),
'epss_mean':('Average EPSS','Shows the average probability across observed CVEs.'),
'epss_median':('Median EPSS','Half of observed CVEs fall at or below this probability.'),
'epss_p90':('90th Percentile of EPSS','About one in ten observed CVEs exceeds this probability.'),
'epss_expected':('Expected CVEs With Exploitation Activity','Each point sums probabilities for one 30-day forecast and must not be added across dates.'),
'epss_above_threshold':('CVEs at or Above the Threshold','Counts observed CVEs meeting your selected probability threshold.'),
'epss_scored':('CVEs With EPSS Observations','Counts the distinct CVEs scored on each observation date.'),
'epss_coverage_pct':('EPSS Coverage','Shows the share of eligible selected CVEs with an EPSS observation.')}
def chart(fig,key):
    title,description=CHARTS[key]
    st.subheader(title)
    from chart_notes import note
    note(key,description)
    monthly_keys={'monthly','urgent','additions','sev_count','sev_share','coverage_pct','critical_pct_of_scored','vshare','avail','means','kev_month','kevshare','cnatrend','cum'}
    if key in monthly_keys:
        values=[(str(x),trace.name,y) for trace in fig.data for x,y in zip(trace.x,trace.y) if pd.notna(y)]
        if not values:
            return st.caption('No observations for this selection.')
        if len({x for x,_,_ in values})==1:
            rows=[]
            for x,series,y in values:
                unit='%' if key in {'sev_share','coverage_pct','critical_pct_of_scored','vshare','kevshare'} else ''
                rows.append({'Period':calendar.month_abbr[int(x)] if key=='cum' else x,
                             'Series':series or title,'Value':f'{y:,.2f}{unit}' if unit or key=='means' else f'{y:,.0f}'})
            if len(rows)==1: return st.metric(rows[0]['Period'],rows[0]['Value'])
            return grid(st.dataframe,pd.DataFrame(rows),hide_index=True)
    fig.update_layout(title=None,height=420 if key!='cna' else 760,margin=dict(l=12,r=18,t=40 if key=='monthly' else 15,b=15),
                      legend_title_text='',legend_orientation='h',legend_y=-.22,hoverlabel_namelength=-1)
    for trace in fig.data:
        if key=='cum':
            palette=['#4899db','#18ac94','#dd8738','#aa83db','#c25d7d','#70a638']
            trace.line.color=palette[(int(trace.name)-2025)%len(palette)]
            trace.marker.color=trace.line.color

        color=COLORS.get(trace.name) or VERSIONS.get(trace.name)
        if color:
            trace.marker.color=color
            if trace.type=='scatter':trace.line.color=color
    if key in ('monthly','urgent','additions','sev_count','sev_share','coverage_pct','critical_pct_of_scored','vshare','avail','means','kev_month','kevshare','cnatrend'):
        fig.update_xaxes(type='date',tickformat='%b %Y',title=None)
    if key in ('annual','aligned'):fig.update_traces(texttemplate='%{y:,.0f}')
    if key in ('vmix','annual','aligned','kev_year'): fig.update_xaxes(type='category',title=None)
    if key=='vmix':fig.update_xaxes(categoryorder='array',categoryarray=['2.0','3.x','3.0','3.1','4.0'])
    if key=='cum':fig.update_xaxes(tickmode='array',tickvals=list(range(1,13)),ticktext=list(calendar.month_abbr)[1:],title=None)
    if key in ('vmix','sev_share','vshare','coverage_pct','critical_pct_of_scored','kevshare','epss_coverage_pct'):
        fig.update_yaxes(ticksuffix='%',title=None,range=[0,100] if key in ('vmix','sev_share','vshare') else None)
    elif key in ('epss_mean','epss_median','epss_p90'):fig.update_yaxes(tickformat='.1%',title=None)
    elif key=='cna':fig.update_xaxes(tickformat=',d',title='CVEs');fig.update_yaxes(autorange='reversed',title=None)
    elif key=='pairs':return st.plotly_chart(fig,width='stretch',key=key)
    elif key=='means':fig.update_yaxes(title='Base Score',range=[0,10])
    else:fig.update_yaxes(tickformat=',d',title='CVEs',rangemode='tozero')
    if key in ('monthly','cum','annual','aligned','urgent','additions','sev_count','avail','kev_month','kev_year','cnatrend'):
        fig.update_traces(hovertemplate='%{x} · %{y:,.0f} CVEs<extra>%{fullData.name}</extra>')
    if key=='cum':
        fig.update_traces(hovertemplate='%{hovertext} · %{y:,.0f} CVEs<extra></extra>')
    if key in ('vmix','sev_share','vshare','coverage_pct','critical_pct_of_scored','kevshare','epss_coverage_pct'):
        fig.update_traces(hovertemplate='%{x} · %{y:.2f}%<extra>%{fullData.name}</extra>')
    if key in ('epss_mean','epss_median','epss_p90'):
        fig.update_traces(hovertemplate='%{x} · %{y:.2%}<extra>%{fullData.name}</extra>')
    st.plotly_chart(fig,width='stretch',key=key)

def month_data(m,start,end):
    months=pd.period_range(start,end,freq='M').astype(str)
    counts=m.groupby('month')['count'].sum().reindex(months,fill_value=0).rename_axis('month').reset_index()
    counts['count']=counts['count'].astype('int64')
    counts['year']=counts.month.str[:4]
    counts['month_number']=counts.month.str[5:].astype(int)
    counts['cumulative']=counts.groupby('year')['count'].cumsum()
    counts['partial']=(counts.month+'-01'<start)|(pd.PeriodIndex(months,freq='M').end_time.strftime('%Y-%m-%d')>end)
    return counts

def overview(db,start,end,feeds,download):
    m=monthly(db)
    total=int(m['count'].sum())
    critical=int(m.loc[m.severity=='Critical','count'].sum())
    kev=db.execute('SELECT COUNT(*) FROM kev').fetchone()[0] if feeds['KEV'] else None
    ep=feeds['EPSS']
    elevated,observed=db.execute('SELECT count(*) FILTER (WHERE probability>=.1),count(*) FROM selected JOIN epss USING(cve_id) WHERE observed=? AND published<=?',(ep,ep)).fetchone() if ep else (None,0)
    metrics=[('Published CVEs',total,'Selected publications','#428ac4'),('Critical CVEs',critical,'Selected publications','#c84660'),
             ('Known Exploited',kev,'Full KEV catalog','#dd8738'),('EPSS ≥ 10%',elevated if observed else None,f'Of {observed:,} observed CVEs','#159886')]
    cards=[]
    for label,n,note,color in metrics:
        value=f'{n:,}' if n is not None else '—'
        if n is None: note='No observations' if ep and label.startswith('EPSS') else 'Source unavailable'
        cards.append(f'<div class="vw-card" style="border-top:3px solid {color}"><span>{escape(label)}</span><strong>{value}</strong><small>{escape(note)}</small></div>')
    st.html("""<style>
    .vw-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
    .vw-card{padding:12px 14px;background:rgba(125,144,165,.09);border-radius:7px}
    .vw-card span,.vw-card small,.vw-card strong{display:block}
    .vw-card span{font-weight:600;font-size:.9rem}.vw-card small{font-size:.78rem;opacity:.82}
    .vw-card strong{font-variant-numeric:tabular-nums;font-size:clamp(1.4rem,3vw,2rem);line-height:1.5}
    @media(max-width:1050px){.vw-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}}
    @media(max-width:380px){.vw-card{padding:8px}.vw-card span{font-size:.8rem}}
    </style><div class="vw-grid">"""+''.join(cards)+'</div>')
    if not total:st.info('No publications match these filters.');return
    f=month_data(m,start,end)
    fig=px.line(f,render_mode='svg',x='month',y='count',markers=True)
    fig.update_traces(marker=dict(size=[11 if part else 7 for part in f.partial],
                                  symbol=['diamond-open' if part else 'circle' for part in f.partial]),
                      line=dict(color='#428ac4'))
    if f.partial.any():
        months=', '.join(pd.to_datetime(f.loc[f.partial,'month']).dt.strftime('%b %Y'))
        fig.add_annotation(text='◇ Partial · '+months,xref='paper',yref='paper',x=0,y=1.09,showarrow=False)
    chart(fig,'monthly')
    chart(px.line(f,render_mode='svg',x='month_number',y='cumulative',color='year',markers=True,hover_name='month',hover_data={'cumulative':':,d','partial':True}),'cum')
    aligned=annual_aligned(f,start,end)
    if len(aligned)>1:
        aligned['yoy_pct']=aligned['count'].pct_change()*100
        aligned.loc[aligned['count'].shift()==0,'yoy_pct']=float('nan')
        chart(px.bar(aligned,x='year',y='count',text='count',hover_data=['period','yoy_pct']),'aligned')
        grid(st.dataframe,aligned.rename(columns={'year':'Year','period':'Period','count':'Publications','yoy_pct':'Growth (%)'}),hide_index=True,order='Year ↑')
    else:st.info('Year-over-year growth requires two years with matching complete months starting in January.')
    urgent=m[m.severity.isin(['Critical','High'])].set_index(['month','severity']).reindex(pd.MultiIndex.from_product([f.month,['Critical','High']],names=['month','severity']),fill_value=0).reset_index()
    chart(px.bar(urgent,x='month',y='count',color='severity',labels={'severity':'CVSS Severity'}),'urgent')
    if kev is not None:
        k=query(db,'SELECT substr(added,1,7) month,count(*) count FROM kev WHERE added BETWEEN ? AND ? GROUP BY 1',(start,min(end,feeds['KEV'])))
        if start<=feeds['KEV']:
            chart(px.bar(month_data(k,start,min(end,feeds['KEV'])),x='month',y='count'),'additions')
        else:st.info('The KEV catalog predates the selected range.')
    chart(px.bar(f.groupby('year',as_index=False)['count'].sum(),x='year',y='count',text='count'),'annual')
    download('Download monthly totals',f,'monthly_publications.csv')


def preset_range(label,first,last):
    if label=='All Available History': return first,last
    if label=='Year to Date': return max(first,last.replace(month=1,day=1)),last
    if label=='Previous Year': return max(first,date(last.year-1,1,1)),date(last.year-1,12,31)
    return max(first,last-timedelta(days=int(label.split()[1])-1)),last
