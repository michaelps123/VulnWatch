import drilldown
from datetime import date
from pathlib import Path
from zipfile import ZipFile
import json,os,re
import pandas as pd
import csv_export
import plotly.express as px
import streamlit as st
from workspace import load,save,remove,root
from signals import signals,members,correlation
from snapshots import inspect
from digest import generate

BASE=['product_search','analysis','dates_range','cna_filter','vendor_filter','product_filter','sev_filter','version_filter']
EXTRA={'CVSS Versions':['version_detail'],'Scoring Variations':['comparison','same_version'],'Exploitation Probability (EPSS)':['scope','epss_threshold','observation','epss_prior','movement'],
       'Known Exploited Vulnerabilities':['kev_range','kev_filtered','kev_unit','kev_stack','kev_threshold'],'CVE Explorer':['explore_id'],'Cross-Source Analysis':['corr_version','corr_day']}

def saved_views(db,path):
    views=load('view')
    if not views: return
    with st.expander('Saved Views'):
        name=st.selectbox('Saved View',list(views))
        view=views[name]
        st.caption('Saved from '+view['snapshot'])
        if st.button('Load view'):
            values=dict(view['filters'])
            aliases={'Sources & Methodology':'Data Sources & Methodology','Severity':'CVSS Severity','CVSS versions':'CVSS Versions','Scoring disagreement':'Scoring Variations','KEV':'Known Exploited Vulnerabilities','EPSS':'Exploitation Probability (EPSS)','CNA & products':'Vendors & Products','CVE explorer':'CVE Explorer','Sources':'Data Sources & Methodology'}
            if values['analysis']=='Cross-source analysis':
                values.update(analysis='Scoring Variations',section='Cross-Source Analysis')
            values['analysis']=aliases.get(values['analysis'],values['analysis'])
            dates=tuple(map(date.fromisoformat,values['dates_range']))
            m=inspect(db)
            if dates[-1]>=date.fromisoformat(m.loc[m.kind=='CVE','snapshot_date'].iloc[0]) or dates[0]<date.fromisoformat(db.execute('select min(published) from cves').fetchone()[0]):
                st.error('Saved dates fall outside this database.');return
            for key in ('corr_day','observation','epss_prior'):
                if values.get(key) and values[key] not in set(m.loc[m.kind=='EPSS','snapshot_date']):
                    st.error('The saved EPSS observation is missing.');return
            for key,sql in [('cna_filter','select 1 from cves where cna=? limit 1'),('vendor_filter','select 1 from products where vendor=? limit 1')]:
                if values[key] and not db.execute(sql,(values[key],)).fetchone():
                    st.error('Filter unavailable in this database.');return
            if values['product_filter'] and not db.execute('select 1 from products where vendor=? and product=? limit 1',(values['vendor_filter'],values['product_filter'])).fetchone():
                st.error('Product unavailable in this database.');return
            values.setdefault('product_search','')
            values['period']='Custom Range'
            values['dates_range']=dates
            if 'kev_range' in values: values['kev_range']=tuple(map(date.fromisoformat,values['kev_range']))
            st.session_state.pending_view=values
            st.rerun()
        if st.checkbox('Confirm deleting this view',key='delete_view_'+name) and st.button('Delete view'):
            remove('view',name);st.rerun()

def save_view(snapshot,tab):
    with st.expander('Save Current View'):
        name=st.text_input('View name')
        replace=st.checkbox('Replace existing view')
        if st.button('Save view'):
            fields=BASE+EXTRA.get(tab,[])
            if tab in ('Scoring Variations','Known Exploited Vulnerabilities','Exploitation Probability (EPSS)'):
                fields=fields+['section']+EXTRA['Cross-Source Analysis']
            data={k:st.session_state[k] for k in fields if k in st.session_state}
            data['dates_range']=list(map(str,data['dates_range']))
            if 'kev_range' in data: data['kev_range']=list(map(str,data['kev_range']))
            try: save('view',name,dict(snapshot=str(snapshot),filters=data),replace)
            except ValueError as exc: st.error(str(exc));return
            st.rerun()

def analysis(db,filters):
    m=inspect(db)
    days=sorted(m.loc[m.kind=='EPSS','snapshot_date'],reverse=True)
    day=filters.selectbox('EPSS observation',days or [None],key='corr_day')
    version=filters.selectbox('NVD version',['3.1','4.0','3.0','2.0'],key='corr_version')
    f,d,_=signals(db,True,day,version)
    st.caption(f"KEV {d['KEV']} · NVD {version} captured {d['NVD']} · EPSS {day} · model {d['model']}")
    pairs,groups=correlation(f,d)
    st.subheader('Cross-Source Associations')
    drilldown.table(pairs)
    st.caption('Pearson measures linear association and Spearman compares ranks among complete pairs.')
    st.subheader('KEV Membership and Scores')
    st.caption('Compare scores for listed and unlisted CVEs with available observations.')
    drilldown.table(groups)
    if f.epss.notna().any():
        profile=f.dropna(subset=['score','epss']).groupby('score').epss.agg(['size','median','mean']).reset_index()
        if len(profile)==1:
            st.metric(f"Median EPSS at CVSS {profile.iloc[0].score:.1f}",f"{profile.iloc[0]['median']:.2%}")
        elif len(profile):
            from chart_notes import note
            note('cross','Each bubble shows the median EPSS for a CVSS score, sized by the number of CVEs.')
            st.plotly_chart(px.scatter(profile,render_mode='svg',x='score',y='median',size='size',hover_data=['mean'],title='Median EPSS by Preferred CVSS Score',labels={'size':'Paired CVEs','median':'Median probability','score':'Preferred score'}))
    st.caption('Each CVE contributes once per comparison, using the highest independent NVD score at the chosen version.')
    st.download_button('Download paired evidence',csv_export.export(f,index=True),csv_export.download_name(f'Cross-Source-Signals-NVD-{version}-EPSS-{day}.csv'),'text/csv')
    st.download_button('Download coefficients',csv_export.export(pairs),csv_export.download_name(f'Cross-Source-Correlations-NVD-{version}-EPSS-{day}.csv'),'text/csv')

def watchlists(db,filters):
    from briefing import go
    from watch_match import preview
    from watch_editor import draft_for,edit_rows,reset_editor
    rules=load('watch')
    pick,brief=st.columns([3,1],vertical_alignment='bottom')
    brief.button('Open My Briefing',on_click=go,args=('My Briefing',))
    saved=st.session_state.pop('watch_saved',None)
    if st.session_state.pop('watch_removed',False): st.session_state.watch_choice=None
    if saved in rules: st.session_state.watch_choice=saved
    choice=pick.selectbox('Watchlist',[None]+list(rules),format_func=lambda x:x or 'New Watchlist',key='watch_choice')
    r=rules.get(choice,{})
    draft=draft_for(choice,r)
    tag=draft['tag']
    filters.markdown('**Whole Watchlist**')
    name=st.text_input('Watchlist name',choice or '',key=tag+'name')
    levels=[None,'Critical','High','Medium','Low','None','Unscored']
    sev=filters.selectbox('CVSS Severity',levels,index=levels.index(r.get('severity')),format_func=lambda x:x or 'Any',key=tag+'severity')
    def clear_severity():
        st.session_state[tag+'severity']=None
    filters.button('Clear CVSS Severity',on_click=clear_severity,disabled=sev is None)
    if sev:
        origin='Saved' if sev==r.get('severity') else 'Unsaved'
        st.warning(f'{origin} Watchlist filter · {sev} CVSS severity applies to every entry in My Briefing and the full list preview.')

    with filters:
        st.markdown('**Briefing Alerts**')
        alert=st.checkbox('Flag New KEV Additions',value=r.get('alert_kev',True),key=tag+'flag')
        st.caption('My Briefing highlights matching CVEs added to CISA’s Known Exploited Vulnerabilities catalog since the earlier snapshot.')
        with st.expander('EPSS Alert Settings'):
            st.caption('EPSS estimates the chance of exploitation in the next 30 days.')
            threshold=st.number_input('Crossing threshold (%)',0.,100.,100*r.get('alert_threshold',.1),.5,key=tag+'threshold')
            steps=st.number_input('Consecutive daily increases',2,14,r.get('rise_days',3),key=tag+'steps')
            st.caption('These alerts track crossings and sustained increases without excluding low scores.')
        with st.expander('Advanced Filters'):
            st.caption('Leave these blank or set to Any to keep all matches.')
            ids=st.text_area('CVE identifiers',', '.join(r.get('ids',[])),key=tag+'ids')
            cna=st.text_input('CVE Numbering Authority (CNA)',r.get('cna',''),key=tag+'cna',help='Exact name of the organization that assigned the CVE.').strip()
            k=[None,True,False]
            kev=st.selectbox('KEV membership',k,index=k.index(r.get('kev')),format_func=lambda x:{None:'Any',True:'Listed',False:'Unlisted'}[x],key=tag+'kev')
            score=st.number_input('Minimum CVSS Base Score (0–10)',0.,10.,r.get('min_score'),.1,key=tag+'score')
            st.caption('The dashboard uses the assigning authority’s CVSS score first, then CISA or another data provider when available.')
            st.caption('A minimum of 7 keeps CVEs whose selected CVSS base score is 7 or higher and excludes unscored records.')
            prob=st.number_input('Minimum Exploitation Probability (%)',0.,100.,100*r['min_epss'] if 'min_epss' in r else None,.5,key=tag+'prob')
            st.caption('A minimum of 10 keeps only CVEs with an EPSS estimate of at least 10% on the latest observation date.')
    rule=dict(ids=sorted(set(re.findall(r'[^,\s]+',ids.upper()))),cna=cna,severity=sev,kev=kev,min_score=score,min_epss=None if prob is None else prob/100)
    rule={k:v for k,v in rule.items() if v is not None and v!='' and v!=[]}
    extra=[k for k in rule if k!='severity']
    if extra:
        labels={'min_score':'Minimum CVSS','min_epss':'Minimum EPSS','cna':'CNA','ids':'CVE IDs','kev':'KEV listed'}
        st.caption('List filters · '+' · '.join(labels[k]+' '+(f'{rule[k]:.1%}' if k=='min_epss' else str(rule[k])) for k in extra))
    rows=edit_rows(db,draft,rule)
    controls=st.container()
    results=st.container()
    if rows: rule['targets']=rows
    if not alert: rule['alert_kev']=False
    if threshold!=10: rule['alert_threshold']=threshold/100
    if steps!=3: rule['rise_days']=steps
    a,b=controls.columns(2)
    show=a.button('Preview matches',key=tag+'preview')
    submit=b.button('Save watchlist',type='primary',key=tag+'save')
    if saved: controls.success('Watchlist saved.')
    elif rule!=r and (choice or name or rule): controls.caption('Unsaved changes · Save before switching lists or pages.')
    try:
        if submit:
            save('watch',name,rule,choice==name.strip())
            reset_editor()
            st.session_state.watch_saved=name.strip()
            st.rerun()
        if show:
            f,d=preview(db,rule)
            results.metric('Matching CVEs',f.CVE.nunique())
            results.caption(f"{len(f):,} product rows after all filters · EPSS {d['EPSS']} · KEV {d['KEV']}")
            with results:
                drilldown.table(f.head(200),hide_index=True,order='KEV Added ↓ · Published ↓ · CVE ↑')
            results.download_button('Download all matches',csv_export.export(f),csv_export.download_name('matches.csv'),'text/csv')
    except ValueError as exc: st.error(str(exc))
    if choice and st.checkbox('Confirm removing '+choice,key=tag+'remove_confirm') and st.button('Remove watchlist'):
        remove('watch',choice);reset_editor();st.session_state.watch_removed=True;st.rerun()
    st.download_button('Export saved rules',json.dumps(rules,indent=2),csv_export.download_name('Watchlist-Rules.json',raw=False),'application/json')

def summaries(path,mode,filters):
    if mode=='Summary':
        st.caption('Generate a local report comparing all published CVEs and your saved watchlists.')
        with filters.expander('Baseline Snapshot'):
            before=st.text_input('Baseline Database',os.getenv('VULNWATCH_BEFORE','../v0.11/runs/before.sqlite'))
        step=filters.number_input('Minimum EPSS Movement in Percentage Points',0.,100.,1.,.1)
        st.caption(f'Minimum EPSS change · {step:g} percentage points')
        if st.button('Generate summary'):
            if not Path(before).is_file(): st.error('Choose an existing baseline.');return
            with st.spinner('Evaluating both snapshots'):
                st.session_state['last_summary']=str(generate(before,path,step=step))
    else:
        st.caption('Reopen earlier summaries and download their evidence tables and source manifests.')
    reports=sorted((root()/'summaries').glob('*.zip'),key=lambda p:p.stat().st_mtime_ns,reverse=True)
    if not reports:
        st.info('Generate a summary to create your first saved report.')
    else:
        target=filters.selectbox('Saved Reports',reports,format_func=lambda p:p.stem) if mode=='Saved Reports' else next((r for r in reports if str(r)==st.session_state.get('last_summary')),reports[0])
        with ZipFile(target) as z:
            if 'CSV-MODE.txt' not in z.namelist() or z.read('CSV-MODE.txt').startswith(b'RAW'):
                st.warning('Legacy or raw CSV. Do not open directly in a spreadsheet.')
            settings=json.loads(z.read('settings.json'))
            st.caption(f"Generated {settings['generated']} · movement threshold {settings['minimum_pp']} percentage points")
            drilldown.table(pd.read_csv(z.open('summary.csv')))
            with st.expander('Saved rules and source dates'):
                st.json(settings)
        st.download_button('Download summary and evidence',target.read_bytes(),csv_export.download_name('Saved-Summary-'+target.stem.removeprefix('RAW-')+'.zip',raw=target.name.startswith('RAW-')),'application/zip')
