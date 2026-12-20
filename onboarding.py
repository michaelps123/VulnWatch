"""First-run shortcuts use the same Watchlist rules as the full editor."""
from datetime import date,timedelta
from pathlib import Path
import pandas as pd
import streamlit as st
from workspace import save
from preview_scores import enrich

def welcome(c):
    import manager as m
    from storage_view import size
    from manage_view import start
    st.caption('VULNWATCH TRENDS   /   PUBLIC BETA  0.27')
    st.title('Find vulnerabilities in the software you use')
    st.write('Build a local catalog, then choose the vendors or products you use to get your first briefing.')
    with st.container(border=True):
        st.subheader('Start with Essential')
        st.write('Search published CVEs, see which are known to be exploited and check the latest exploitation probabilities.')
        suggested=dict(c,profile='Essential',schedule='Manual',years=[m.today().year],comparisons=2)
        _,download,db=m.required(suggested)
        import shutil
        drive=Path(suggested['data'])
        ancestor=next(p for p in (drive,*drive.parents) if p.is_dir())
        free=shutil.disk_usage(ancestor).free
        needed=download+db+2**30
        st.caption(f'About {size(download)} to download · Allow {size(needed)} free · Takes several minutes')
        if free<needed: st.warning('This drive needs more room. Choose a different folder under Other Setup Options.')
        if st.button('Build My Briefing',type='primary',disabled=free<needed):
            try:
                m.save(suggested)
                start('refresh')
                st.rerun()
            except (OSError,ValueError) as e: st.error(str(e))
        st.caption('Public feeds download to this computer. Watchlists stay local. Updates are manual until you change the schedule.')
    st.caption('Want more history or a different folder? Choose a profile below.')

def sample():
    with st.expander('Preview a Sample Briefing'):
        st.caption('Fictional examples only. Your first briefing will use downloaded records.')
        st.dataframe(pd.DataFrame([
            ['Sample Browser','Listed',8.8,28.3],['Example Mail','Not listed',7.5,1.2]],
            columns=['Product','KEV Status','CVSS 3.x','EPSS (%)']),hide_index=True,width='stretch')
        st.caption('KEV shows confirmed exploitation, CVSS describes severity and EPSS estimates the probability of exploitation in the next 30 days.')

def starter(db,go):
    st.subheader('What software do you use?')
    st.caption('Choose a vendor or enter a product to create your first Watchlist. You can add more entries later.')
    with st.container(border=True):
        a,b=st.columns(2)
        vendor=a.text_input('Vendor',placeholder='Microsoft',key='starter_vendor').strip()
        product=b.text_input('Product',placeholder='Outlook',key='starter_product').strip()
        a,b=st.columns([1,1])
        submit=a.button('Create My Watchlist',type='primary')
        b.button('Open Full Editor',on_click=go,args=('Watchlists',))
        if submit:
            if not vendor and not product:
                st.warning('Enter a vendor or product, or choose a shortcut below.')
            else:
                name=' '.join(x for x in (vendor,product) if x)
                add(db,name,dict(targets=[dict(vendor=vendor,product=product,mode='Auto',vendor_mode='Company')]))
        st.caption('Or start with one click')
        buttons=st.columns(4)
        for col,v in zip(buttons,['Microsoft','Adobe','Cisco']):
            if col.button(v,width='stretch'):
                add(db,v,dict(targets=[dict(vendor=v,product='',mode='Auto',vendor_mode='Company')]))
        if buttons[3].button('All KEV',width='stretch'): add(db,'Known Exploited Vulnerabilities',{'kev':True})
    st.subheader('Recent KEV Additions')
    st.caption('These vulnerabilities were added to CISA’s Known Exploited Vulnerabilities catalog across all vendors.')
    st.dataframe(pd.read_sql_query('select cve_id as CVE,added as Added,vendor as Vendor,product as Product from kev order by added desc,cve_id limit 10',db),hide_index=True,width='stretch')

def add(db,name,rule):
    from briefing import matches
    from snapshots import inspect,dates
    try:
        if not matches(db,dates(inspect(db)),rule):
            st.info('No matches yet. Try the product alone or use the full editor to search by CVE.')
            return
        save('watch',name,rule)
    except ValueError as e:
        st.warning(str(e))
        return
    st.session_state.first_watch=name
    st.rerun()

def current(db,selected,rules,query,window,go):
    from briefing import matches
    from snapshots import inspect,dates
    feeds=dates(inspect(db))
    from briefing import product_labels
    by_name={n:matches(db,feeds,rules[n]) for n in selected}
    ids=set().union(*by_name.values())
    end=date.fromisoformat(feeds['CVE'])-timedelta(days=1)
    since=(end-timedelta(days=window-1)).isoformat() if window else None
    db.execute('CREATE TEMP TABLE initial_matches(cve_id TEXT PRIMARY KEY)')
    db.executemany('INSERT INTO initial_matches VALUES (?)',((cid,) for cid in ids))
    where=' WHERE instr(i.cve_id,?)>0'
    params=[query.upper()]
    if since:
        where+=' AND (c.published BETWEEN ? AND ? OR k.added BETWEEN ? AND ?)'
        params.extend([since,str(end),since,str(end)])
    source=' FROM initial_matches i JOIN cves c USING(cve_id) LEFT JOIN kev k USING(cve_id)'
    count=db.execute('SELECT count(*)'+source+where,params).fetchone()[0]
    if not count:
        st.info('No matching publications or KEV additions. Try All or clear the CVE search in Filters.')
        return
    frame=pd.read_sql_query('''SELECT i.cve_id AS CVE,c.published AS Published,k.added AS "KEV Added",
        round(e.probability*100,3) AS "EPSS (%)",c.description AS Description'''
        +source+' LEFT JOIN epss e ON e.cve_id=i.cve_id AND e.observed=?'+where+
        ''' ORDER BY max(coalesce(k.added,''),coalesce(c.published,'')) DESC,i.cve_id LIMIT 500''',
        db,params=[feeds['EPSS'],*params])
    labels={}
    for name,matched in by_name.items():
        labels.update(product_labels(db,rules[name],matched & set(frame.CVE),feeds['EPSS']))
    frame['Product']=frame.CVE.map(labels).fillna('No product recorded')
    frame=enrich(db,frame,feeds['KEV']).rename(columns={'Product':'Vendor / Product'})
    period=f'{since} to {end}' if since else 'All dates'
    st.caption(f"{count:,} matching CVEs · {period} · Showing {len(frame):,} by latest publication or KEV addition")
    pick=st.dataframe(frame,hide_index=True,width='stretch',on_select='rerun',selection_mode='single-row',key='current_table_'+str(window)+query+str(selected))
    if pick.selection.rows and pick.selection.rows[0]<len(frame):
        row=frame.iloc[pick.selection.rows[0]]
        st.subheader(row.CVE)
        st.write(row.Description or 'No description supplied.')
        st.button('Open in CVE Explorer',on_click=go,args=('CVE Explorer',row.CVE))
    st.caption('KEV means known exploitation. CVSS measures severity. EPSS estimates the chance of exploitation in the next 30 days.')
    st.caption('This is your current snapshot. Change comparisons need a later CVE snapshot and at least one comparison database.')
    st.caption('To update, open Data Sources & Methodology → Refresh Now. Use Standard for daily EPSS trends.')
