import drilldown
"""One independent draft per editor session, with stable keys across row deletion."""
from uuid import uuid4
import streamlit as st
import pandas as pd
import csv_export
from watch_match import targets,compact,preview,register,product_predicate,family

def reset_editor():
    st.session_state.pop('watch_draft',None)

def draft_for(choice,rule):
    state=st.session_state
    draft=state.get('watch_draft')
    if draft is None or draft['choice']!=choice or draft['source']!=rule:
        draft=dict(choice=choice,source=rule,tag='watch_'+uuid4().hex+'_',
                   entries={uuid4().hex:t for t in targets(rule) or [{}]})
        draft['locked']=set(draft['entries']) if targets(rule) else set()
        state.watch_draft=draft
    return draft

def search(db,vendor,product):
    parts=[]; args=[]
    register(db)
    for field,value in [('vendor',vendor),('product',product)]:
        if value.strip():
            if not compact(value): raise ValueError('Include at least one letter or number.')
            if field=='product':
                condition,params=product_predicate('',dict(product=value,mode='Auto'))
                parts.append(condition)
                args.extend(params)
            else:
                parts.append('instr(watch_name(vendor),?)>0')
                args.append(compact(value))
    if not parts: raise ValueError('Enter a vendor, a product or both.')
    return pd.read_sql_query("""SELECT min(vendor) AS Vendor,min(product) AS Product,
        count(distinct cve_id) AS CVEs FROM products WHERE """+' AND '.join(parts)+"""
        GROUP BY lower(vendor),lower(product) ORDER BY CVEs DESC,Vendor,Product LIMIT 100""",db,params=args).fillna('')

def insert(item=None):
    draft=st.session_state.watch_draft
    entries=draft['entries']
    if item:
        for uid,row in list(entries.items()):
            base=draft['tag']+uid
            if not any(st.session_state.get(base+k,row.get(k,'')).strip() for k in ('vendor','product')):
                del entries[uid]
                break
    if len(entries)<50: entries[uuid4().hex]=item or {}

def discard(uid):
    del st.session_state.watch_draft['entries'][uid]

def lookup(db,draft):
    tag=draft['tag']
    with st.expander('Find by CVE, Vendor or Product'):
        st.caption('Enter a CVE ID to find its affected products, or search by vendor and product.')
        with st.form(tag+'search'):
            cid=st.text_input('CVE ID',placeholder='CVE-2026-143945').strip()
            a,b=st.columns(2)
            v=a.text_input('Search Vendor',placeholder='Optional')
            p=b.text_input('Search Product',placeholder='Optional')
            run=st.form_submit_button('Search Catalog')
        if run:
            draft.pop('results',None)
            try:
                draft.pop('record',None)
                if cid:
                    from preview_scores import lookup_cve
                    record=lookup_cve(db,cid)
                    draft['record']=record
                    pairs=record[['Vendor','Product']].fillna('').drop_duplicates()
                    draft['results']=pairs[(pairs.Vendor!='')|(pairs.Product!='')].assign(CVEs=1).reset_index(drop=True)
                else: draft['results']=search(db,v,p)
                draft['search_id']=uuid4().hex
            except ValueError as exc: st.warning(str(exc))
        if 'results' not in draft: return
        f=draft['results']
        if 'record' in draft:
            record=draft['record']
            st.caption('CVE lookup ignores other search fields and Watchlist filters.')
            drilldown.table(record,hide_index=True)
            if f.empty: return st.info('This CVE has no structured affected product names.')
            st.caption('Adding a pair tracks every matching CVE for that vendor and product.')
        if f.empty: return st.info('No combinations found. Try a shorter name.')
        if 'record' not in draft: st.caption('Choose from up to 100 matching pairs, grouped without regard to capitalization.')
        i=st.selectbox('Catalog Match',range(len(f)),key=tag+draft['search_id'],
            format_func=lambda i:f"{f.Vendor[i] or 'Unknown vendor'} · {f.Product[i] or 'Unknown product'} · {f.CVEs[i]} CVEs")
        vendor,product=f.Vendor[i],f.Product[i]
        for col,label,v,p in zip(st.columns(3),['Add Pair','Add Vendor Only','Add Product Only'],
                                 [vendor,vendor,''],[product,'',product]):
            disabled=len(draft['entries'])>=50 or (not v and not p) or (label=='Add Pair' and not (v and p))
            col.button(label,key=tag+label,disabled=disabled,on_click=insert,
                       args=(dict(vendor=v,product=p,mode='Exact',vendor_mode='Company'),))
        st.caption('Catalog selections use Exact product matching, which you can change to Auto to include supported acronyms.')
        if 'record' not in draft: drilldown.table(f,hide_index=True,order='CVEs ↓ · Vendor ↑ · Product ↑')

def toggle_edit(uid):
    st.session_state.watch_draft['locked'].symmetric_difference_update({uid})

def entry_options(item,base,locked):
    f=item.get('filters',{})
    vendor_modes=['Company','Exact']
    levels=[None,'Critical','High','Medium','Low','None','Unscored']
    with st.expander('Filter This Entry',expanded=False):
        st.caption('These filters apply only to this entry.')
        a,b,c=st.columns(3)
        default=item.get('vendor_mode','Exact' if item.get('vendor') else 'Company')
        vm=a.selectbox('Vendor Match',vendor_modes,index=vendor_modes.index(default),key=base+'vm',disabled=locked,
                       help='Company ignores common endings such as Corporation, Inc. and Ltd. Exact keeps them.')
        sev=b.selectbox('Entry CVSS Severity',levels,index=levels.index(f.get('severity')),format_func=lambda v:v or 'Any',key=base+'sev',disabled=locked)
        score=c.number_input('Minimum CVSS Base Score',0.,10.,f.get('min_score'),.1,key=base+'score',disabled=locked)
        a,b,c=st.columns(3)
        k=[None,True,False]
        kev=a.selectbox('Entry KEV Membership',k,index=k.index(f.get('kev')),format_func=lambda v:{None:'Any',True:'Listed',False:'Unlisted'}[v],key=base+'kev',disabled=locked)
        prob=b.number_input('Minimum EPSS (%)',0.,100.,100*f['min_epss'] if 'min_epss' in f else None,.5,key=base+'epss',disabled=locked)
        cna=c.text_input('Entry CNA',f.get('cna',''),key=base+'cna',disabled=locked).strip()
        st.caption('A minimum CVSS score excludes unscored CVEs, and a minimum EPSS excludes missing observations.')
        alternatives=st.text_input('Other Product Names',', '.join(item.get('aliases',[])),key=base+'aliases',
            placeholder='Optional · separate with commas',help='Any name can match. All names use this entry’s vendor, product match mode and filters.')
    filters=dict(severity=sev,min_score=score,kev=kev,min_epss=None if prob is None else prob/100,cna=cna)
    aliases=list(dict.fromkeys(x.strip() for x in alternatives.split(',') if x.strip()))
    return vm,aliases,{k:v for k,v in filters.items() if v is not None and v!=''}

def edit_rows(db,draft,shared):
    tag=draft['tag']
    st.subheader('Vendors and Products')
    st.caption('Enter a vendor, a product or both, then preview an entry or save the whole list.')
    lookup(db,draft)
    rows=[]
    for uid,item in draft['entries'].items():
        base=tag+uid
        locked=uid in draft['locked']
        with st.container(border=True):
            if locked:
                summary_col,d,e,g=st.columns([5,1.5,1,1],vertical_alignment='center')
                entry=item
                v,p=item.get('vendor',''),item.get('product','')
                vm=item.get('vendor_mode','Exact')
                filters=item.get('filters',{})
                summary_col.write((v or 'All vendors')+' · '+(p or 'All products'))
                summary_col.caption(' · '.join(([vm+' vendor match'] if v else [])+([item['mode']+' product match'] if p else [])))
            else:
                a,b,c=st.columns([2,2,1.5])
                v=a.text_input('Vendor',item.get('vendor',''),key=base+'vendor',placeholder='Any vendor').strip()
                p=b.text_input('Product',item.get('product',''),key=base+'product',placeholder='Any product').strip()
                modes=['Auto','Contains','Whole Word','Exact']
                mode=c.selectbox('Product Match',modes,index=modes.index(item.get('mode','Auto')),key=base+'mode',
                                 help='Auto recognizes Adobe AEM, AEM Forms and Microsoft IIS. Other short terms match whole words. Add other names under Filter This Entry.')
                vm,aliases,filters=entry_options(item,base,False)
                entry=dict(vendor=v,product=p,mode=mode,vendor_mode=vm)
                if aliases: entry['aliases']=aliases
                if filters: entry['filters']=filters
                d,e,g=st.columns(3)
            match=family(p) if entry['mode']=='Auto' else None
            if match:
                _,short,full,_,suffix=match
                st.caption(f'Auto includes {short} and {full}'+(' with Forms' if suffix else '')+'.')
            if entry.get('aliases'):
                st.caption('Also matches · '+', '.join(entry['aliases']))
            check=d.button('Preview Row',key=base+'preview',disabled=not(v or p))
            toggle=e.button('Edit' if locked else 'Done',key=base+'edit',disabled=not locked and not(v or p),
                            help='Done collapses this draft entry. Save watchlist keeps your edits.' if not locked else None)
            g.button('Delete',key=base+'delete',on_click=discard,args=(uid,))
            if toggle:
                if locked:
                    toggle_edit(uid)
                else:
                    # Rebuild this row from submitted values before disabling its inputs.
                    new_id=uuid4().hex
                    draft['entries']={new_id if k==uid else k:entry if k==uid else value
                                      for k,value in draft['entries'].items()}
                    draft['locked'].add(new_id)
                st.rerun()
            if v or p: rows.append(entry)
            labels={'severity':'CVSS severity','min_score':'CVSS ≥','min_epss':'EPSS ≥','kev':'KEV listed','cna':'CNA','ids':'CVE IDs'}
            def summary(values):
                return ' · '.join(f"{labels[k]} {v:.1%}" if k=='min_epss' else f"{labels[k]} {v}" for k,v in values.items() if k in labels)
            if not locked and v and vm=='Exact': st.caption('Exact vendor matching keeps company endings. Choose Company in Filter This Entry to ignore them.')
            if filters: st.caption('Entry · '+summary(filters))

            if check:
                try:
                    row_preview(db,entry,shared,base)
                except ValueError as exc: st.warning(str(exc))
    st.button('Add Another Vendor or Product',key=tag+'add',on_click=insert,disabled=len(draft['entries'])>=50)

    return rows

def row_results(db,entry,shared):
    names,_=preview(db,{'targets':[dict(entry,filters={})]})
    single=preview(db,{'targets':[entry]})[0] if entry.get('filters') else names
    applied=preview(db,dict(shared,targets=[entry]))[0] if shared else single
    return names,single,applied

def show_results(frame,base,label):
    n=frame.CVE.nunique()
    st.caption(f'{n:,} distinct CVEs · {len(frame):,} product rows · showing up to 200 rows')
    drilldown.table(frame.head(200),hide_index=True,order='KEV Added ↓ · Published ↓ · CVE ↑')
    st.download_button('Download '+label,csv_export.export(frame),csv_export.download_name(label+'.csv'),'text/csv',key=base)

def row_preview(db,entry,shared,base):
    names,single,applied=row_results(db,entry,shared)
    unscored=names[names['CVSS Severity']=='Unscored']
    if names.empty:
        st.info('No affected product names match this vendor and product.')
        return
    if entry.get('filters') and single.empty:
        st.info(f'{names.CVE.nunique():,} CVEs match the names alone, including {unscored.CVE.nunique():,} without a CVSS score.')
    if shared and len(single)!=len(applied):
        st.info(f'Watchlist filters narrow this entry from {single.CVE.nunique():,} to {applied.CVE.nunique():,} distinct CVEs for My Briefing.')
    views=[('Entry Preview',single,'entry')]
    if shared: views.append(('Watchlist Matches',applied,'watchlist'))
    if entry.get('filters'): views.append(('All Name Matches',names,'names'))
    if len(unscored): views.append(('Unscored',unscored,'unscored'))
    tabs=st.tabs([f'{label} ({f.CVE.nunique():,})' for label,f,_ in views])
    for tab,(label,frame,key) in zip(tabs,views):
        with tab:
            if key=='entry': st.caption('Only this entry’s filters apply here.')
            if key=='watchlist': st.caption('Both entry and Watchlist filters apply here.')
            if key in ('unscored','names'): st.caption('This view uses vendor and product names only, ignoring all score and membership filters.')
            show_results(frame,base+'_'+key,label)
