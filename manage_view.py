from pathlib import Path
from datetime import datetime,timezone,timedelta,date
import os,shutil
import streamlit as st
import pandas as pd
import manager as m
from feeds24 import FIRST,window,instant
from storage_view import size

def start(action,name=''):
    m.launch(action,name)
    st.session_state.waiting=True

@st.fragment(run_every=4)
def progress():
    state=m.read(m.STATUS,{})
    if m.busy():
        st.info(state.get('message','Preparing data…'))
        st.session_state.waiting=True
    elif st.session_state.pop('waiting',False):
        st.rerun()
    elif state:
        phase=state['phase']
        if phase=='running':
            st.warning('The last operation stopped early. Retry it when ready.')
        else:
            if phase=='error':
                st.error('The operation did not finish. Check your connection and available space, then retry.')
                with st.expander('Technical Details'): st.text(state['message'])
            else:
                getattr(st,phase)(state['message']+' · '+state['time'][:16].replace('T',' ')+' UTC')

def configure(first=False):
    c=m.config()
    if first:
        import onboarding
        if m.busy():
            st.title('Building your first briefing')
            st.caption('Leave this window open. Your briefing will appear automatically when the data is ready.')
            progress()
            onboarding.sample()
            return
        onboarding.welcome(c)
        progress()
    else:
        st.subheader('Manage Data')
        st.caption('Choose a profile, refresh your data or recover a saved copy.')
        progress()
        if m.busy():
            st.caption('You can keep using the current snapshot while the new one is checked.')
            return
    if c['active']:
        applied=c.get('applied')
        st.caption('Current data · '+(applied['profile'] if applied else 'Imported or restored snapshot')+'   |   Refresh · '+c['schedule'])
        if c['last']: st.caption('Last successful check · '+c['last'][:16].replace('T',' ')+' UTC')
        if not applied or applied.get('profile')!=c['profile']:
            st.caption('Next refresh · '+c['profile']+' profile')
        if c['schedule']!='Manual':
            st.caption('Each changed snapshot is retained, so free disk space will decrease over time.')
    with st.expander('Other Setup Options' if first else 'Data Profile and Locations'):
        choice=st.selectbox('Data Profile',m.PROFILES,index=m.PROFILES.index(c['profile']))
        st.caption(dict(Compact='All published CVEs, current KEV and one EPSS day. No NVD enrichment, comparison databases or supplemental history.',Standard='Daily EPSS for 90 days plus earlier month ends.',Essential='Only the latest complete EPSS day, with limited trend analysis.',Research='Every EPSS day since April 14, 2021, with a large initial download.',Custom='Daily EPSS from your chosen date through yesterday.')[choice])
        st.caption('Every profile keeps all published CVEs and the complete current CISA KEV catalog.')
        end=m.today()-timedelta(days=1)
        begin=st.date_input('EPSS Start',min(end,date.fromisoformat(c['start'])),min_value=FIRST,max_value=end) if choice=='Custom' else date.fromisoformat(c['start'])
        schedule=st.selectbox('Refresh While Running',['Daily','Weekly','Manual'],index=['Daily','Weekly','Manual'].index(c['schedule']))
        with st.expander('Advanced Settings'):
            years=st.multiselect('NVD Enrichment Years',range(m.today().year,2001,-1),default=c['years'],disabled=choice=='Compact')
            data=st.text_input('Data Folder',c['data'])
            backups=st.text_input('Backup Folder',c['backups'])
            protect=st.checkbox('Back up before switching snapshots',value=c['auto_backup'])
            st.caption('Changing the data folder directs the next build there and keeps the current copy in place.')
        pending=dict(c,profile=choice,start=begin.isoformat(),years=sorted(years),data=data,backups=backups,schedule=schedule,auto_backup=protect)
        count,raw,dbsize=m.required(pending)
        x,y,z=st.columns(3)
        x.metric('EPSS Days',f'{count:,}')
        y.metric('Est. Download',size(raw))
        z.metric('Est. New Data',size(raw+dbsize))
        st.caption('Estimates use recent feed sizes and exclude existing snapshots, backups and temporary space.')
        if choice=='Research': st.warning('Thousands of daily files can take hours to download and process. Cached downloads can be reused if the build stops.')
        if choice in ('Essential','Compact'): st.info('A single EPSS day cannot show threshold crossings or persistent increases.')
        try:
            folders=m.folders(pending)
            for label,p in zip(['Data','Backup'],folders):
                parent=next(f for f in (p,*p.parents) if f.exists())
                st.caption(f'{label} volume · {size(shutil.disk_usage(parent).free)} free')
            if c['active'] and protect:
                reserved=sum(p.stat().st_size for p in (Path(c['active'])/'runs').glob('*') if p.is_file())
                st.caption('Next backup · about '+size(reserved))
            if st.button('Build My Dashboard' if first else 'Save and Refresh',type='primary'):
                m.save(pending)
                start('refresh')
                st.rerun()
            if st.button('Save Settings'):
                m.save(pending)
                st.success('Saved. Data changes apply on the next refresh.')
        except (OSError,ValueError) as exc: st.error(str(exc))
    if c['active']:
        a,b=st.columns(2)
        a.button('Refresh Now',on_click=start,args=('refresh',),help='Uses saved settings.')
        b.button('Back Up Now',on_click=start,args=('backup',))
        retention_panel(c)
    if first: onboarding.sample()
    with st.expander('Backup and Recovery'):
        st.caption('Verified backups include databases, Watchlists, saved views and reports. Raw feeds are separate.')
        copies=m.backups(m.config())
        if not copies:
            st.info('No backups in the saved backup folder.')
        else:
            picked=st.selectbox('Backup',copies,format_func=lambda p:p.name)
            st.caption(size(sum(p.stat().st_size for p in picked.rglob('*') if p.is_file()))+' · '+str(picked))
            st.button('Verify Backup',on_click=start,args=('verify',picked.name))
            confirm=st.checkbox('Switch to a restored copy and pause automatic updates',key='confirm-'+picked.name)
            st.button('Restore as New Copy',disabled=not confirm,on_click=start,args=('restore',picked.name))
        st.caption('Previous snapshots and backups are retained. Check free space regularly.')

def retention_panel(c):
    import retention
    with st.expander('Retention and Cleanup'):
        st.caption('Keep the newest copies below. Saving these limits never deletes files.')
        a,b,d=st.columns(3)
        compare=a.number_input('Comparison Databases',0,2,c['comparisons'],help='Applies on refresh. Zero disables snapshot comparisons.')
        old=b.number_input('Older Snapshots',0,1000,c['keep_snapshots'])
        backups=d.number_input('Backups',1,1000,c['keep_backups'])
        st.caption('Compact always keeps zero comparisons. Other profiles use the comparison limit on their next refresh.')
        draft=dict(c,comparisons=compare,keep_snapshots=old,keep_backups=backups)
        if st.button('Save Retention'):
            try:
                m.save(draft)
                st.session_state.pop('cleanup_review',None)
                st.rerun()
            except (ValueError,OSError) as exc: st.error(str(exc))
        st.caption('Only unchanged folders created here are eligible. Imported data, active snapshots, restored copies, settings, raw feeds and other versions are protected.')
        if draft!=c:
            st.info('Save the limits to preview cleanup.')
            return
        if st.button('Preview Cleanup'):
            try:
                paths,_,token=retention.preview(c)
                st.session_state.cleanup_review=(token,[str(p) for p in paths],retention.allocated(paths))
            except (ValueError,OSError) as exc: st.error(str(exc))
        review=st.session_state.get('cleanup_review')
        if review:
            token,paths,amount=review
            if not paths:
                st.info('No eligible copies exceed your limits.')
                return
            st.write(f'{len(paths)} folders · Estimated space freed {size(amount)}')
            st.caption('Files shared with retained snapshots are excluded from the estimate.')
            st.code('\n'.join(paths),language=None)
            confirmed=st.checkbox('Permanently remove these folders',key='confirm-'+token)
            if st.button('Remove Reviewed Folders',disabled=not confirmed):
                st.session_state.pop('cleanup_review',None)
                start('cleanup',token)
                st.rerun()

def setup():
    c=m.config()
    if c['active'] and not (Path(c['active'])/m.CURRENT).is_file():
        st.error('The selected data folder is unavailable. Reconnect the drive or restore a backup below.')
        configure(False)
        st.stop()
    if not c['active']:
        configure(True)
        st.stop()
    root=Path(c['active'])
    if st.session_state.get('active_release')!=str(root):
        for k in ('snapshot_file','dates_range','period','watch_draft','explore_id'):
            st.session_state.pop(k,None)
        st.session_state.active_release=str(root)
    history=[str(root/f) for f in m.HISTORY if (root/f).exists()]
    os.environ.update(VULNWATCH_DB=str(root/m.CURRENT),VULNWATCH_HOME=str(m.settings_dir(root)),
                      VULNWATCH_BEFORE=history[0] if history else '',VULNWATCH_HISTORY='\n'.join(history))

def awareness():
    with st.expander('Recently Published by NVD'):
        st.caption('See publications outside your Watchlists, using NVD publication time in UTC.')
        hours=st.radio('Publication Window',[24,48],format_func=lambda h:f'{h} hours',horizontal=True)
        st.button('Update NVD Feed',on_click=start,args=('headlines',),disabled=m.busy())
        progress()
        data=m.read(m.STATE/'recent.json')
        if not data:
            st.info('Update the feed to see recent publications.')
            return
        now=datetime.now(timezone.utc)
        stamp=instant(data['asof'])
        st.caption(f"Source · [NVD recent feed]({data['url']}) dated {stamp:%Y-%m-%d %H:%M} UTC · retrieved {instant(data['retrieved']):%Y-%m-%d %H:%M} UTC")
        if now-stamp>timedelta(hours=3): st.warning('The feed is over three hours old. Recent publications may be missing.')
        rows=window(data,hours,now)
        if not rows:
            st.info('No publications in this window in the downloaded feed.')
            return
        frame=pd.DataFrame(rows,columns=['Published UTC','CVE','Description'])
        frame['Published UTC']=frame['Published UTC'].str[:16].str.replace('T',' ')
        frame['CVE']='https://nvd.nist.gov/vuln/detail/'+frame['CVE']
        st.caption(f'{len(rows):,} publications · Select a CVE to open NVD.')
        st.caption('This product uses data from the NVD API but is not endorsed or certified by the NVD.')
        st.dataframe(frame,column_config={'CVE':st.column_config.LinkColumn(display_text=r'.*/(CVE-.*)')},hide_index=True,width='stretch')
