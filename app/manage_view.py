import drilldown
from pathlib import Path
from datetime import datetime,timezone,timedelta,date
import os,shutil
import streamlit as st
import pandas as pd
import manager as m
import profile_guide as guide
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
        started=m.config().get('attempt')
        if started and not m.config().get('active'):
            elapsed=max(0,int((datetime.now(timezone.utc)-instant(started)).total_seconds()))
            st.caption(f'Elapsed time · {elapsed//60} min {elapsed%60:02d} sec')
        st.session_state.waiting=True
    elif st.session_state.pop('waiting',False):
        st.rerun()
    elif state:
        phase=state['phase']
        if phase=='running':
            st.warning('The last operation stopped early. Retry it when ready.')
        else:
            if phase=='error':
                import lifecycle
                if lifecycle.diagnostic(state)['problem']=='certificate':
                    st.warning('Certificate verification failed. Check the Windows clock and trusted certificates or contact your network administrator. Keep certificate checks enabled.')
                else: st.error('The operation did not finish. Check your connection and available space, then retry.')
                with st.expander('Technical Details'): st.text(state['message'])
            else:
                getattr(st,phase)(state['message']+' · '+state['time'][:16].replace('T',' ')+' UTC')

@st.fragment(run_every=15)
def refresh_panel():
    c=m.config()
    if st.session_state.get('active_release')!=c['active']:
        st.rerun()
    running=m.busy()
    state=m.read(m.STATUS,{})
    label=c['schedule']
    scheduled=m.next_check(c)
    now=datetime.now(timezone.utc)
    if scheduled:
        label+=' · '+('Due now' if scheduled<=now else 'Next '+scheduled.astimezone().strftime('%b %d, %H:%M'))
    st.button('Refresh Data',key='quick_refresh',on_click=m.launch,args=('refresh',),
              disabled=running,width='stretch',help='Check all configured sources using the saved data profile.')
    st.caption(label)
    if os.getenv('VULNWATCH_PREVIEW')=='1':
        st.caption('v1.0 preview · Separate test library')
    if running:
        st.caption(state.get('message','Checking data…') if state.get('phase')=='running' else 'Working…')
    elif state.get('phase') in ('error','warning','running'):
        st.caption('Check Data Sources & Methodology for details.')
    elif c['last']:
        st.caption('Checked '+m.instant(c['last']).astimezone().strftime('%b %d, %H:%M'))

def backup_label(path):
    try:
        version=m.read(path/'manifest.json')['format']
        kind={1:'Standard',2:'Standard',3:'Complete'}.get(version,'Unknown')
    except (OSError,ValueError,KeyError,TypeError):
        kind='Unreadable'
    return kind+' · '+path.name

def configure(first=False,section="Configuration"):
    c=m.config()
    import lifecycle
    if first: lifecycle.panel()
    if st.session_state.pop('profile_saved',False): st.success('Settings saved. Data changes apply on the next successful refresh.')
    if first:
        import onboarding
        if m.busy():
            st.title('Building your first briefing')
            st.caption('The first build can take 10 minutes or more. Leave VulnWatch open until your briefing appears.')
            progress()
            onboarding.sample()
            return
        st.caption('Shared library · '+str(m.BASE))
        onboarding.welcome(c)
        progress()
    else:
        progress()
        if section=='Health & History':
            import health_view
            return health_view.panel(c)
        if section=='Configuration':
            import startup
            st.subheader('Configuration')
            if os.name=='nt':
                left,right=st.columns(2)
                with left: startup.panel()
                with right: lifecycle.panel()
            else: startup.panel()
        if m.busy():
            st.caption('Settings are available when the current operation finishes.')
            return
        if section=='Storage & Cleanup':
            import library_view
            library_view.panel(c)
            return retention_panel(c)
        if section=='Backups':
            return backup_panel(c)
        st.subheader('Refresh and Data Profile')
        st.caption('Active profile · '+guide.active_profile(c)+' · Saved schedule · '+c['schedule'])
        if guide.pending_profile(c):
            st.info('Saved for the next successful refresh · '+guide.pending_profile(c))
        st.caption('Save your changes before switching sections.')
    if first: guide.compare_profiles(c)
    with (st.expander('Other Setup Options') if first else st.container()):
        profile_box,schedule_box=st.columns(2) if not first else (st,st)
        choice=profile_box.selectbox('Data Profile',m.PROFILES,index=m.PROFILES.index(c['profile']))
        profile_box.caption(' · '.join(guide.PROFILES[choice]))
        if not first and choice!=guide.active_profile(c):
            st.info('Save and Refresh builds '+choice+' while your current data stays available. Save Settings applies it on the next successful refresh.')
        end=m.today()-timedelta(days=1)
        begin=st.date_input('EPSS Start',min(end,date.fromisoformat(c['start'])),min_value=FIRST,max_value=end) if choice=='Custom' else date.fromisoformat(c['start'])
        schedule=schedule_box.selectbox('Refresh While Running',['Daily','Weekly','Manual'],index=['Daily','Weekly','Manual'].index(c['schedule']))
        schedule_box.caption('Daily checks run every 24 hours and weekly checks every 7 days. Missed checks run at startup.')
        with (st.expander('Advanced Settings') if first else st.container()):
            st.markdown('**Automatic Backups**')
            protection,backup_type=st.columns(2) if not first else (st,st)
            protect=protection.checkbox('Back up before switching snapshots',value=c['auto_backup'])
            automatic=backup_type.selectbox('Automatic Backup Type',['Standard','Complete'],index=int(c.get('backup_type')=='Complete'),disabled=not protect,
                                   help='Standard saves the dashboard and personal data. Complete also copies source archives before each change.')
            st.markdown('**Folders and NVD Coverage**')
            auto=st.checkbox('Automatically include the current NVD year',value=c['auto_year'],disabled=choice=='Compact',
                help='On each refresh, add the UTC calendar year and keep past years until you deselect them.')
            years=st.multiselect('NVD Enrichment Years',range(m.today().year,2001,-1),default=c['years'],disabled=choice=='Compact')
            planned=m.nvd_years(dict(c,profile=choice,years=years,auto_year=auto),m.today())
            st.caption('NVD on next refresh · '+(', '.join(map(str,planned)) or 'Off'))
            data_box,backup_box=st.columns(2) if not first else (st,st)
            data=data_box.text_input('Data Folder',c['data'])
            backups=backup_box.text_input('Backup Folder',c['backups'])
            st.caption('Changing the data folder directs the next build there and keeps the current copy in place.')
        pending=dict(c,profile=choice,start=begin.isoformat(),years=sorted(years),auto_year=auto,data=data,backups=backups,schedule=schedule,auto_backup=protect,backup_type=automatic)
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
                try: st.caption('Next automatic backup · '+automatic+' · about '+size(m.backup_size(c,automatic)))
                except (OSError,ValueError) as exc: st.warning(str(exc))
            refresh,save=st.columns(2)
            if refresh.button('Build My Dashboard' if first else 'Save and Refresh',type='primary'):
                m.save(pending)
                start('refresh')
                st.rerun()
            if save.button('Save Settings'):
                m.save(pending)
                st.session_state.profile_saved=True
                st.rerun()
        except (OSError,ValueError) as exc: st.error(str(exc))
    if first:
        onboarding.sample()
        backup_panel(c,True)
    else:
        with st.expander('Compare Data Profiles',expanded=bool(st.session_state.pop('compare_profiles',False))):
            guide.compare_profiles(c)

def backup_panel(c,first=False):
    if not first: st.subheader('Backup and Recovery')
    with (st.expander('Backup and Recovery') if first else st.container()):
        st.caption('Standard saves the current and comparison databases, Watchlists, saved views and local reports.')
        st.caption('Complete adds the original source files for those snapshots so you can rebuild without the old library.')
        if c['active'] and (Path(c['active'])/m.CURRENT).is_file():
            kind=st.radio('Back Up Now',['Standard','Complete'],horizontal=True)
            try:
                amount=m.backup_size(c,kind)
                st.caption('About '+size(amount)+' · '+c['backups'])
                st.button('Create '+kind+' Backup',on_click=start,args=('backup',kind))
            except (OSError,ValueError) as exc:
                st.warning('Backup unavailable · '+str(exc))
        st.caption('Use a separate drive for disk failure protection. Configure automatic backups under Configuration.')
        copies=m.backups(m.config())
        if not copies:
            st.info('No backups in the saved backup folder.')
        else:
            picked=st.selectbox('Backup',copies,format_func=backup_label)
            st.caption(size(sum(p.stat().st_size for p in picked.rglob('*') if p.is_file()))+' · '+str(picked))
            st.button('Verify Backup',on_click=start,args=('verify',picked.name))
            confirm=st.checkbox('Switch to a restored copy and pause automatic updates',key='confirm-'+picked.name)
            st.button('Restore as New Copy',disabled=not confirm,on_click=start,args=('restore',picked.name))
        st.caption('Previous snapshots and backups are retained. Check free space regularly.')

def retention_panel(c):
    import retention
    with st.container():
        st.subheader('Retention and Cleanup')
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

def setup(sidebar_footer=None):
    c=m.config()
    if c['active'] and not (Path(c['active'])/m.CURRENT).is_file():
        st.error('The selected data folder is unavailable. Reconnect the drive or restore a backup below.')
        configure(False,section='Backups')
        if sidebar_footer:
            sidebar_footer()
        st.stop()
    if not c['active']:
        configure(True)
        if sidebar_footer:
            sidebar_footer()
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
        frame['NVD']='https://nvd.nist.gov/vuln/detail/'+frame['CVE']
        st.caption(f'{len(rows):,} publications · Select a CVE to open CVE Explorer.')
        st.caption('This product uses data from the NVD API but is not endorsed or certified by the NVD.')
        drilldown.table(frame,column_config={'NVD':st.column_config.LinkColumn(display_text='NVD')},hide_index=True,width='stretch',order='Published UTC ↓')
