"""Read local activity without changing the schedule or validating large files on page load."""
from datetime import datetime,timezone,timedelta
from pathlib import Path
import shutil,os
import streamlit as st
import pandas as pd
import manager as m
import operations
from sort_status import grid
from storage_view import size

def local(value):
    if value and m.instant(value).year==1:return 'Due now'
    return m.instant(value).astimezone().strftime('%Y-%m-%d %H:%M:%S %Z') if value else '—'

def describe(row,busy):
    status=row['result']
    if status=='Running' and not busy:status='Interrupted'
    backup=row.get('backup_result')
    if backup=='Running' and status!='Running':backup='Interrupted'
    if not backup and row.get('changed') is False:backup='No change'
    if not backup and row.get('changed') and not row['previous']:backup='First build'
    if not backup and row.get('changed') and not row.get('protection'):backup='Disabled'
    return dict(Started=local(row['started']),Trigger=row['trigger'],
                Activity={'automatic':'Refresh','refresh':'Refresh','verify':'Verify backup',
                'verify-library':'Verify sources','headlines':'NVD headlines'}.get(row['action'],row['action'].title()),
                Result=status,Backup=backup or '—',Type=row.get('kind','—'),
                Finished=local(row.get('finished')),Scheduled=local(row.get('due')),
                Size=size(row['size']) if row.get('size') else '—',
                **{'Backup folder':row.get('backup','—'),'Backup started':local(row.get('backup_started')),
                   'Backup finished':local(row.get('backup_finished')),'Profile':row['profile'],
                   'Snapshot':row.get('snapshot','—'),'Details':row.get('detail','')})

def checks(c,rows,busy):
    issues=[]
    free={}
    due=m.next_check(c)
    if not busy and due and due+timedelta(minutes=5)<datetime.now(timezone.utc):
        issues.append('Refresh overdue. Check that the launcher is running.')
    for actions,label in [(('automatic','refresh'),'refresh'),(('backup','verify','restore'),'backup or recovery')]:
        r=next((x for x in rows if x['action'] in actions),None)
        if r and describe(r,busy)['Result'] in ('Warning','Failed','Interrupted'):
            issues.append('Check the latest '+label+' in Activity History.')
    if not c['auto_backup']:issues.append('Automatic backups are off.')
    if not (Path(c['active'])/m.CURRENT).is_file():issues.append('Active database unavailable.')
    for key in ('data','backups'):
        p=Path(c[key])
        if not p.is_dir() or not os.access(p,os.W_OK):
            issues.append(key.title()+' folder unavailable or read-only.')
        else:free[key]=shutil.disk_usage(p).free
    if len(free)==2:
        _,raw,db=m.required(c)
        reserve=m.backup_size(c,c['backup_type']) if c['auto_backup'] else 0
        shared=Path(c['data']).stat().st_dev==Path(c['backups']).stat().st_dev
        if free['backups']<reserve or free['data']<raw+db+2**30+(reserve if shared else 0):
            issues.append('Free space may be insufficient for the next refresh and backup.')
    return issues,free

def panel(c):
    st.subheader('Operational Health')
    busy=m.busy()
    try:
        rows=operations.history()
        issues,free=checks(c,rows,busy)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        st.warning('Some health checks are unavailable. '+str(exc))
        rows=[];issues=['Check library paths and activity history.'];free={}
    last=next((r for r in rows if r.get('backup_result')=='Verified' and
               r.get('action')!='restore' and (Path(c['backups'])/r['backup']/'manifest.json').is_file()),None)
    if c['auto_backup'] and not m.backups(c):issues.append('No backup in the selected folder. Open Backups to create one.')
    if issues:st.warning(' '.join(issues))
    else:st.caption('Operation in progress' if busy else 'No issues detected in recent activity or storage checks.')
    due=m.next_check(c)
    a,b=st.columns(2)
    a.write('**Last successful refresh**  \n'+local(c['last']))
    a.write('**Next check**  \n'+(local(due.isoformat()) if due else 'Manual'))
    b.write('**Last verified backup**  \n'+(local(last['backup_finished']) if last else 'No verified backup in this folder'))
    b.write('**Free space**  \n'+(' · '.join(k.title()+' '+size(v) for k,v in free.items()) or 'Unavailable'))
    try:
        sources=m.freeze(Path(c['active'])/m.CURRENT)
        dates={kind:max((r['snapshot_date'] for r in sources if r['kind']==kind),default='Unavailable')
               for kind in ('CVE','NVD','KEV','EPSS')}
        st.caption('Latest source dates · '+' · '.join(k+' '+d for k,d in dates.items()))
    except (OSError,ValueError,m.sqlite3.Error):
        st.warning('Source dates could not be read. Check the current database.')
    with st.container():
        st.subheader('Activity History')
        st.caption('The last 500 operations on this library show local times. Unchanged data skips backup. Earlier releases did not record triggers.')
        if not rows:st.info('Your first operation will appear here.')
        else:
            mode=st.radio('Show activity',['All','Refreshes','Backups & Recovery','Needs Attention'],horizontal=True)
            view=[describe(r,busy) for r in rows if mode=='All' or
                  mode=='Refreshes' and r['action'] in ('automatic','refresh') or
                  mode=='Backups & Recovery' and r.get('backup') or
                  mode=='Needs Attention' and describe(r,busy)['Result'] in ('Warning','Failed','Interrupted')]
            if view:
                grid(st.dataframe,pd.DataFrame(view),hide_index=True,width='stretch',order='Started ↓')
                st.caption('Most recent matching operation')
                st.text(view[0]['Details'] or view[0]['Result'])
            else:st.caption('No matching operations.')
