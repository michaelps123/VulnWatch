"""File sizes for the selected snapshot, independent of page filters."""
import json,os,sys
from pathlib import Path
from datetime import date
from sort_status import grid
import streamlit as st
from event_index import fingerprint
from workspace import root
from platform_io import disk_bytes

def size(n):
    for unit in ('B','KiB','MiB','GiB','TiB'):
        if n<1024 or unit=='TiB': return f'{n:,.2f} {unit}' if unit!='B' else f'{n} B'
        n/=1024

def span(days):
    if not days: return 'Unavailable'
    return min(days) if min(days)==max(days) else f'{min(days)} – {max(days)}'

def observations(days):
    days=set(days)
    if not days: return 'Unavailable'
    gap=(date.fromisoformat(max(days))-date.fromisoformat(min(days))).days+1-len(days)
    return f'{len(days):,} of {len(days)+gap:,} days'

def measure(paths,seen):
    total=missing=0
    for p in set(map(Path,paths)):
        try:
            if not p.is_file(): raise FileNotFoundError
            stat=p.stat()
        except OSError:
            missing+=1
            continue
        key=stat.st_dev,stat.st_ino
        if key not in seen:
            total+=stat.st_size
            seen.add(key)
    return total,missing

@st.cache_data(ttl=300,show_spinner=False)
def software(folder,prefix):
    base=Path(folder)
    files=[p for p in base.iterdir() if p.suffix in {'.py','.sh','.md'} or p.name in {'requirements.lock','requirements-full.txt','examples.json'}]
    seen=set()
    code=measure(files,seen)[0]
    env=measure((p for p in Path(prefix).rglob('*') if p.is_file() and not p.is_symlink()),seen)[0] if prefix else None
    allocated=sum(disk_bytes(p.stat()) for p in files)
    if prefix:
        allocated+=sum(disk_bytes(p.lstat()) for p in Path(prefix).rglob('*'))
    return code,env,allocated

@st.cache_data(max_entries=4,show_spinner=False)
def index_sources(path,stamp,snapshot):
    data=json.loads(path.read_text())
    if data['snapshot']!=snapshot: raise ValueError()
    return [v['source'] for v in data['feeds'].values()]+data['nvd']

def inventory(db,path,dates):
    current=Path(path).resolve()
    seen=set()
    groups=[]
    def add(label,paths):
        n,missing=measure(paths,seen)
        groups.append({'Category':label,'Size':size(n) if n or not missing else 'Unavailable','Missing Files':missing,'Bytes':n})
        return n,missing
    add('Search database',[current])
    if os.getenv('VULNWATCH_MANAGED')=='1':
        from manager import STATE
        if (STATE/'recent.json').is_file(): add('NVD recent publications',[STATE/'recent.json'])
    history=[os.getenv('VULNWATCH_BEFORE','../v0.11/runs/before.sqlite'),*os.getenv('VULNWATCH_HISTORY','../v0.11/runs/before.sqlite\n../v0.11/runs/mid.sqlite').splitlines()]
    add('Comparison databases',[p for p in history if p.strip()])
    event=current.with_name('events.json')
    extras=[]
    warning=None
    if event.is_file():
        add('KEV event index',[event])
        try:
            stat=event.stat()
            extras=index_sources(event,(stat.st_ino,stat.st_size,stat.st_mtime_ns),fingerprint(db))
        except (KeyError,ValueError,TypeError,OSError,AttributeError):
            warning='The event index is unreadable or belongs to a different snapshot.'
    else: warning='No supplemental KEV event index is available.'
    local=root()
    add('Preferences and saved reports',[p for p in local.rglob('*') if p.is_file()])
    from library_paths import resolve
    primary=[dict(kind=k,path=resolve(p,h),snapshot_date=d) for k,p,d,h in db.execute('select kind,path,snapshot_date,sha256 from sources')]
    rows=[]
    for label,kind,records in [('CVE','CVE',primary),('CISA KEV','KEV',primary),('EPSS','EPSS',primary),('NVD','NVD',primary),('EPSS · KEV analysis','EPSS',extras),('NVD · KEV analysis','NVD',extras)]:
        items=[r for r in records if r['kind']==kind]
        days=[r['snapshot_date'] for r in items]
        paths=[r['path'] for r in items]
        n,missing=add(label+' inputs',paths)
        coverage='Unavailable'
        if items:
            if kind=='CVE': coverage=span([d for d in dates if d])
            if kind=='KEV': coverage=span([d for d in db.execute('select min(added),max(added) from kev').fetchone() if d])
            if kind=='EPSS': coverage=observations(days)
            if kind=='NVD':
                import re
                years=sorted({m[1] for p in paths if (m:=re.search(r'-(\d{4})[.]json',Path(p).name))})
                coverage=', '.join(years) or 'Unknown feed years'
        rows.append({'Source':label,'Source Dates':span(days),'Coverage':coverage,'Input Files':len(set(paths)),
                     'Input Size':size(n) if n else 'Unavailable','Missing Files':missing})
    total=sum(g['Bytes'] for g in groups)
    partial=any(g['Missing Files'] for g in groups)
    code,env,allocated=software(str(Path(__file__).parent),sys.prefix if sys.prefix!=sys.base_prefix else None)
    return groups,rows,total,partial,code,env,allocated,warning

def summary(info):
    groups,rows,total,partial,code,env,allocated,warning=info
    lines=[]
    for label,row in zip(('CVE Publications','KEV Additions','EPSS Scores'),rows):
        dates=row['Source Dates'] if label=='EPSS Scores' else row['Coverage']
        amount=row['Input Size']
        if row['Missing Files'] and amount!='Unavailable': amount+=' found'
        if lines: lines.append('')
        lines.extend([f"**{label}** · {amount}",dates])
        if label=='EPSS Scores' and dates!='Unavailable':
            lines.append(row['Coverage']+' sampled')
    lines.append('')
    lines.append("Database · " +groups[0]['Size'])
    if env is not None:
        lines.append("App only · "+size(allocated))
        lines.append("**App + active data · "+("at least " if partial else "")+size(total+allocated)+"**")
    else:
        lines.append("App · shared runtime")
        lines.append("Located data · "+size(total))
    return "  \n".join(lines).replace("  \n  \n","\n\n")

def sidebar(db,path):
    dates=db.execute('select (select min(published) from cves),(select max(published) from cves)').fetchone()
    info=inventory(db,path,dates)
    for section in summary(info).split('\n\n'):
        st.sidebar.caption(section)
    return info

def details(db,path,info):
    groups,rows,total,partial,code,env,allocated,warning=info
    st.subheader('Active Data and Coverage')
    st.caption('These dates describe the full dataset, regardless of page filters.')
    a,b,c=st.columns(3)
    a.metric('Located Data' if partial else 'Active Data',size(total))
    b.metric('Source Files',size(sum(g['Bytes'] for g in groups if g['Category'].endswith(' inputs'))))
    c.metric('App Without Data',size(allocated) if env is not None else 'Shared runtime')
    st.caption('Active data includes the active and comparison databases, local settings, saved reports, event index and referenced inputs, excluding backups, older unselected snapshots and unused downloads.')
    inputs=sum(g['Bytes'] for g in groups if g['Category'].endswith(' inputs'))
    primary=groups[0]['Bytes']
    history=next(g['Bytes'] for g in groups if g['Category']=='Comparison databases')
    breakdown=[('Search database',primary),('Comparison databases',history),('Source files, including supplemental feeds',inputs),('Event index, NVD news and settings',total-primary-inputs-history)]
    st.markdown('**What makes up the total?**')
    grid(st.dataframe,[{'Data':label,'Size':size(value),'Share':100*value/max(total,1)} for label,value in breakdown],
                 column_config={'Share':st.column_config.ProgressColumn(min_value=0,max_value=100,format='%.1f%%')},hide_index=True,width='stretch')
    st.caption('To minimize the next build, select Compact under Data Profile and Locations. Prior copies remain on disk until reviewed.')
    if partial: st.warning('Some files could not be found, so totals include only located files.')
    if warning: st.info(warning)
    grid(st.dataframe,rows,hide_index=True,width='stretch')
    totals={k:sum(g['Bytes'] for g in groups if g['Category'].startswith(k+' ') and g['Category'].endswith(' inputs')) for k in ('CVE','CISA KEV','EPSS','NVD')}
    st.caption('Located inputs including KEV analysis  ·  '+'  ·  '.join(f'{k} {size(n)}' for k,n in totals.items()))
    st.caption('Source dates show snapshots or observations, while coverage shows CVE publications, KEV additions, EPSS sampling gaps or NVD feed years.')
    st.caption('KEV analysis files support historical comparisons only, and the shared database is counted separately from inputs.')
    with st.expander('Storage Breakdown'):
        grid(st.dataframe,[g for g in groups if g['Bytes'] or g['Missing Files']],hide_index=True,width='stretch')
        st.caption(f"Application files · {size(code)}   |   Python environment · {size(env) if env is not None else 'Shared'}")
        st.caption('App Without Data estimates disk space using file sizes on Windows and allocated blocks on Linux including the virtual environment, while file breakdowns show file lengths and exclude system Python.')
