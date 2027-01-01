"""Single-writer, side-by-side local updates. No changes to earlier releases."""
import json,os,sys,shutil,sqlite3,tempfile,subprocess,time,uuid
from pathlib import Path
from contextlib import contextmanager,closing
from datetime import datetime,timezone,timedelta,date
from platform_io import exclusive,share_settings,settings_dir
import maintain as m
import operations
from maintain import CURRENT,HISTORY
from feeds24 import nvd_years,today,days,prepare,recent,instant,utcnow,PROFILES
from refresh import freeze,replay

HERE=Path(__file__).resolve().parent
from library_paths import location, check_format, FORMAT
BASE=location()
STATE=BASE/'state'
CONFIG=STATE/'settings.json'
STATUS=STATE/'status.json'
def defaults():
    return dict(profile='Rolling 30',start=today().replace(month=1,day=1).isoformat(),years=[],auto_year=True,
                data=str(BASE/'data'),backups=str(BASE/'backups'),schedule='Daily',active='',last='',attempt='',auto_backup=True,backup_type='Standard',keep_snapshots=1,keep_backups=2,comparisons=2)

def read(p,default=None):
    return json.loads(p.read_text()) if p.is_file() else default

def config():
    if STATE==BASE/'state': check_format(BASE)
    saved=read(CONFIG,{})
    c={**defaults(),**saved}
    if 'auto_year' not in saved and 'years' in saved:
        # Infer the previous current-year default at the last successful check.
        reference=instant(saved['last']).year if saved.get('last') else today().year
        original_default=(saved.get('profile')!='Custom' and
                          saved.get('start','').endswith('-01-01') and
                          saved['years']==[date.fromisoformat(saved['start']).year])
        c['auto_year']=reference in saved['years'] or original_default
    return c

def atomic(p,data):
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with tempfile.NamedTemporaryFile('w',dir=p.parent,delete=False) as f:
        json.dump(data,f,indent=2)
        f.flush(); os.fsync(f.fileno())
    os.replace(f.name,p)

@contextmanager
def lock():
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with exclusive(STATE/'operation.lock'):
        if STATE==BASE/'state':
            check_format(BASE)
            if not (BASE/'library.json').exists():
                atomic(BASE/'library.json',dict(format=FORMAT,created=utcnow()))
        yield

def busy():
    try:
        with lock(): return False
    except BlockingIOError: return True

def required(c):
    day=today()
    count=len(days(c['profile'],day-timedelta(days=1),date.fromisoformat(c['start'])))
    mib=1024**2
    years=len(nvd_years(c,day))
    return count,(800+45*years+3*count)*mib,(1250+80*years+55*count)*mib

def folders(c):
    paths=[]
    for k in ('data','backups'):
        p=Path(c[k]).expanduser()
        if not p.is_absolute(): raise ValueError('Choose an absolute folder path.')
        p=p.resolve()
        if p.parent==p or p==HERE or p.is_relative_to(STATE) or (c['active'] and p.is_relative_to(Path(c['active']))):
            raise ValueError('Choose a separate folder outside the active snapshot.')
        paths.append(p)
    if any(a.is_relative_to(b) for a,b in [paths,paths[::-1]]): raise ValueError('Use separate data and backup folders.')
    return paths

def save(c):
    with lock():
        if config()['active']!=c['active'] or config()['last']!=c['last']: raise ValueError('The snapshot changed. Reload before saving.')
        required(c)
        for k,p in zip(('data','backups'),folders(c)):
            p.mkdir(parents=True,exist_ok=True,mode=0o700)
            with tempfile.TemporaryFile(dir=p): pass
            c[k]=str(p)
        atomic(CONFIG,c)

def next_check(c):
    if not c['active'] or c['schedule'] not in ('Daily','Weekly'): return None
    interval=timedelta(days=1 if c['schedule']=='Daily' else 7)
    limits=[datetime.min.replace(tzinfo=timezone.utc)]
    if c['last']: limits.append(instant(c['last'])+interval)
    if c['attempt']: limits.append(instant(c['attempt'])+timedelta(hours=3))
    return max(limits)

def due(c,now):
    scheduled=next_check(c)
    return scheduled is not None and now>=scheduled

def note(message,phase='running'):
    atomic(STATUS,dict(message=message,phase=phase,time=utcnow()))

def tag():
    return datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-')+uuid.uuid4().hex[:6]

def backups(c):
    return sorted([p for p in Path(c['backups']).glob('backup-*') if not p.is_symlink() and (p/'manifest.json').is_file()],reverse=True)

def backup_size(c,kind):
    root=Path(c['active'])
    local=settings_dir(root)
    paths={n:root/n for n in (CURRENT,*HISTORY,m.EVENT) if (root/n).is_file()}
    if (local/'preferences.sqlite').exists():paths[m.PREF]=local/'preferences.sqlite'
    for f in (local/'summaries').glob('*.zip'): paths[str(f)]=f
    if kind=='Complete':paths.update(m.backup_sources.inputs(paths))
    return sum(p.stat().st_size for p in paths.values())

def backup(c,kind=None):
    kind=kind or c.get('backup_type','Standard')
    if kind not in ('Standard','Complete'):raise ValueError('Unknown backup type')
    note('Copying and verifying the dashboard, settings and history')
    dest=Path(c['backups'])/('backup-'+tag())
    with operations.backup_receipt(dest,kind):
        m.snapshot(Path(c['active']),dest,complete=kind=='Complete')
    import retention
    retention.register(dest)
    return dest

def headlines():
    note('Updating recent NVD publications')
    with tempfile.TemporaryDirectory() as d:
        data=recent(Path(d))
        atomic(STATE/'recent.json',data)

def baseline(old,rows):
    if not old: return []
    cutoff=rows[0]['snapshot_date']
    candidates={}
    for file in [*m.HISTORY,m.CURRENT]:
        p=old/file
        if p.exists():
            stamp=freeze(p)[0]['snapshot_date']
            if stamp<cutoff: candidates[stamp]=p
    return [candidates[d] for d in sorted(candidates)[-2:]]

def same_inputs(left,right):
    # Ignore a different local path or retrieval time, never a changed date or payload.
    def identities(rows):
        return sorted((r['kind'],r['snapshot_date'],r.get('sha256','')) for r in rows)
    return all(r.get('sha256') for r in left+right) and identities(left)==identities(right)

def refresh(c):
    old=Path(c['active']) if c['active'] else None
    data,store=folders(c)
    n,raw,dbsize=required(c)
    reserve=0
    if old and c['auto_backup']:
        if not store.is_dir():
            raise ValueError('Backup folder unavailable. Reconnect the drive or save a backup folder in Advanced Settings.')
        reserve=backup_size(c,c.get('backup_type','Standard'))
        if shutil.disk_usage(store).free<reserve: raise OSError('Not enough backup space')
    if data.stat().st_dev!=store.stat().st_dev: reserve=0
    if shutil.disk_usage(data).free<raw+dbsize+reserve+2**30: raise OSError('Not enough storage for this profile and safe staging')
    rows=prepare(data/'feeds',c,note)
    actual=sorted({int(Path(row['path']).name.removeprefix('nvdcve-2.0-').removesuffix('.json.gz'))
                   for row in rows if row['kind']=='NVD'})
    c['applied']=dict(profile=c['profile'],years=actual,start=c['start'])
    if old:
        previous=freeze(old/m.CURRENT)
        for kind in ('CVE','KEV','EPSS'):
            if max(r['snapshot_date'] for r in rows if r['kind']==kind)<max((r['snapshot_date'] for r in previous if r['kind']==kind),default=''):
                raise ValueError('Older '+kind+' feed refused')
        requested=0 if c['profile']=='Compact' else c['comparisons']
        history_count=sum((old/h).exists() for h in m.HISTORY)
        if same_inputs(rows,previous) and history_count<=requested and not (c['profile']=='Compact' and (old/m.EVENT).exists()) and old.parent==data:
            return 'Already up to date'
    target=data/('snapshot-'+tag())
    with tempfile.TemporaryDirectory(dir=data) as tmp:
        stage=Path(tmp)/'next'
        stage.mkdir()
        plan=stage/'inputs.json'
        atomic(plan,rows)
        note('Building and checking the search database')
        import incremental
        reused=0
        if old and incremental.compatible(previous,rows) and incremental.supported(old/m.CURRENT):
            reused=incremental.update(old/m.CURRENT,stage/m.CURRENT,rows,note)
            atomic(plan,freeze(stage/m.CURRENT))
        else:
            replay(plan,stage/m.CURRENT,progress=note)
            (stage/'runs/latest.sqlite.lock').unlink()
        count=0 if c['profile']=='Compact' else c['comparisons']
        history=baseline(old,rows)[-count:] if count else []
        for src,name in zip(history,m.HISTORY):
            try: os.link(src,stage/name)
            except OSError: shutil.copyfile(src,stage/name)
        if old and c['profile']!='Compact' and (old/m.EVENT).exists():
            from event_index import build
            note('Rebuilding KEV history')
            cache=data/'event-cache'
            index=read(old/m.EVENT)
            for r in [v['source'] for v in index['feeds'].values()]+index['nvd']:
                from library_paths import resolve
                src=Path(resolve(r['path'],r['sha256']))
                out=cache/('daily' if r['kind']=='EPSS' else 'nvd')/src.name
                out.parent.mkdir(parents=True,exist_ok=True)
                if not out.exists() and src.is_file(): shutil.copyfile(src,out)
                if out.is_file() and m.sha(out)==r['sha256']:
                    atomic(out.with_name(out.name+'.receipt.json'),dict(r,path=str(out)))
                elif r['kind']=='EPSS': raise ValueError('Missing supplemental history: '+src.name)
            build(stage/m.CURRENT,cache,stage/m.EVENT)
        if old and c['auto_backup']: backup(c)
        if old and settings_dir(old).resolve().parent.parent==data:
            share_settings(stage,old)
        else:
            (stage/'local').mkdir()
            if old:
                with closing(m.db(settings_dir(old)/'preferences.sqlite')) as src,closing(sqlite3.connect(stage/m.PREF)) as dst: src.backup(dst)
                if (settings_dir(old)/'summaries').exists(): shutil.copytree(settings_dir(old)/'summaries',stage/'local/summaries')
            else:
                with closing(sqlite3.connect(stage/m.PREF)) as db:
                    db.execute('CREATE TABLE settings(kind TEXT,name TEXT COLLATE NOCASE,body TEXT,updated TEXT,PRIMARY KEY(kind,name))')
        stage.rename(target)
    import retention
    retention.register(target)
    c['active']=str(target)
    return f"Updated {c['profile']} · {n} EPSS {'date' if n==1 else 'dates'} · {reused} reused"

def execute(action,name=''):
    with lock():
        c=config()
        if action=='automatic' and not due(c,datetime.now(timezone.utc)):return
        with operations.record(action,name,c) as receipt:
            _execute(action,name,c,receipt)

def _execute(action,name,c,receipt):
    try:
        note('Starting '+action)
        if action in ('refresh','automatic'):
            c['attempt']=utcnow(); atomic(CONFIG,c)
            message=refresh(c)
            c['last']=utcnow()
            applied=c.get('applied') or {}
            if c['profile']!='Compact' and c.get('auto_year'):
                # Keep successfully acquired years selected across future rollovers.
                c['years']=sorted(set(c['years'])|set(applied.get('years',[])))
                if today().year not in c['years']:
                    message+=f' · NVD {today().year} unavailable. Retrying on the next refresh.'
                    receipt['result']='Warning'
            atomic(CONFIG,c)
            receipt.update(snapshot=Path(c['active']).name,detail=message,
                           changed=Path(c['active']).name!=receipt['previous'])
            operations.checkpoint()
            try: headlines()
            except Exception as exc:
                message+=' · Only the Recent NVD headlines failed. Retry Update NVD Feed in My Briefing. '+str(exc)
                receipt.update(result='Warning',detail=message)
                note(message,'warning'); return
        elif action=='verify-library':
            from library_paths import verify_evidence
            message=f'Verified {verify_evidence(c)} source files for the active and comparison databases.'
        elif action=='cleanup':
            import retention
            message=f'Removed {retention.remove(c,name)} reviewed folders'
        elif action=='headlines':
            headlines(); message='Recent NVD feed updated'
        elif action=='backup':
            message='Verified '+backup(c,name).name
        elif action in ('restore','verify'):
            path=Path(c['backups'])/name
            if path not in backups(c): raise ValueError('Select an existing backup')
            if action=='verify':
                m.check(path); message='Integrity checks passed for '+name
            else:
                dest=Path(c['data'])/('restored-'+tag())
                m.snapshot(path,dest,restore=True)
                c.update(active=str(dest),last='',attempt=utcnow(),schedule='Manual',applied=None)
                atomic(CONFIG,c)
                message='Restored a separate copy. Automatic refresh paused.'
        else: raise ValueError('Unknown operation')
        receipt['detail']=message
        if action in ('verify','restore'):
            receipt.update(backup_result='Verified',backup_finished=utcnow(),
                           kind='Complete' if read(path/'manifest.json')['format']==3 else 'Standard')
        note(message,'warning' if receipt.get('result')=='Warning' else 'success')
    except Exception as exc:
        note(f'{action.capitalize()} failed · {exc}','error')
        raise

def launch(action,name=''):
    if busy(): return
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (STATE/'operations.log').open('a') as log:
        worker=subprocess.Popen([sys.executable,'-B','-X','utf8','-u',str(HERE/'manager.py'),action,name],cwd=HERE,stdout=log,stderr=log,**(dict(creationflags=subprocess.CREATE_NO_WINDOW) if os.name=="nt" else dict(start_new_session=True)))

    # Let the UI distinguish a starting job from an already completed job.
    for _ in range(60):
        if busy() or worker.poll() is not None: break
        time.sleep(.05)

if __name__=='__main__':
    os.umask(0o077)
    execute(*sys.argv[1:])
