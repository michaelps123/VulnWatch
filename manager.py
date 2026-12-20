"""Single-writer, side-by-side local updates. No changes to earlier releases."""
import json,os,sys,shutil,sqlite3,tempfile,subprocess,time,uuid
from pathlib import Path
from contextlib import contextmanager,closing
from datetime import datetime,timezone,timedelta,date
from platform_io import exclusive,share_settings,settings_dir
import maintain as m
from maintain import CURRENT,HISTORY
from feeds24 import today,days,prepare,recent,instant,utcnow,PROFILES
from refresh import freeze,replay

HERE=Path(__file__).resolve().parent
BASE=Path(os.environ['LOCALAPPDATA'])/'VulnWatchTrends'/'Beta2' if os.name=='nt' else HERE
STATE=Path(os.getenv('VULNWATCH_STATE',BASE/'state')).resolve()
CONFIG=STATE/'settings.json'
STATUS=STATE/'status.json'
def defaults():
    return dict(profile='Essential',start=today().replace(month=1,day=1).isoformat(),years=[today().year],
                data=str(BASE/'data'),backups=str(BASE/'backups'),schedule='Manual',active='',last='',attempt='',auto_backup=True,keep_snapshots=1,keep_backups=2,comparisons=2)

def read(p,default=None):
    return json.loads(p.read_text()) if p.is_file() else default

def config():
    return {**defaults(),**read(CONFIG,{})}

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
        yield

def busy():
    try:
        with lock(): return False
    except BlockingIOError: return True

def required(c):
    count=len(days(c['profile'],today()-timedelta(days=1),date.fromisoformat(c['start'])))
    mib=1024**2
    years=0 if c['profile']=='Compact' else len(c['years'])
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

def due(c,now):
    if not c['active'] or c['schedule']=='Manual': return False
    interval=timedelta(days=1 if c['schedule']=='Daily' else 7)
    return (not c['last'] or now-instant(c['last'])>=interval) and (not c['attempt'] or now-instant(c['attempt'])>=timedelta(hours=3))

def note(message,phase='running'):
    atomic(STATUS,dict(message=message,phase=phase,time=utcnow()))

def tag():
    return datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-')+uuid.uuid4().hex[:6]

def backups(c):
    return sorted([p for p in Path(c['backups']).glob('backup-*') if not p.is_symlink() and (p/'manifest.json').is_file()],reverse=True)

def backup(c):
    note('Copying and verifying the dashboard, settings and history')
    dest=Path(c['backups'])/('backup-'+tag())
    m.snapshot(Path(c['active']),dest)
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

def refresh(c):
    old=Path(c['active']) if c['active'] else None
    data,store=folders(c)
    n,raw,dbsize=required(c)
    reserve=0
    if old and c['auto_backup']:
        reserve=sum(p.stat().st_size for p in (old/'runs').glob('*') if p.is_file())
        if shutil.disk_usage(store).free<reserve: raise OSError('Not enough backup space')
    if data.stat().st_dev!=store.stat().st_dev: reserve=0
    if shutil.disk_usage(data).free<raw+dbsize+reserve+2**30: raise OSError('Not enough storage for this profile and safe staging')
    rows=prepare(data/'feeds',c,note)
    if old:
        previous=freeze(old/m.CURRENT)
        for kind in ('CVE','KEV','EPSS'):
            if max(r['snapshot_date'] for r in rows if r['kind']==kind)<max((r['snapshot_date'] for r in previous if r['kind']==kind),default=''):
                raise ValueError('Older '+kind+' feed refused')
        requested=0 if c['profile']=='Compact' else c['comparisons']
        history_count=sum((old/h).exists() for h in m.HISTORY)
        if sorted(rows,key=lambda r:r.get('sha256',''))==sorted(previous,key=lambda r:r.get('sha256','')) and history_count<=requested and not (c['profile']=='Compact' and (old/m.EVENT).exists()) and old.parent==data:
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
            replay(plan,stage/m.CURRENT)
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
                src=Path(r['path'])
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
        try:
            note('Starting '+action)
            if action in ('refresh','automatic'):
                if action=='automatic' and not due(c,datetime.now(timezone.utc)):
                    note('Already current','success'); return
                c['attempt']=utcnow(); atomic(CONFIG,c)
                message=refresh(c)
                c['last']=utcnow()
                c['applied']=dict(profile=c['profile'],years=c['years'],start=c['start'])
                atomic(CONFIG,c)
                try: headlines()
                except Exception as exc:
                    note(message+' · Recent NVD feed unavailable: '+str(exc),'warning'); return
            elif action=='cleanup':
                import retention
                message=f'Removed {retention.remove(c,name)} reviewed folders'
            elif action=='headlines':
                headlines(); message='Recent NVD feed updated'
            elif action=='backup':
                message='Verified '+backup(c).name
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
            note(message,'success')
        except Exception as exc:
            note(f'{action.capitalize()} failed · {exc}','error')
            raise

def launch(action,name=''):
    if busy(): return
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (STATE/'operations.log').open('a') as log:
        worker=subprocess.Popen([sys.executable,'-u',str(HERE/'manager.py'),action,name],cwd=HERE,stdout=log,stderr=log,**(dict(creationflags=subprocess.CREATE_NO_WINDOW) if os.name=="nt" else dict(start_new_session=True)))

    # Let the UI distinguish a starting job from an already completed job.
    for _ in range(60):
        if busy() or worker.poll() is not None: break
        time.sleep(.05)

if __name__=='__main__':
    os.umask(0o077)
    execute(*sys.argv[1:])
