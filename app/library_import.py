"""Import a local managed release into an empty library. Never edit legacy artifacts."""
import argparse,os,sqlite3,shutil,json
from contextlib import closing
from pathlib import Path
import manager as m
from library_paths import object_path
from platform_io import redirected,settings_dir
from refresh import freeze
from vulnerability_data import sha,utcnow

def attach(src,dst,digest,copy=False):
    src,dst=Path(src),Path(dst)
    if redirected(src) or not src.is_file():raise ValueError(f'Expected a regular local file: {src}')
    if redirected(dst):raise ValueError('Unexpected destination')
    dst.parent.mkdir(parents=True,exist_ok=True)
    if dst.exists():
        if redirected(dst) or sha(dst)!=digest:raise ValueError(f'Existing file failed verification: {dst}')
        return 'reused'
    if sha(src)!=digest:raise ValueError(f'Source failed checksum: {src}')
    mode='linked'
    if not copy:
        try:os.link(src,dst)
        except FileExistsError:raise
        except OSError:mode='copied'
    if copy or mode=='copied':
        with src.open('rb') as inp,dst.open('xb') as out:
            shutil.copyfileobj(inp,out,1024*1024)
            out.flush();os.fsync(out.fileno())
        mode='copied'
    if sha(dst)!=digest:raise ValueError('Library file failed verification')
    return mode

def plan(settings):
    cfg=m.read(settings)
    if not cfg or not cfg.get('active'):raise ValueError('Select the settings.json of a managed installation with active data.')
    root=Path(cfg['active']).resolve()
    if m.BASE.is_relative_to(root) or root.is_relative_to(m.BASE):raise ValueError('Source and library overlap')
    files={};snapshots={}
    for name in [m.CURRENT,*m.HISTORY]:
        path=root/name
        if name!=m.CURRENT and not path.exists():continue
        if redirected(path) or not path.is_file():raise ValueError('Missing database '+name)
        if any(Path(str(path)+s).exists() for s in ('-wal','-journal','-shm')):raise ValueError('Wait for database writes to finish.')
        snapshots[name]=path
        for r in freeze(path):
            files[(r['sha256'],Path(r['path']).name)]=r
    if (root/m.m.EVENT).is_file():
        raise ValueError('This preview requires a snapshot without a supplemental KEV index. No import was performed.')
    return cfg,root,snapshots,list(files.values())

def migrate(settings,copy=False):
    settings=Path(settings).resolve()
    cfg,root,snapshots,rows=plan(settings)
    with m.lock():
        if m.CONFIG.exists():raise FileExistsError('The library is already configured. Open it with the launcher.')
        data=m.BASE/'data'
        target=data/('imported' if not (data/'imported').exists() else 'restored-'+m.tag())
        if not target.resolve().is_relative_to(m.BASE):raise ValueError('Unexpected snapshot path')
        target.mkdir(parents=True,exist_ok=False)
        totals=dict(linked=0,copied=0,reused=0)
        digests={}
        for r in rows:
            src=Path(r['path'])
            dst=object_path(m.BASE,src,r['sha256'])
            if not dst.resolve().is_relative_to(m.BASE):raise ValueError('Invalid library path')
            mode=attach(src,dst,r['sha256'],copy)
            totals[mode]+=dst.stat().st_size
        print('Verified',len(rows),'source files',flush=True)
        for name,src in snapshots.items():
            with closing(m.m.db(src)) as db:
                if db.execute('pragma quick_check').fetchall()!=[('ok',)] or db.execute('pragma foreign_key_check').fetchone():
                    raise ValueError('Database failed integrity checks: '+name)
            digest=sha(src)
            mode=attach(src,target/name,digest,copy)
            digests[name]=digest
            totals[mode]+=src.stat().st_size
            print('Verified',name,mode,flush=True)
        local=settings_dir(root)
        (target/'local').mkdir()
        with closing(m.m.db(local/'preferences.sqlite')) as s,closing(sqlite3.connect(target/m.m.PREF)) as d:
            s.backup(d)
            if d.execute('pragma quick_check').fetchall()!=[('ok',)]:raise ValueError('Preferences failed verification')
            for (body,) in d.execute('select body from settings'):json.loads(body)
        for f in (local/'summaries').glob('*.zip'):
            if redirected(f):raise ValueError('Unexpected report link')
            (target/'local/summaries').mkdir(exist_ok=True)
            shutil.copyfile(f,target/'local/summaries'/f.name)
        if m.read(settings)!=cfg:raise ValueError('Source settings changed during import. Retry after the refresh.')
        prefs={k:v for k,v in cfg.items() if k in m.defaults() or k=='applied'}
        prefs.update(active=str(target),data=str(data),backups=str(m.BASE/'backups'),schedule='Manual',attempt='')
        (m.BASE/'backups').mkdir(exist_ok=True)
        recent=settings.parent/'recent.json'
        if recent.is_file():m.atomic(m.STATE/'recent.json',m.read(recent))
        m.atomic(target/'library-import.json',dict(imported=utcnow(),source=str(root),databases=digests,inputs=len(rows),bytes=totals))
        m.atomic(m.CONFIG,prefs)
        return totals

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('settings',type=Path)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--copy',action='store_true',help='Use separate physical copies even on the same volume')
    args=parser.parse_args()
    _,_,db,rows=plan(args.settings)
    print('Library:',m.BASE,' Databases:',len(db),' Inputs:',len(rows),flush=True)
    if args.apply:print(migrate(args.settings,args.copy))
    else:print('Preview only. Rerun with --apply to import. Maximum bytes for databases and inputs:',sum(p.stat().st_size for p in list(db.values())+[Path(r['path']) for r in rows]))
