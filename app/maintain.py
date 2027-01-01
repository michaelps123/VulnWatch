"""Local desktop backup, recovery and side-by-side refresh."""
from platform_io import exclusive,settings_dir,redirected
import argparse, json, os, shutil, sqlite3, tempfile
from pathlib import Path
from contextlib import closing
from vulnerability_data import sha, utcnow
from refresh import replay, freeze
from event_index import fingerprint
import backup_sources

CURRENT='runs/latest.sqlite'
PREF='local/preferences.sqlite'
EVENT='runs/events.json'
HISTORY=['runs/before.sqlite','runs/mid.sqlite']

def db(path):
    return sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=15)

def files(root):
    return {p.relative_to(root).as_posix():p for p in root.rglob('*') if p.is_file() and p!=root/'manifest.json'}

def check(root):
    if redirected(root/'manifest.json'): raise ValueError('Unexpected manifest link')
    manifest=json.loads((root/'manifest.json').read_text())
    paths=files(root)
    allowed={CURRENT,PREF,EVENT,*HISTORY}
    if manifest['format'] not in (1,2,3) or set(paths)!=set(manifest['files']) or not {CURRENT,PREF,*manifest.get('history',HISTORY)}<=paths.keys():
        raise ValueError('Incomplete backup or unexpected files')
    for name,path in paths.items():
        if redirected(path) or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Integrity failure '+name)
    if manifest['format']==3:
        if manifest.get('type')!='Complete': raise ValueError('Invalid backup type')
        evidence=backup_sources.inventory(paths)
        if any(manifest['files'].get(k)!=r['sha256'] for k,r in evidence.items()):
            raise ValueError('Missing or altered source archive')
        allowed.update(evidence)
    for name,path in paths.items():
        if name not in allowed and not (Path(name).parent==Path('local/summaries') and name.endswith('.zip')):
            raise ValueError('Unexpected backup entry')
        if sha(path)!=manifest['files'][name]:
            raise ValueError('Integrity failure '+name)
        if name.endswith('.sqlite'):
            with closing(db(path)) as con:
                if con.execute('pragma quick_check').fetchall()!=[('ok',)] or con.execute('pragma foreign_key_check').fetchone():
                    raise ValueError('Database damage '+name)
                if name==PREF:
                    for row in con.execute('select body from settings'): json.loads(row[0])
                elif not con.execute('select 1 from cves limit 1').fetchone():
                    raise ValueError('Empty snapshot')
    with closing(db(root/CURRENT)) as con:
        if EVENT in paths and json.loads(paths[EVENT].read_text())['snapshot']!=fingerprint(con):
            raise ValueError('Event index belongs to another snapshot')
    if freeze(root/CURRENT)!=manifest['sources']: raise ValueError('Source plan mismatch')
    return manifest

def validate_change(previous,incoming):
    for kind in {r['kind'] for r in previous}:
        def dates(rows):
            return [r['snapshot_date'] for r in rows if r['kind']==kind]
        if max(dates(incoming),default='')<max(dates(previous)):
            raise ValueError('Missing or older '+kind)
    if not set(dates_for_epss(previous))<=set(dates_for_epss(incoming)):
        raise ValueError('EPSS history would shrink')
    def years(rows):
        return {Path(r['path']).name:r['snapshot_date'] for r in rows if r['kind']=='NVD'}
    updated=years(incoming)
    if any(updated.get(name,'')<day for name,day in years(previous).items()):
        raise ValueError('Missing or older NVD year')

def snapshot(source,target,history=None,restore=False,plan=None,event_cache=None,complete=False):
    source,target=source.resolve(),target.absolute()
    target.parent.mkdir(parents=True,exist_ok=True)
    with exclusive(str(target)+'.lock'):
        if target.exists() or target.is_symlink(): raise FileExistsError(target)
        if target.resolve().is_relative_to(source): raise ValueError('Use a separate destination')
        original=check(source) if restore else None
        paths={name:source/name for name in [CURRENT,PREF,*HISTORY]}
        if history:
            for name in HISTORY: paths[name]=history/name
        paths={k:v for k,v in paths.items() if k not in HISTORY or v.is_file()}
        if (source/EVENT).exists(): paths[EVENT]=source/EVENT
        local=source/'local' if restore else settings_dir(source)
        paths[PREF]=local/'preferences.sqlite'
        for p in (local/'summaries').glob('*.zip'): paths['local/summaries/'+p.name]=p
        if restore and original['format']==3:
            backup_sources.install(source,original)
            original=dict(original,format=2,type='Standard',files={k:v for k,v in original['files'].items() if not k.startswith('objects/')})
        elif complete:
            paths.update(backup_sources.inputs(paths))
        required=sum(p.stat().st_size for p in paths.values())
        if shutil.disk_usage(target.parent).free<required: raise OSError('Insufficient space')
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            stage=Path(tmp)/'data'
            for name,path in paths.items():
                out=stage/name
                out.parent.mkdir(parents=True,exist_ok=True)
                if plan and name==CURRENT:
                    previous=freeze(path)
                    validate_change(previous,json.loads(plan.read_text()))
                    replay(plan,out)
                    Path(str(out)+'.lock').unlink()
                    validate_change(previous,freeze(out))
                elif plan and name==EVENT and freeze(paths[CURRENT])!=freeze(stage/CURRENT):
                    if event_cache is None:
                        raise ValueError('Provide --event-cache to rebuild event history for changed sources')
                    old=json.loads(path.read_text())
                    for feed in old['feeds'].values():
                        raw=feed['source']
                        cached=event_cache/'daily'/Path(raw['path']).name
                        if not cached.is_file() or sha(cached)!=raw['sha256'] or not cached.with_name(cached.name+'.receipt.json').is_file():
                            raise ValueError('Supplemental EPSS history is missing or changed')
                    from event_index import build
                    build(stage/CURRENT,event_cache,out)
                elif not restore and name.endswith('.sqlite'):
                    with closing(db(path)) as src, closing(sqlite3.connect(out)) as dst:
                        src.backup(dst,pages=4096)
                else:
                    shutil.copyfile(path,out)
                    if sha(path)!=sha(out): raise ValueError('Copy mismatch')
            manifest=original or dict(format=3 if complete else 2,type='Complete' if complete else 'Standard',history=[h for h in HISTORY if h in paths],created=utcnow(),sources=freeze(stage/CURRENT),
                                     files={n:sha(p) for n,p in files(stage).items()})
            (stage/'manifest.json').write_text(json.dumps(manifest,indent=2))
            check(stage)
            if restore or plan: (stage/'manifest.json').unlink()
            stage.rename(target)
    print('Verified',target)

def dates_for_epss(rows):
    return [r['snapshot_date'] for r in rows if r['kind']=='EPSS']

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='action',required=True)
    for action in ('backup','verify','restore','refresh'):
        p=sub.add_parser(action)
        p.add_argument('source',type=Path)
        if action!='verify': p.add_argument('target',type=Path)
        if action=='backup': p.add_argument('--history',type=Path)
        if action=='refresh':
            p.add_argument('--plan',type=Path,required=True)
            p.add_argument('--event-cache',type=Path)
    args=parser.parse_args()
    if args.action=='verify': print('Verified',len(check(args.source)['files']),'files')
    else: snapshot(args.source,args.target,getattr(args,'history',None),args.action=='restore',getattr(args,'plan',None),getattr(args,'event_cache',None))
