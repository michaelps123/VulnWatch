"""Portable evidence for Complete backups. Keep original source plans unchanged."""
import json, shutil, tempfile
from pathlib import Path
from library_paths import object_path, resolve
from platform_io import publish_new, redirected
from refresh import freeze
from vulnerability_data import sha

def inventory(paths):
    from maintain import CURRENT, HISTORY, EVENT
    records=[]
    for name in [CURRENT,*HISTORY]:
        if name in paths:
            records.extend(freeze(paths[name]))
    if EVENT in paths:
        index=json.loads(paths[EVENT].read_text())
        records.extend(f['source'] for f in index['feeds'].values())
        records.extend(index['nvd'])
    entries={}
    for r in records:
        digest=r['sha256']
        name=r['path'].replace('\\','/').split('/')[-1]
        if not name or ':' in name or name.endswith((' ','.')):
            raise ValueError('Invalid archive name')
        key=object_path(Path('.'),name,digest).as_posix()
        entries[key]=r
    if not entries: raise ValueError('No source evidence available')
    return entries

def inputs(paths):
    import manager
    cfg=manager.config()
    roots=[manager.BASE.resolve(),Path(cfg['data']).resolve()]
    result={}
    for key,r in inventory(paths).items():
        p=Path(resolve(r['path'],r['sha256'])).resolve()
        if not any(p.is_relative_to(root) for root in roots) or not p.is_file():
            raise ValueError('Missing local source archive: '+Path(key).name)
        result[key]=p
    return result

def install(root,manifest):
    """Publish only verified missing objects, never replace existing evidence."""
    import manager
    base=manager.BASE.resolve()
    pending=[]
    for name,h in manifest['files'].items():
        if not name.startswith('objects/'):continue
        dest=base/name
        if any(redirected(p) for p in (dest,*dest.parents) if p.is_relative_to(base)):
            raise ValueError('Unexpected archive redirect')
        if dest.exists():
            if sha(dest)!=h:raise ValueError('Existing archive has a different checksum: '+dest.name)
        else:pending.append((root/name,dest,h))
    if shutil.disk_usage(base).free<sum(p.stat().st_size for p,_,_ in pending):
        raise OSError('Insufficient space for source archives')
    for src,dest,h in pending:
        dest.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            out=Path(tmp)/'archive'
            shutil.copyfile(src,out)
            if sha(out)!=h:raise ValueError('Archive changed during recovery')
            publish_new(out,dest)
