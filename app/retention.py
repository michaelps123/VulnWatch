"""Only explicitly registered, unchanged generations are eligible for removal."""
import hashlib,json,os,re,stat,shutil
from pathlib import Path
import manager as m
import maintain
from platform_io import disk_bytes,settings_dir,redirected

def identity(path):
    s=path.lstat()
    return [s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns]

def fingerprint(path):
    tree=[]
    for p in [path,*sorted(path.rglob('*'))]:
        rel=str(p.relative_to(path))
        if p.is_junction(): raise ValueError('Unexpected directory junction')
        stamp=identity(p)
        if stat.S_ISLNK(stamp[2]):
            if rel!='local' or not path.name.startswith('snapshot-'): raise ValueError('Unexpected link')
            stamp.append(os.readlink(p))
        elif not (stat.S_ISREG(stamp[2]) or stat.S_ISDIR(stamp[2])): raise ValueError('Special file')
        tree.append((rel,stamp))
    return hashlib.sha256(json.dumps(tree).encode()).hexdigest()

def register(path):
    path=Path(path)
    if redirected(path) or not re.fullmatch(r'(snapshot|backup)-\d{8}-\d{6}-[0-9a-f]{6}',path.name): raise ValueError('Unexpected directory')
    store=m.STATE/'owned.json'
    entries=m.read(store,{})
    entries[str(path.resolve())]=fingerprint(path)
    m.atomic(store,entries)

def allocated(paths):
    links={}
    for path in paths:
        for p in path.rglob('*'):
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode): continue
            key=(s.st_dev,s.st_ino)
            links.setdefault(key,[s.st_nlink,disk_bytes(s),0])[2]+=1
    return sum(n for total,n,found in links.values() if found==total)

def preview(c):
    active=Path(c['active']).resolve()
    if not (active/m.CURRENT).is_file(): raise ValueError('Missing active snapshot')
    owned=m.read(m.STATE/'owned.json',{})
    selected=[]
    retained=[]
    for kind,folder,keep in [('snapshot','data',max(0,int(c['keep_snapshots']))),('backup','backups',max(1,int(c['keep_backups'])))]:
        base=Path(c[folder])
        if base.resolve()!=base: raise ValueError('Storage path changed')
        valid=[]
        for name,sig in owned.items():
            p=Path(name)
            if p.parent!=base or not p.name.startswith(kind+'-') or p==active or redirected(p) or not p.is_dir(): continue
            if settings_dir(active).resolve().is_relative_to(p) or active.is_relative_to(p): continue
            if kind=='snapshot' and not (p/'local').is_symlink():
                if not (p/'settings-owner.txt').is_file() or (p/'local').exists(): continue
            try:
                if fingerprint(p)!=sig: continue
            except (OSError,ValueError): continue
            valid.append(p)
        valid.sort(reverse=True)
        if kind=='backup': retained=valid[:keep]
        selected.extend(valid[keep:])
    token=hashlib.sha256(json.dumps([c,[(str(p),owned[str(p)]) for p in selected+retained],allocated(selected)],sort_keys=True).encode()).hexdigest()
    return selected,retained,token

def remove(c,token):
    # Called only by the explicit confirmation action while the manager lock is held.
    selected,retained,current=preview(c)
    if not selected or token!=current: raise ValueError('Storage changed. Preview cleanup again.')
    if any(p.name.startswith('backup-') for p in selected):
        if not retained: raise ValueError('Keep one backup')
        maintain.check(retained[0])
    if preview(c)[2]!=token: raise ValueError('Storage changed during verification')
    owned=m.read(m.STATE/'owned.json',{})
    for p in selected:
        if redirected(p) or fingerprint(p)!=owned[str(p)]: raise ValueError('Folder changed')
        shutil.rmtree(p)
        del owned[str(p)]
        m.atomic(m.STATE/'owned.json',owned)
    return len(selected)
