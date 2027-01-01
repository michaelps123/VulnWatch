"""One per-user library, independent of the installed release directory."""
from pathlib import Path
import os,re,json

FORMAT=1
def location():
    configured=os.getenv('VULNWATCH_LIBRARY')
    if configured:
        p=Path(configured).expanduser()
        if not p.is_absolute(): raise ValueError('VULNWATCH_LIBRARY must be an absolute path')
        return p.resolve()
    if os.name=='nt': base=Path(os.environ['LOCALAPPDATA'])
    else: base=Path(os.getenv('XDG_DATA_HOME') or Path.home()/'.local/share')
    return (base/'VulnWatchTrends'/'Library').resolve()

def check_format(base):
    marker=base/'library.json'
    if marker.exists() and json.loads(marker.read_text(encoding='utf-8')).get('format')!=FORMAT:
        raise ValueError('Unsupported data library format. Use a compatible VulnWatch version.')
    if (base/'state/settings.json').exists() and not marker.exists():
        raise ValueError('Unrecognized library. Select a separate folder and import the older installation.')

def object_path(base,path,digest):
    if not re.fullmatch('[0-9a-f]{64}',digest) or Path(path).name in ('','.','..'):
        raise ValueError('Invalid library source identity')
    return base/'objects'/digest[:2]/digest/Path(path).name

def resolve(path,digest):
    """Retain the original manifest for audit, resolve imported evidence by checksum."""
    if not isinstance(digest,str) or len(digest)!=64 or not path:return path
    from manager import BASE
    target=object_path(BASE,path,digest)
    return str(target) if target.is_file() else path

def verify_evidence(c):
    from manager import HISTORY,CURRENT,BASE
    from refresh import freeze
    from vulnerability_data import sha
    root=Path(c['active'])
    checked=set()
    for name in (CURRENT,*HISTORY):
        if name!=CURRENT and not (root/name).is_file():continue
        for r in freeze(root/name):
            f=Path(resolve(r['path'],r['sha256'])).resolve()
            if not any(f.is_relative_to(p) for p in (BASE,Path(c['data']).resolve())):
                raise ValueError('Evidence outside the library: '+str(f))
            if (f,r['sha256']) not in checked:
                if sha(f)!=r['sha256']:raise ValueError('Checksum mismatch: '+str(f))
                checked.add((f,r['sha256']))
    return len(checked)
