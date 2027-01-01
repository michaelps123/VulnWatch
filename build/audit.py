"""Check project wheels against PyPI and report published advisories. No remediation."""
from pathlib import Path
import hashlib, json, re, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import distributions
from datetime import datetime, timezone

root=Path(__file__).resolve().parents[1]
def norm(name):
    return re.sub('[-_.]+','-',name.lower())

def wheels(path):
    result={}
    for file in path.glob('*.whl'):
        name,version=file.name.split('-')[:2]
        key=norm(name)+'=='+version
        if key in result: raise ValueError('Multiple wheels for '+key)
        result[key]=(file.name,hashlib.sha256(file.read_bytes()).hexdigest())
    return result

def review(pin,verify_files=True):
    name,version=pin.split('==')
    with urllib.request.urlopen(f'https://pypi.org/pypi/{name}/{version}/json',timeout=30) as f:
        data=json.load(f)
    known={u['filename']:u['digests']['sha256'] for u in data['urls'] if not u['yanked']}
    for platform in (platforms if verify_files else []):
        file,digest=platform[pin]
        if known.get(file)!=digest:raise ValueError('Unverified wheel '+file)
    return [v['id'] for v in data['vulnerabilities'] if not v.get('withdrawn')]

if __name__=='__main__':
    ubuntu,windows,*installed=map(Path,sys.argv[1:])
    pins=(root/'app/requirements.lock').read_text().splitlines()
    keys=[norm(p.split('==')[0])+'=='+p.split('==')[1] for p in pins]
    wheels_linux=wheels(ubuntu)
    platforms=[wheels_linux,wheels(windows)]
    for files in platforms:
        if set(files)!=set(keys): raise ValueError(set(files)^set(keys))
    expected={name:digest for digest,name in (s.split() for s in (root/'build/wheels.sha256').read_text().splitlines())}
    if dict(platforms[1].values())!=expected:raise ValueError('Windows lock mismatch')
    extras=set()
    for lib in installed:
        actual={norm(d.name)+'=='+d.version for d in distributions(path=[str(lib)])}
        if not set(keys)<=actual: raise ValueError(set(keys)-actual)
        extras.update(actual-set(keys))
    print(datetime.now(timezone.utc),len(keys),'pins, extra installed packages',sorted(extras),file=sys.stderr)
    issues={}
    with ThreadPoolExecutor(5) as pool:
        for pin,ids in zip(keys,pool.map(review,keys)):
            if ids:issues[pin]=ids
    for pin in extras:
        ids=review(pin,verify_files=False)
        if ids:issues[pin]=ids
    for pin,key in zip(pins,keys):
        print(pin+' --hash=sha256:'+wheels_linux[key][1])
    if issues: raise SystemExit(str(issues))
