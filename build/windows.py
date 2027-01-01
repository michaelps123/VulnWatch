"""Run from an empty work directory with Python embed zip and wheel folder arguments."""
from pathlib import Path
import hashlib,zipfile,shutil,subprocess,sys
src=Path(__file__).resolve().parents[1]
dest=Path('payload')
dest.mkdir()
runtime=dest/'runtime'
embed,wheels,archive=map(Path,sys.argv[1:])
# Only install from a clean extraction of the matching project source ZIP.
with zipfile.ZipFile(archive) as z:
    prefix=z.namelist()[0].split('/')[0]+'/'
    required={'LICENSE','README.md','build/windows.py','build/setup.nsi','app/dashboard_full.py'}
    available={n[len(prefix):] for n in z.namelist() if not n.endswith('/')}
    if not required<=available or available!={f.relative_to(src).as_posix() for f in src.rglob('*') if f.is_file()}:
        raise ValueError('Use a clean source export and its matching archive.')
    for path in available:
        if not (src/path).resolve().is_relative_to(src) or (src/path).read_bytes()!=z.read(prefix+path):
            raise ValueError('Source mismatch: '+path)
def check(file,digest):
    if hashlib.sha256(file.read_bytes()).hexdigest()!=digest: raise ValueError(file.name)
check(embed,'52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964')
with zipfile.ZipFile(embed) as z:z.extractall(runtime)
(runtime/'python314._pth').write_bytes(b'python314.zip\r\n.\r\nlib\r\n..\\app\r\n')
def norm(s):return s.lower().replace('_','-')
lock=set(norm(x) for x in (src/'app/requirements.lock').read_text().splitlines())
for line in (src/'build/wheels.sha256').read_text().splitlines():
    digest,name=line.split()
    check(wheels/name,digest)
    package,version=name.split('-')[:2]
    lock.remove(norm(package+'=='+version))
    with zipfile.ZipFile(wheels/name) as z:
        for entry in z.namelist():
            if '.data/data/' not in entry:z.extract(entry,runtime/'lib')
if lock:raise ValueError(lock)
for folder,patterns in [('app',('*.py','requirements.lock','sort_status.html')),('docs',('*.md',))]:
    if (src/folder).is_symlink(): raise ValueError(folder)
    (dest/folder).mkdir()
    for pattern in patterns:
        for file in (src/folder).glob(pattern):
            if file.is_symlink() or not file.is_file(): raise ValueError(file.name)
            shutil.copyfile(file,dest/folder/file.name)
for name in ('README.md','LICENSE'):
    if (src/name).is_symlink(): raise ValueError(name)
    shutil.copyfile(src/name,dest/name)
shutil.copyfile(archive,dest/'docs/VulnWatch-Source.zip')
subprocess.run([sys.executable,'-B',str(src/'build/notices.py'),str(runtime),
                str(dest/'docs/Third-Party-Notices.zip'),'/usr/share/common-licenses/Apache-2.0'],check=True)
terms=(runtime/'LICENSE.txt').read_text(encoding='utf-8')
start=terms.index('Additional Conditions for this Windows binary build')
end=terms.index('file, or by other licenses as marked.',start)+len('file, or by other licenses as marked.')
Path('runtime-terms.txt').write_text(terms[start:end],encoding='utf-16')
files=sorted(dest.rglob('*'),reverse=True)
size=sum(p.stat().st_size for p in files if p.is_file())
with open('remove.nsh','w') as out:
    for p in files:
        rel=str(p.relative_to(dest)).replace('/','\\').replace('$','$$')
        path='$INSTDIR\\'+rel
        if p.is_dir():
            if any(p.glob('*.py')):
                print('Delete "'+path+'\\__pycache__\\*.pyc"',file=out)
                print('RMDir "'+path+'\\__pycache__"',file=out)
            print('RMDir "'+path+'"',file=out)
        else:print('Delete "'+path+'"',file=out)
shutil.copyfile(src/'build/setup.nsi','setup.nsi')
subprocess.run(['makensis','-V2',f'-DSIZE={size//1024}','setup.nsi'],check=True)
