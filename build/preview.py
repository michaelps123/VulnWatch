"""Create local review archives from HEAD. Never tag, install or publish."""
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]

def git(*args):
    return subprocess.check_output(['git', *args], cwd=root)

commit = git('rev-parse', 'HEAD').decode().strip()
versioned = len(sys.argv)==3
if versioned:
    tag=sys.argv[2]
    if not re.fullmatch(r"v1\.0\.0-release",tag) or git("rev-parse","refs/tags/"+tag+"^{commit}").decode().strip()!=commit:
        raise SystemExit("Check out the reviewed tag first")
allowed = re.compile(r'(README\.md|LICENSE|\.gitattributes|\.gitignore|(background|install|run)\.sh|'
                     r'(app|tests|build)/[A-Za-z0-9_]+\.py|docs/[A-Za-z0-9_-]+\.md|'
                     r'app/((requirements|ubuntu|bootstrap)\.lock|sort_status\.html)|build/(setup\.nsi|wheels\.sha256|OFL\.txt))')
paths = []
for record in git('ls-tree','-rz',commit).decode().split('\0'):
    if not record:
        continue
    mode, path = record.split('\t',1)
    if mode.split()[0] not in ('100644','100755') or not allowed.fullmatch(path):
        raise SystemExit('Review unexpected file or mode in Git: '+path)
    paths.append(path)
out = Path(sys.argv[1]).resolve()
if out.is_relative_to(root):
    raise SystemExit('Choose a new directory outside the checkout')
out.mkdir()
checks = []
for kind in ['Source','Ubuntu']:
    name = f'VulnWatch-Preview-{commit[:12]}-{kind}'
    if versioned: name=f'VulnWatch-Trends-v1.0-{kind}'
    chosen = [p for p in paths if kind=='Source' or not p.startswith(('tests/','build/','.'))]
    data = git('archive','--format=zip','--prefix='+name+'/',commit,'--',*chosen)
    target = out/(name+'.zip')
    target.write_bytes(data)
    expected={name+'/'+p for p in chosen}
    if kind=='Source':
        source=data
    else:
        member=name+'/docs/VulnWatch-Source.zip'
        expected.add(member)
        with zipfile.ZipFile(target,'a') as package:
            info=zipfile.ZipInfo(member,package.getinfo(name+'/LICENSE').date_time)
            package.writestr(info,source)
        data=target.read_bytes()
    with zipfile.ZipFile(target) as archive:
        entries = {i.filename for i in archive.infolist() if not i.is_dir()}
        if entries != expected or archive.testzip() is not None:
            raise SystemExit('Invalid archive '+name)
    checks.append(hashlib.sha256(data).hexdigest()+'  '+target.name)
    print(name, len(entries))
(out/'SHA256SUMS').write_text('\n'.join(checks)+'\n')
(out/'COMMIT').write_text(commit+'\n')
