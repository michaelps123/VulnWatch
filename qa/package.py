from zipfile import ZipFile,ZIP_DEFLATED
from pathlib import Path
import hashlib
name='VulnWatch-Trends-v0.27-beta.2'
archive=Path('..')/(name+'.zip')
files=['START-HERE.txt','README.md','BETA-TEST.txt','Start VulnWatch.cmd','requirements.lock','run.sh','install.sh']+sorted(p.name for p in Path('.').glob('*.py'))
with ZipFile('../VulnWatch-Trends-v0.26-beta.1.zip') as old:
 print('omitted:',{Path(p).name for p in old.namelist() if not p.endswith('/')}-set(files))
with ZipFile(archive,'x',ZIP_DEFLATED) as z:
 for n in files:
  assert not any(s in Path(n).read_bytes() for s in [b'/home/',b'mps123',b'/data/Projects',b'PRIVATE KEY']),n
  z.write(n,name+'/'+n)
with ZipFile(archive) as z:
 assert z.testzip() is None
 z.extractall('qa/extracted')
Path(str(archive)+'.sha256').write_text(hashlib.sha256(archive.read_bytes()).hexdigest()+'  '+archive.name+'\n')
print(len(files),archive.stat().st_size)
