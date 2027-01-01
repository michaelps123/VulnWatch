"""Create a separate, audited v0.11 copy with missing regional English descriptions restored."""
from contextlib import closing
import json,os,sys
from pathlib import Path
from platform_io import publish_new,peak
from zipfile import ZipFile
from audit import audit
from vulnerability_data import connect,english_description,sha

def recover(src,dest):
    dest=Path(dest)
    tmp=Path(str(dest)+'.partial')
    if dest.exists() or tmp.exists(): raise FileExistsError(dest)
    with closing(connect(src,True)) as db:
        path,digest=db.execute("select path,sha256 from sources where kind='CVE'").fetchone()
        from library_paths import resolve
        path=resolve(path,digest)
        if sha(path)!=digest: raise ValueError('Archive mismatch')
        missing={r[0] for r in db.execute("select cve_id from cves where description is null or description=''")}
        updates=[]
        with ZipFile(path) as z:
            for n in z.namelist():
                cid=n.rsplit('/',1)[-1].removesuffix('.json')
                if cid not in missing: continue
                rec=json.loads(z.read(n))
                if rec['cveMetadata']['cveId']!=cid: raise ValueError(cid)
                desc=english_description(rec['containers']['cna'])
                if desc: updates.append((desc,cid))
        print('Recovered',len(updates),'of',len(missing),flush=True)
        with closing(connect(tmp)) as out:
            db.backup(out)
            with out:
                out.executemany('UPDATE cves SET description=? WHERE cve_id=?',updates)
            audit(out)
    publish_new(tmp,dest)
if __name__=='__main__': recover(*sys.argv[1:])
