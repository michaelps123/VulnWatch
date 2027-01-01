"""Resolve records absent from a published-only database against its exact raw archive."""
from csv_export import protect
import csv,io,json,sys
from pathlib import Path
from zipfile import ZipFile
from vulnerability_data import sha

def verify(bundle,archive,output):
    with ZipFile(bundle) as z:
        def rows(name): return list(csv.DictReader(io.StringIO(z.read(name+'.csv').decode())))
        expected,=[r['sha256'] for r in rows('sources_after') if r['kind']=='CVE']
        missing=rows('absent_cves')
    if sha(archive)!=expected: raise ValueError('Wrong archive')
    with ZipFile(archive) as z:
        wanted={r['cve_id']+'.json' for r in missing}
        index={}
        for name in z.namelist():
            leaf=name.rsplit('/',1)[-1]
            if leaf in wanted: index.setdefault(leaf,[]).append(name)
        for r in missing:
            cid=r['cve_id']
            names=index.get(cid+'.json',[])
            r['state']='unresolved'
            if names:
                name,=names
                m=json.loads(z.read(name))['cveMetadata']
                if m['cveId']!=cid: raise ValueError('Identifier mismatch')
                r.update(state=m['state'],archive_member=name)
    with open(output,'x',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['cve_id','published','state','archive_member'])
        writer.writeheader()
        writer.writerows({k:protect(v) for k,v in row.items()} for row in missing)
if __name__=='__main__': verify(*sys.argv[1:])
