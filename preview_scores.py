"""One attributed assessment per version family, independent of membership filters."""
import pandas as pd

def enrich(db,frame,kev_date):
    ids=list(frame.CVE.unique())
    data={}
    for i in range(0,len(ids),500):
        batch=ids[i:i+500]
        sql="""SELECT cve_id,version,score,role,provider FROM scores
          WHERE cve_id IN ("""+','.join('?' for _ in batch)+""")
          AND version IN ('3.0','3.1','4.0') AND role IN ('CNA','CISA_ADP','ADP','NVD')
          ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 WHEN 'ADP' THEN 2 ELSE 3 END,
          version DESC,score DESC,id"""
        for cid,ver,score,role,provider in db.execute(sql,batch):
            family='3.x' if ver.startswith('3') else '4.0'
            data.setdefault((cid,family),(score,ver,role,provider))
    f=frame.copy()
    for family in ('3.x','4.0'):
        col='CVSS '+family
        scores={cid:val for (cid,key),val in data.items() if key==family}
        f[col]=f.CVE.map({cid:v[0] for cid,v in scores.items()})
        f[col+' Source']=f.CVE.map({cid:f'v{ver} · {role} · {provider or "Unknown"}' for cid,(_,ver,role,provider) in scores.items()})
    added=f['KEV Added'] if 'KEV Added' in f else f['KEV']
    f['KEV Status']=added.notna().map({True:'Listed',False:'Not listed'}) if kev_date else 'No catalog'
    first=[c for c in ('CVE','Vendor','Product','CVSS Severity','CVSS 3.x','CVSS 4.0','KEV Status','KEV Added','EPSS (%)','Published') if c in f]
    return f[first+[c for c in f if c not in first]]

def lookup_cve(db,term):
    from vulnerability_data import CVE
    cid=term.strip().upper()
    if not CVE.fullmatch(cid): raise ValueError('Enter a complete CVE ID, such as CVE-2026-143945.')
    if not db.execute('SELECT 1 FROM cves WHERE cve_id=?',(cid,)).fetchone():
        raise ValueError('This CVE is absent from the selected snapshot.')
    from watch_match import preview
    return preview(db,{'ids':[cid]})[0]
