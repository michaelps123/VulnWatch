"""Base components only. Ignore optional metrics, reject ambiguous base fields."""
import pandas as pd
from trends_analytics import query

V2=dict(AV="LAN",AC="HML",Au="MSN",C="NPC",I="NPC",A="NPC")
V3=dict(AV='NALP',AC='LH',PR='NLH',UI='NR',S='UC',C='NLH',I='NLH',A='NLH')
V4=dict(AV='NALP',AC='LH',AT='NP',PR='NLH',UI='NPA',VC='NLH',VI='NLH',VA='NLH',SC='NLH',SI='NLH',SA='NLH')

def parse(vector,version):
    if not isinstance(vector,str) or version not in ('2.0','3.0','3.1','4.0'): return None
    vector=vector.strip()
    if version=='2.0':
        if vector.startswith('(') and vector.endswith(')'): vector=vector[1:-1]
        if not vector.startswith('CVSS:'): vector='CVSS:2.0/'+vector
    parts=vector.split('/')
    if parts[0]!='CVSS:'+version: return None
    fields={}
    for item in parts[1:]:
        key,sep,value=item.partition(':')
        if not sep or not key or not value or key in fields: return None
        fields[key]=value
    rules=V4 if version=='4.0' else V2 if version=='2.0' else V3
    if any(len(fields.get(k,''))!=1 or fields[k] not in allowed for k,allowed in rules.items()): return None
    return {k:fields[k] for k in rules}

def components(db,role,version):
    if role not in ('NVD','CISA_ADP') or version not in ('2.0','3.0','3.1','4.0'): raise ValueError('Unsupported pair')
    pairs=query(db,"""WITH ranked AS (
      SELECT s.*,row_number() over(partition by s.cve_id,s.role order by s.score desc,s.id) rn
      FROM scores s JOIN selected c USING(cve_id) JOIN sources t ON t.id=s.source_id
      WHERE s.version=? AND (s.role='CNA' AND t.kind='CVE' OR
        s.role=? AND (s.role='NVD' AND t.kind='NVD' AND s.provider_id='nvd@nist.gov'
        OR s.role='CISA_ADP' AND t.kind='CVE' AND lower(s.provider_id)='134c704f-9b21-4f2e-91b3-4a467353bcc0')))
      SELECT a.cve_id,a.id a_id,b.id b_id,a.source_id a_source,b.source_id b_source,
      a.provider_id a_provider,b.provider_id b_provider,a.score a,b.score b,a.vector a_vector,b.vector b_vector
      FROM ranked a JOIN ranked b USING(cve_id) WHERE a.role='CNA' AND b.role=? AND a.rn=1 AND b.rn=1
      ORDER BY a.cve_id""",(version,role,role))
    changes=[]
    for a,b in zip(pairs.a_vector,pairs.b_vector):
        x,y=parse(a,version),parse(b,version)
        changes.append([k for k in x if x[k]!=y[k]] if x and y else None)
    pairs['different_components']=[','.join(v) if v is not None else 'excluded' for v in changes]
    valid=[v for v in changes if v is not None]
    rows=[]
    for k in (V4 if version=='4.0' else V2 if version=='2.0' else V3):
        n=sum(k in v for v in valid)
        rows.append(dict(component=k,paired=len(pairs),comparable=len(valid),excluded=len(pairs)-len(valid),
                         different=n,different_pct=100*n/len(valid) if valid else None))
    return pd.DataFrame(rows),pairs
