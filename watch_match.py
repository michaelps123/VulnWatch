"""Shared vendor/product matching for the briefing, preview and summaries."""
from functools import lru_cache
import unicodedata
import pandas as pd

@lru_cache(maxsize=65536)
def compact(value):
    return ''.join(c for c in unicodedata.normalize('NFKC',value or '').casefold() if c.isalnum())

def targets(rule):
    if rule.get('targets'): return rule['targets']
    if rule.get('vendor') or rule.get('product'):
        return [dict(vendor=rule.get('vendor',''),product=rule.get('product',''),mode='Exact')]
    return []

@lru_cache(maxsize=65536)
def vendor_name(value):
    import re
    text=unicodedata.normalize('NFKC',value or '').casefold().strip()
    return re.sub(r'[\s,]+(?:corporation|corp|incorporated|inc|limited|ltd)\.?$','',text).strip()

def register(db):
    import re
    db.create_function('watch_name',1,compact,deterministic=True)
    db.create_function('watch_vendor',1,vendor_name,deterministic=True)
    db.create_function('watch_word',2,lambda value,word: bool(re.search(
        r'(?<![^\W_])'+re.escape(word)+r'(?![^\W_])',(value or '').casefold())),deterministic=True)

def product_condition(column,term,mode):
    if mode=='Auto': mode='Whole Word' if len(term)<=3 else 'Contains'
    if mode=='Exact': return column+'=? COLLATE NOCASE',term
    if mode=='Whole Word': return 'watch_word('+column+',?)',term.casefold()
    return 'instr(watch_name('+column+'),?)>0',compact(term)

def clause(db,rule,prefix='',with_filters=False):
    register(db)
    groups=[]; values=[]
    for item in targets(rule):
        parts=[]
        for col in ('vendor','product'):
            term=item.get(col,'').strip()
            if not term: continue
            if not compact(term): raise ValueError('Use a name with letters or numbers.')
            if col=='product':
                sql,arg=product_condition(prefix+col,term,item['mode'])
            elif item.get('vendor_mode','Exact')=='Company':
                sql,arg='watch_vendor('+prefix+'vendor)=?',vendor_name(term)
            else:
                sql,arg=prefix+col+'=? COLLATE NOCASE',term
            parts.append(sql)
            values.append(arg)
        if not parts: raise ValueError('Choose a vendor or product.')
        if with_filters:
            filters=item.get('filters',{})
            for key,sql in [('severity',"coalesce(p.severity,'Unscored')=?"),('kev','(k.cve_id IS NOT NULL)=?'),
                            ('min_score','p.score>=?'),('min_epss','e.probability>=?'),('cna','c.cna=?')]:
                if key in filters:
                    parts.append(sql)
                    values.append(filters[key])
        groups.append('('+' AND '.join(parts)+')')
    return ' OR '.join(groups),values

def preview(db,rule):
    from briefing import matches
    from snapshots import inspect,dates
    d=dates(inspect(db))
    for field,kind in [('min_epss','EPSS'),('kev','KEV')]:
        if field in rule and not d[kind]: raise ValueError('Missing '+kind+' input')
    ids=matches(db,d,rule)
    db.execute('DROP TABLE IF EXISTS temp.watch_preview')
    db.execute('CREATE TEMP TABLE watch_preview(cve_id TEXT PRIMARY KEY)')
    db.executemany('INSERT INTO watch_preview VALUES (?)',((cid,) for cid in ids))
    condition,values=clause(db,rule,'a.',True)
    sql="""SELECT DISTINCT w.cve_id AS CVE,a.vendor AS Vendor,a.product AS Product,
           coalesce(p.severity,'Unscored') AS "CVSS Severity",p.score AS CVSS,
           k.added AS "KEV Added",round(100*e.probability,4) AS "EPSS (%)",c.published AS Published
           FROM watch_preview w JOIN cves c USING(cve_id)
           LEFT JOIN products a ON a.cve_id=w.cve_id
           LEFT JOIN kev k ON k.cve_id=w.cve_id
           LEFT JOIN epss e ON e.cve_id=w.cve_id AND e.observed=?
           LEFT JOIN scores p ON p.id=(SELECT id FROM scores s WHERE s.cve_id=w.cve_id
           AND role IN ('CNA','CISA_ADP','ADP') ORDER BY CASE role WHEN 'CNA' THEN 0 WHEN 'CISA_ADP' THEN 1 ELSE 2 END,
           version DESC,score DESC,id LIMIT 1)
           WHERE """+(condition or '1')+"""
           ORDER BY "KEV Added" DESC,Published DESC,CVE"""
    from preview_scores import enrich
    frame=pd.read_sql_query(sql,db,params=[d['EPSS']]+values)
    return enrich(db,frame.rename(columns={'CVSS':'Preferred CVSS'}),d['KEV']),d
