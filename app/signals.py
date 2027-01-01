"""One row per published CVE. Pairwise complete observations, explicit missing feeds."""
import pandas as pd
from trends_analytics import query
from snapshots import inspect,dates
from workspace import validate

def signals(db,selected=False,day=None,nvd_version='3.1'):
    m=inspect(db)
    d=dates(m)
    day=day or d['EPSS']
    if day and day not in set(m.loc[m.kind=='EPSS','snapshot_date']):
        raise ValueError('EPSS observation unavailable')
    if nvd_version not in ('2.0','3.0','3.1','4.0'): raise ValueError('Invalid NVD version')
    base=('selected c' if selected else 'cves c LEFT JOIN preferred p USING(cve_id)')
    score='c' if selected else 'p'
    sql=f"""SELECT c.cve_id,c.published,c.cna,{score}.score,coalesce({score}.severity,'Unscored') severity,
              {score}.version,{score}.role,e.probability epss,k.added kev_added,
              CASE WHEN ? THEN k.cve_id IS NOT NULL END kev,n.nvd_score
            FROM {base}
            LEFT JOIN epss e ON e.cve_id=c.cve_id AND e.observed=?
            LEFT JOIN kev k ON k.cve_id=c.cve_id
            LEFT JOIN (SELECT cve_id,max(score) nvd_score FROM scores
                WHERE role='NVD' AND provider_id='nvd@nist.gov' AND version=? GROUP BY cve_id) n USING(cve_id)"""
    frame=query(db,sql,(bool(d['KEV']),day,nvd_version)).set_index('cve_id')
    for col in ('score','epss','kev','nvd_score'): frame[col]=pd.to_numeric(frame[col],errors='coerce')
    model=db.execute('SELECT model FROM epss WHERE observed=? LIMIT 1',(day,)).fetchone()
    d.update(EPSS=day,model=model[0] if model else None,nvd_version=nvd_version)
    return frame,d,m

def members(db,frame,dates,rule):
    validate(rule)
    for key,kind in [('kev','KEV'),('min_epss','EPSS')]:
        if rule.get(key) is not None and not dates[kind]: raise ValueError('Missing '+kind+' input')
    if any(t.get('filters') for t in rule.get('targets',[])):
        from briefing import matches
        return frame.index[frame.index.isin(matches(db,dates,rule))]
    keep=pd.Series(True,index=frame.index)
    if rule.get('ids'): keep &= frame.index.isin(rule['ids'])
    for key in ('cna','severity','kev'):
        if rule.get(key) is not None: keep &= frame[key].eq(rule[key])
    for key,col in [('min_score','score'),('min_epss','epss')]:
        if rule.get(key) is not None: keep &= frame[col].ge(rule[key])
    from watch_match import clause
    condition,args=clause(db,rule)
    if condition:
        keep &= frame.index.isin([r[0] for r in db.execute('SELECT DISTINCT cve_id FROM products WHERE '+condition,args)])
    return frame.index[keep]

def correlation(f,d):
    rows=[]
    same=f[f.version==d['nvd_version']]
    for label,frame,x,y in [('Preferred CVSS / EPSS',f,'score','epss'),
                            ('NVD CVSS / EPSS',f,'nvd_score','epss'),
                            ('Same-version preferred / NVD',same,'score','nvd_score')]:
        pair=frame[[x,y]].dropna()
        valid=len(pair)>=3 and pair[x].nunique()>1 and pair[y].nunique()>1
        rows.append(dict(comparison=label,eligible=len(frame),paired=len(pair),excluded=len(frame)-len(pair),
            pearson=pair[x].corr(pair[y]) if valid else None,
            spearman=pair[x].rank().corr(pair[y].rank()) if valid else None))
    groups=f.assign(membership=f.kev.map({1:'In KEV',0:'Outside KEV'}).fillna('KEV unavailable')).groupby('membership').agg(
        cves=('kev','size'),scored=('score','count'),mean_cvss=('score','mean'),
        epss_observed=('epss','count'),median_epss=('epss','median'),mean_epss=('epss','mean')).reset_index()
    return pd.DataFrame(rows),groups

def changes(a,b,ad,bd,old,new,step,catalogs=None):
    ids=old.union(new)
    x=a.reindex(ids);y=b.reindex(ids)
    result=pd.DataFrame(index=ids)
    result['membership']='retained'
    result.loc[~ids.isin(old),'membership']='entered'
    result.loc[~ids.isin(new),'membership']='left'
    result['published_before']=ids.isin(a.index)
    result['published_after']=ids.isin(b.index)
    for col in ['score','severity','version','role','epss','kev','kev_added']:
        result[col+'_before']=x[col]
        result[col+'_after']=y[col]
    both=result.published_before & result.published_after
    def changed(col):
        return both & ~(x[col].eq(y[col]) | (x[col].isna()&y[col].isna()))
    result['rating_changed']=changed('score')|changed('version')|changed('role')|changed('severity')
    result['rating_event']=''
    result.loc[result.rating_changed,'rating_event']='role or version change'
    result.loc[both & x.score.isna() & y.score.notna(),'rating_event']='first score'
    result.loc[both & x.score.notna() & y.score.isna(),'rating_event']='lost score'
    result.loc[both & x.score.notna() & y.score.notna() & changed('score'),'rating_event']='numeric revision'
    result['kev_change']=''
    if ad['KEV'] and bd['KEV'] and ad['KEV']<=bd['KEV']:
        if catalogs is not None:
            for suffix,catalog in zip(('before','after'),catalogs):
                result['kev_'+suffix]=ids.isin(catalog).astype(int)
                result['kev_added_'+suffix]=ids.map(catalog)
        result.loc[result.kev_before.eq(0)&result.kev_after.eq(1),'kev_change']='added'
        result.loc[result.kev_before.eq(1)&result.kev_after.eq(0),'kev_change']='removed'
    ok=ad['EPSS'] and bd['EPSS'] and ad['EPSS']<bd['EPSS'] and ad['model']==bd['model'] and ad['model'] not in (None,'unknown','')
    result['epss_delta_pp']=((y.epss-x.epss)*100).round(8) if ok else float('nan')
    result['epss_moved']=result.epss_delta_pp.abs().ge(step)&result.epss_delta_pp.ne(0)
    result['epss_coverage_changed']=both & (x.epss.isna()!=y.epss.isna()) if ad['EPSS'] and bd['EPSS'] else False
    return result[(result.membership!='retained')|result.rating_changed|result.kev_change.ne('')|result.epss_moved|result.epss_coverage_changed].rename_axis('cve_id').reset_index()
