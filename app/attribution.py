import drilldown
"""Explicit display aliases. Do not infer vendors from assigning or scoring roles."""
import pandas as pd
from trends_analytics import query

ALIASES={'microsoft':'Microsoft','microsoft corporation':'Microsoft','google':'Google','google llc':'Google',
         'adobe':'Adobe','adobe systems incorporated':'Adobe','cisco':'Cisco','cisco systems, inc.':'Cisco'}
UNKNOWN={'','n/a','na','unknown','unspecified','none','not applicable','not specified','-','n.a.'}

def normalize(value):
    name=' '.join((value or '').split())
    key=name.casefold()
    if key in UNKNOWN: return None
    return ALIASES.get(key,name)

def mappings(db,cid):
    f=query(db,'''SELECT vendor,product,role,provider,versions_json,raw_json,source_id FROM products
                  WHERE cve_id=? ORDER BY vendor,product,id''',(cid,))
    f.insert(0,'vendor_group',f.vendor.map(normalize).fillna('Unspecified'))
    return f

def vendor_counts(db,group=True):
    db.create_function('vendor_name',1,normalize,deterministic=True)
    expr='vendor_name(a.vendor)' if group else "CASE WHEN vendor_name(a.vendor) IS NOT NULL THEN a.vendor END"
    result=query(db,f"""SELECT {expr} vendor,count(distinct a.cve_id) cves,
            count(distinct a.vendor) source_names,count(distinct c.cna) assigning_organizations
            FROM selected c JOIN products a USING(cve_id) GROUP BY 1 ORDER BY 2 DESC,1""")
    return result[result.vendor.notna()].copy(),int(result.loc[result.vendor.isna(),'cves'].sum())

def attribution_rows(db,vendor,group):
    db.create_function('vendor_name',1,normalize,deterministic=True)
    expr='vendor_name(a.vendor)' if group else 'a.vendor'
    return query(db,f"""SELECT a.vendor source_vendor,a.product,c.cna assigned_by,a.provider mapping_provider,
        a.role mapping_role,count(distinct a.cve_id) cves FROM selected c JOIN products a USING(cve_id)
        WHERE {expr}=? GROUP BY 1,2,3,4,5 ORDER BY 6 DESC,1,2,3""",(vendor,))

def vendor_panel(db,download,filters):
    import streamlit as st
    st.caption('Vendor names come from affected entries, while assigning organizations and score providers are tracked separately.')
    group=filters.toggle('Group Known Vendor Aliases',value=True)
    vendors,unknown=vendor_counts(db,group)
    st.caption(f'{unknown:,} selected CVEs have at least one unspecified vendor entry, excluded from these rankings.')
    drilldown.table(vendors.head(200),hide_index=True,order='cves ↓ · vendor ↑')
    download('Download vendor counts',vendors,'vendors.csv')
    with st.expander('Vendor Grouping Rules'):
        st.caption('Grouping trims whitespace and combines these reviewed aliases without changing source records or exact vendor filters.')
        drilldown.table(pd.DataFrame(ALIASES.items(),columns=['Name after case folding','Display group']),hide_index=True)
    if not vendors.empty:
        name=st.selectbox('Inspect Vendor Attribution',vendors.vendor.tolist(),index=None,placeholder='Choose a vendor')
        if name:
            evidence=attribution_rows(db,name,group)
            st.caption('One CVE may appear under multiple products or mapping providers.')
            drilldown.table(evidence.head(500),hide_index=True,order='cves ↓')
            download('Download attribution evidence',evidence,'attribution.csv')
