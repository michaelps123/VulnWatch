import csv,gzip,json,tempfile,unittest,sqlite3
from pathlib import Path
from zipfile import ZipFile
from contextlib import closing
import pandas as pd
from vulnerability_data import build,connect,import_kev,import_epss,import_nvd,month_ends
from trends_analytics import select_cohort,monthly,versions,available_versions,pair_scores,pair_summary,kev_cohorts,epss_summary,annual_aligned

A='CVE-2025-1001'; B='CVE-2026-1002'; C='CVE-2026-1003'
def metric(v,n): return {v:{'baseScore':n,'vectorString':'example-vector'}}
def rec(cid,pub,metrics,adp=None):
    return {'cveMetadata':{'cveId':cid,'state':'PUBLISHED','datePublished':pub,'assignerShortName':'Example CNA'},'containers':{'cna':{'providerMetadata':{'shortName':'Example CNA'},'metrics':metrics,'affected':[{'vendor':'Example','product':'A','versions':[{'version':'1','status':'affected'}]},{'vendor':'Example','product':'B'}]},'adp':adp or []}}

class FullBuild(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.archive=self.root/'cves.zip'; self.path=self.root/'test.sqlite'
        with ZipFile(self.archive,'w') as z:
            for r in [rec(A,'2025-01-03',[metric('cvssV3_1',8.8),metric('cvssV4_0',9.1)],[{'providerMetadata':{'shortName':'CISA-ADP'},'metrics':[metric('cvssV3_1',9.8)]}]),rec(B,'2026-01-03',[metric('cvssV3_1',0),metric('cvssV4_0',11)]),rec(C,'2026-02-01',[])]:
                z.writestr(r['cveMetadata']['cveId']+'.json',json.dumps(r))
            z.writestr('CVE-2026-1004.json',json.dumps({'cveMetadata':{'cveId':'CVE-2026-1004','state':'REJECTED'}}))
        self.stats=build(self.archive,self.path,'2026-12-13'); self.db=connect(self.path)
        select_cohort(self.db,'2025-01-01','2026-10-31')
    def tearDown(self): self.db.close(); self.tmp.cleanup()
    def test_normalization(self):
        self.assertEqual(self.stats['published'],3); self.assertEqual(self.stats['nonpublished'],1); self.assertEqual(self.stats['invalid_scores'],1)
        self.assertEqual(self.stats['score_rows'],4); self.assertEqual(self.stats['product_rows'],6)
        m=monthly(self.db); self.assertEqual(m['count'].sum(),3); self.assertEqual(set(m.severity),{'Critical','None','Unscored'})
        self.assertEqual(self.db.execute('SELECT score FROM preferred WHERE cve_id=?',(A,)).fetchone()[0],9.1)
        self.assertEqual(available_versions(self.db)['count'].sum(),3)
        self.assertEqual(versions(self.db)['count'].sum(),3)
    def test_product_dedup(self):
        select_cohort(self.db,'2025-01-01','2026-10-31',vendor='Example'); self.assertEqual(monthly(self.db)['count'].sum(),3)
        select_cohort(self.db,'2025-01-01','2026-10-31',vendor='Wrong',product='A'); self.assertTrue(monthly(self.db).empty)
    def test_pairing(self):
        f=self.root/'nvd.json'; f.write_text(json.dumps({'vulnerabilities':[{'cve':{'id':A,'metrics':{'cvssMetricV31':[{'source':'nvd@nist.gov','cvssData':{'baseScore':9.8}},{'source':'other','cvssData':{'baseScore':10}}]}}}]}))
        self.assertEqual(import_nvd(self.db,f,'2026-12-19')['score_rows'],1)
        s=pair_summary(pair_scores(self.db,'CNA vs NVD')); self.assertEqual(s['paired'],1); self.assertEqual(s['mean_delta'],1.0); self.assertEqual(s['up_critical'],1); self.assertEqual(s['a_available'],2)
        self.assertEqual(pair_summary(pair_scores(self.db,'CNA v3.1 vs v4.0'))['mean_delta'],.3)
        self.assertEqual(pair_summary(pair_scores(self.db,'CNA vs CISA ADP'))['paired'],1)
    def test_kev(self):
        p=self.root/'kev.json'; p.write_text(json.dumps({'dateReleased':'2026-12-19','count':1,'vulnerabilities':[{'cveID':A,'dateAdded':'2026-03-01'}]}))
        self.assertEqual(import_kev(self.db,p),1); self.assertEqual(kev_cohorts(self.db).catalog_members.sum(),1)
        with self.assertRaises(ValueError): import_kev(self.db,p)
    def epss_file(self,day,values,model='v1'):
        p=self.root/(day+'.csv.gz')
        with gzip.open(p,'wt') as f:
            f.write(f'#model_version:{model},score_date:{day}T00:00:00Z\ncve,epss,percentile\n')
            for cid,p in values: f.write(f'{cid},{p},0.9\n')
        return self.root/(day+'.csv.gz')
    def test_epss(self):
        p=self.epss_file('2025-01-31',[(A,.1),(B,.8)]); import_epss(self.db,p)
        import_epss(self.db,self.epss_file('2026-01-31',[(A,.2),(B,.3)],'v2'))
        f=epss_summary(self.db,.2,'all'); self.assertAlmostEqual(f.iloc[0].expected,.9); self.assertEqual(f.iloc[0].above_threshold,1)
        f=epss_summary(self.db,.2,'cohort'); self.assertAlmostEqual(f.iloc[0].expected,.1); self.assertEqual(f.iloc[0].eligible,1); self.assertEqual(f.iloc[1].eligible,2); self.assertEqual(list(f.model),['v1','v2'])
        with self.assertRaises(ValueError): import_epss(self.db,p)
    def test_invalid_epss_rollback(self):
        p=self.epss_file('2025-01-31',[(A,.1),(B,1.1)])
        with self.assertRaises(ValueError): import_epss(self.db,p)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM epss').fetchone()[0],0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sources WHERE kind='EPSS'").fetchone()[0],0)
    def test_readonly_and_protection(self):
        with self.assertRaises(FileExistsError): build(self.archive,self.path,'2026-12-13')
        with closing(connect(self.path,True)) as db:
            select_cohort(db,'2025-01-01','2026-12-12'); self.assertEqual(monthly(db)['count'].sum(),3)
            with self.assertRaises(sqlite3.OperationalError): db.execute('DELETE FROM cves')
    def test_aligned(self):
        m=monthly(self.db).groupby('month',as_index=False)['count'].sum()
        self.assertEqual(list(annual_aligned(m,'2025-01-01','2026-02-15')['count']),[1,1]); self.assertEqual(list(annual_aligned(m,'2025-01-01','2026-02-28')['count']),[1,2]); self.assertEqual(list(month_ends('2024-02','2024-03')),['2024-02-29','2024-03-31'])
    def test_nested_error(self):
        p=self.root/'nested.zip'
        with ZipFile(p,'w') as z: z.writestr('cves.zip',b'example')
        out=self.root/'bad.sqlite'
        with self.assertRaises(ValueError): build(p,out,'2026-12-13')
        self.assertFalse(out.exists())

if __name__=='__main__': unittest.main()
