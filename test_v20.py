import unittest
from contextlib import closing
import pandas as pd
import test_snapshots
from vulnerability_data import connect
from preview_scores import enrich,lookup_cve
from briefing import evaluate

class BriefingTests(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
    def test_family_sources(self):
        with closing(connect(self.new)) as db:
            db.executemany("""INSERT INTO scores(cve_id,source_id,role,provider,version,score,severity)
                VALUES('a',1,?,?,?,?,'High')""",[('NVD','NVD','3.1',10),('CNA','Example','4.0',7.8)])
            f=enrich(db,pd.DataFrame({'CVE':['a','b'],'KEV':[None,'2026-01-03']}),'2026-01-03')
            self.assertEqual(f['CVSS 3.x'].tolist(),[9,0])
            self.assertEqual(f['CVSS 4.0'][0],7.8)
            self.assertTrue(pd.isna(f['CVSS 4.0'][1]))
            self.assertEqual(f['KEV Status'].tolist(),['Not listed','Listed'])
            self.assertEqual(enrich(db,f,None)['KEV Status'].unique().tolist(),['No catalog'])
    def test_direct_lookup_errors(self):
        with closing(connect(self.new)) as db:
            for value in ['Java','CVE-2026-999999']:
                with self.assertRaises(ValueError): lookup_cve(db,value)
    def test_date_bounds(self):
        with closing(connect(self.old)) as old,closing(connect(self.new)) as new:
            new.execute("update cves set published='2025-12-27' where cve_id='a'")
            new.execute("update cves set published='2025-12-26' where cve_id='c'")
            f,_,b,_,_=evaluate(old,new,{'Example':{'kev':False}},7)
            self.assertEqual(b['window_start'],'2025-12-27')
            self.assertEqual(b['window_end'],'2026-01-02')
            self.assertEqual(set(f[f.Reasons.str.contains('New publication')].CVE),{'a','x'})
