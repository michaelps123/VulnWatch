import unittest,sqlite3
from contextlib import closing
import test_snapshots
from briefing import movements,evaluate
from workspace import validate

class BriefingTests(unittest.TestCase):
    def test_threshold_and_streak(self):
        seq=[(f'2026-01-0{i+1}','v',p) for i,p in enumerate([0,.1,.04,.06,.11,.12])]
        events,rises,score=movements(seq,.1,3,'2026-01-06')
        self.assertEqual([e[0] for e in events],['Up','Down','Up'])
        self.assertEqual((rises,score),(3,.12))
        self.assertEqual(movements(seq,.1,3,'2026-01-07')[1:],(0,None))
    def test_breaks(self):
        days=[('2026-01-01','v',.01),('2026-01-03','v',.2),('2026-01-04','other',.04),('2026-01-05','unknown',.3)]
        self.assertEqual(movements(days,.1,2,'2026-01-05'),([],0,.3))
    def test_settings(self):
        for r in [{'rise_days':2},{'kev':True,'rise_days':1},{'kev':True,'alert_threshold':1.1}]:
            with self.assertRaises(ValueError): validate(r)
        validate({'kev':False,'alert_threshold':.12,'rise_days':4})
    def test_revisions(self):
        test_snapshots.Changes.setUp(self)
        with closing(sqlite3.connect(self.old)) as old,closing(sqlite3.connect(self.new)) as new:
            new.execute("update cves set updated='2026-01-02' where cve_id='d'")
            new.execute("insert into products(cve_id,source_id,role,vendor,product,versions_json,raw_json) values('c',1,'CNA','Example','Browser','[]','{}')")
            f,*_=evaluate(old,new,{'All':{'kev':False},'Listed':{'kev':True}})
            self.assertIn('KEV addition',f[f.CVE=='b'].Reasons.iloc[0])
            self.assertIn('Products revised',f[f.CVE=='c'].Reasons.iloc[0])
            self.assertIn('CVSS revised',f[f.CVE=='d'].Reasons.iloc[0])
            self.assertIn('New publication',f[f.CVE=='x'].Reasons.iloc[0])
            self.assertIn('New to snapshot',f[f.CVE=='y'].Reasons.iloc[0])
            self.assertIn('Left watchlist',f[f.CVE=='e'].Reasons.iloc[0])
