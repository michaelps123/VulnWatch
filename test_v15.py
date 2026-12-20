from contextlib import closing
import unittest
import test_snapshots
from vulnerability_data import connect
from signals import signals,members
from briefing import evaluate,matches
from watch_match import preview
from workspace import validate

class VendorTests(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.db=connect(self.new)
        self.addCleanup(self.db.close)
        self.db.executemany("insert into products(cve_id,source_id,role,vendor,product,versions_json,raw_json) values(?,1,'CNA',?,?,'[]','{}')",
            [('a','Mitel','MiCollab'),('b','mitel','micollab'),('c','MITEL','Mi-Collab Plus'),('d','Mitel','Phone'),('d','Other','MiCollab'),('x','Other','Mail')])
        self.rule={'targets':[dict(vendor='Mitel',product='Mi Collab',mode='Contains'),dict(vendor='Other',product='Mail',mode='Exact')]}
    def test_consistent(self):
        f,d,_=signals(self.db)
        p,_=preview(self.db,self.rule)
        for ids in (members(self.db,f,d,self.rule),matches(self.db,d,self.rule),p.CVE):
            self.assertEqual(set(ids),set('abcx'))
        self.assertIn('CVSS Severity',p)
        self.assertEqual(set(p.Product),{'MiCollab','micollab','Mi-Collab Plus','Mail'})
    def test_exact(self):
        f,_=preview(self.db,{'vendor':'MITEL','product':'MICOLLAB'})
        self.assertEqual(set(f.CVE),{'a','b'})
    def test_optional_alert(self):
        for flag in [False,True]:
            with closing(connect(self.old)) as old,closing(connect(self.new)) as new:
                f,*_=evaluate(old,new,{'Example':{'kev':True,'alert_kev':flag}})
                self.assertEqual('KEV addition' in f[f.CVE=='b'].iloc[0].Reasons,flag)
    def test_empty(self):
        for rule in [{'alert_kev':True},{'targets':[dict(vendor='',product='-',mode='Contains')]}]:
            with self.assertRaises(ValueError): validate(rule)
