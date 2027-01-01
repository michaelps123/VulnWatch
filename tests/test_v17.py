import unittest
import test_snapshots
from vulnerability_data import connect
from watch_match import preview
from watch_editor import search
from signals import signals,members
from briefing import matches

class EntryTests(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.db=connect(self.new)
        self.addCleanup(self.db.close)
        self.db.executemany("insert into products(cve_id,source_id,role,vendor,product,versions_json,raw_json) values(?,1,'CNA',?,?,'[]','{}')",
            [('a','Microsoft Corporation','IIS Server'),('b','Microsoft','II-S'),('c','Apple','Tool'),('a','Apple','Tool'),('x','Microsoft Research','IIS')])
        self.row=dict(vendor='microsoft',vendor_mode='Company',product='IIS',mode='Auto')
    def test_company(self):
        f,_=preview(self.db,{'targets':[self.row]})
        self.assertEqual(f.CVE.tolist(),['a'])
        self.assertEqual(set(search(self.db,'','iis').Product),{'IIS','IIS Server'})
    def test_filters(self):
        rule={'targets':[dict(self.row,filters={'min_score':8,'min_epss':.1,'kev':False}),
                         dict(vendor='apple',product='',mode='Contains',filters={'severity':'Unscored'})]}
        f,d=preview(self.db,rule)
        self.assertEqual(set(zip(f.CVE,f.Vendor)),{('a','Microsoft Corporation'),('c','Apple')})
        frame,dates,_=signals(self.db)
        self.assertEqual(set(members(self.db,frame,dates,rule)),{'a','c'})
        self.assertEqual(matches(self.db,d,rule),{'a','c'})
        rule['severity']='Unscored'
        self.assertEqual(preview(self.db,rule)[0].CVE.tolist(),['c'])
    def test_exact(self):
        self.assertTrue(preview(self.db,{'targets':[dict(self.row,vendor_mode='Exact')]})[0].empty)
