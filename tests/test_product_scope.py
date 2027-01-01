import unittest
from vulnerability_data import connect
from briefing import evaluate,visible_changes
import test_snapshots

class ProductScope(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.left,self.right=connect(self.old),connect(self.new)
        for db in (self.left,self.right):self.addCleanup(db.close)
        self.left.execute("DELETE FROM scores WHERE cve_id='c'")
        self.right.execute("UPDATE kev SET added='2026-01-02' WHERE cve_id='b'")
    def add(self,db,v,p,versions='[]',cid='c'):
        db.execute("""insert into products(cve_id,source_id,role,vendor,product,versions_json,raw_json)
                   values(?,1,'CNA',?,?,?,'{}')""",(cid,v,p,versions))
    def test_scope_and_versions(self):
        for db,version in [(self.left,'1'),(self.right,'2')]:
            self.add(db,'Example','SQL Server 2017')
            self.add(db,'Example','SQL Server 2025','[{"version":"'+version+'"}]')
            self.add(db,'Other','PHP')
        rules={p:dict(targets=[dict(product=p,mode='Auto')]) for p in ['PHP','SQL Server 2017','SQL Server']}
        f,*_=evaluate(self.left,self.right,rules,7)
        self.assertEqual(list(f.Watchlist),['SQL Server'])
        self.assertIn('2025',f.ProductChange.iloc[0])
        self.assertNotIn('2017',f.ProductChange.iloc[0])
        self.assertEqual(f.Reasons.iloc[0],'Versions revised')
        visible,hidden=visible_changes(f,False,False)
        self.assertTrue(visible.empty)
        self.assertEqual(hidden,1)
        self.assertEqual(len(visible_changes(f,False,True)[0]),1)
    def test_duplicates_case_order(self):
        self.add(self.left,'Example','PHP','[{"version":"1","status":"affected"},{"version":"2"}]')
        for _ in range(2):self.add(self.right,'example','php','[{"version":"2"},{"status":"affected","version":"1"}]')
        f,*_=evaluate(self.left,self.right,{'PHP':{'product':'PHP'}},7)
        self.assertTrue(f.empty)
    def test_material_changes_survive(self):
        for cid in ['b','d']:
            for db,value in [(self.left,'1'),(self.right,'2')]:
                self.add(db,'Example','Server','[{"version":"'+value+'"}]',cid)
        f,*_=evaluate(self.left,self.right,{'Test':{'vendor':'Example'}},7)
        visible,count=visible_changes(f,False,False)
        self.assertEqual(count,0)
        self.assertIn('KEV addition',visible[visible.CVE=='b'].Reasons.iloc[0])
        self.assertIn('CVSS revised',visible[visible.CVE=='d'].Reasons.iloc[0])
