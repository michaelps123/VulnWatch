import unittest,sqlite3,os,tempfile,json
from contextlib import closing
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import manager as m, feeds24, test_snapshots
from watch_match import preview
from watch_editor import search
from trends_analytics import select_cohort
from briefing import evaluate
from workspace import validate
from vulnerability_data import connect

class ProductNames(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.db=connect(self.new)
        self.addCleanup(self.db.close)
        self.db.executemany("""INSERT INTO products(cve_id,source_id,role,vendor,product,versions_json,raw_json)
          VALUES(?,1,'CNA',?,?,'[]','{}')""",[
            ('a','Adobe','Adobe Experience Manager Forms Cloud Service'),
            ('a','Adobe','Adobe Experience Manager Forms 6.5 (OSGi)'),
            ('b','Adobe','AEM Forms JEE'),
            ('c','Adobe','AEM 6.5 LTS Forms JEE'),
            ('d','Other','Experience Manager Forms'),
            ('d','Adobe','XAEMX'),('x','Adobe','Adobe Experience Manager'),
            ('y','Microsoft Corporation','Internet Information Services')])
    def find(self,p,mode='Auto',**kwargs):
        return set(preview(self.db,dict(targets=[dict(product=p,mode=mode,**kwargs)]))[0].CVE)
    def test_adobe_family(self):
        self.assertEqual(self.find('aem'),set('abcx'))
        self.assertEqual(self.find('Adobe Experience Manager'),set('abcx'))
        self.assertEqual(self.find('aem Forms'),set('abc'))
        self.assertEqual(self.find('Adobe Experience Manager Forms'),set('abc'))
        self.assertEqual(self.find('AEM','Whole Word'),set('bc'))
        self.assertFalse(self.find('AEM','Exact'))
        self.assertEqual(self.find('AEM',filters={'severity':'Critical'}),{'a'})
    def test_custom_alternatives(self):
        self.assertEqual(self.find('Tools',aliases=['XAEMX','AEM Forms JEE'],vendor='Adobe'),{'b','d'})
        with self.assertRaises(ValueError):validate(dict(targets=[dict(vendor='Adobe',mode='Auto',aliases=['AEM'])]))
    def test_catalog_and_analysis(self):
        self.assertEqual(self.find('iis'),{'y'})
        self.assertEqual(len(search(self.db,'Adobe','aem Forms')),4)
        select_cohort(self.db,'2025-01-01','2026-01-02',product='aem Forms',auto_product=True)
        self.assertEqual({r[0] for r in self.db.execute('select cve_id from selected')},set('abc'))
    def test_score_at_window_end(self):
        self.db.execute("insert into sources values(4,'EPSS','file','test','2026-01-02','2026-01-02','{}')")
        self.db.execute("insert into epss values('a','2026-01-02','1',0.24,NULL,4)")
        with closing(connect(self.old)) as left:
            f,_,b,*_=evaluate(left,self.db,{'Test':{'targets':[{'product':'AEM Forms','mode':'Auto'}]}},7)
        self.assertEqual(b['score_day'],'2026-01-02')
        self.assertEqual(float(f[f.CVE=='a'].EPSS.iloc[0]),.24)
        self.assertTrue(f[f.CVE=='b'].EPSS.isna().all())

class Updates(unittest.TestCase):
    def test_retry_and_manual(self):
        now=datetime.now(timezone.utc)
        c=dict(m.defaults(),active='data',last=now.isoformat())
        self.assertEqual(c['schedule'],'Daily')
        self.assertFalse(m.due(c,now))
        self.assertTrue(m.due(c,now+timedelta(days=1)))
        c['attempt']=(now+timedelta(days=1)).isoformat()
        self.assertFalse(m.due(c,now+timedelta(hours=26)))
        self.assertTrue(m.due(c,now+timedelta(hours=27)))
        self.assertIsNone(m.next_check(dict(c,schedule='Manual')))
        self.assertEqual(m.next_check(dict(c,schedule='Weekly')),now+timedelta(days=7))
    def test_same_day_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            def fetch(url,path):
                path.write_text(json.dumps(dict(dateReleased='2026-01-01',count=i)))
            with patch('acquire.download',side_effect=fetch) as download:
                checks=[]
                for i in (1,1,2):
                    checks.append(feeds24.refresh_mutable(Path(tmp),'KEV','https://example.org/kev','kev.json'))
                self.assertEqual(download.call_count,3)
                self.assertEqual(checks[0],checks[1])
                self.assertNotEqual(checks[0]['path'],checks[2]['path'])
                self.assertEqual(json.loads(Path(checks[0]['path']).read_text())['count'],1)
    def test_sidebar(self):
        test_snapshots.Changes.setUp(self)
        state=self.new.parent/'state'
        root=self.new.parent/'imported'
        (root/'runs').mkdir(parents=True)
        self.new.rename(root/m.CURRENT)
        with patch.multiple(m,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json'),patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'launch') as launch:
            m.atomic(m.CONFIG,dict(m.defaults(),active=str(root)))
            a=AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
            self.assertFalse(a.exception)
            a.button(key='quick_refresh').click().run()
            launch.assert_called_once_with('refresh')
            with m.lock(): a.run()
            self.assertTrue(a.button(key='quick_refresh').disabled)
