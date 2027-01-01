from contextlib import closing
import os,unittest,json
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import test_snapshots,test_full_build
from trends_analytics import select_cohort,load_selection,snapshot_key,connect,_selection_image
from refresh import freeze,replay

class Cache(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        _selection_image.cache_clear()
    def test_snapshot_filter_and_exact(self):
        for path,sev in [(self.new,None),(self.new,None),(self.old,None),(self.new,'High')]:
            args=('1990-01-01','2030-01-01',None,None,None,sev,None,False)
            with closing(connect(path,True)) as ref,closing(connect(path,True)) as db:
                select_cohort(ref,*args)
                db.execute('BEGIN')
                load_selection(db,snapshot_key(path),args)
                q='select * from selected order by cve_id'
                rows=ref.execute(q).fetchall()
                self.assertEqual(db.execute(q).fetchall(),rows)
                select_cohort(ref,*args,exact_id='a')
                self.assertEqual(ref.execute(q).fetchall(),[x for x in rows if x[0]=='a'])
        self.assertGreaterEqual(_selection_image.cache_info().hits,1)
    def test_direct_link_and_coverage_skip_lists(self):
        with patch.dict(os.environ,VULNWATCH_MANAGED='0',VULNWATCH_DB=str(self.new),VULNWATCH_HOME=str(self.new.parent/'settings')),patch('trends_analytics.filter_values',side_effect=AssertionError),patch('trends_analytics.load_selection',side_effect=AssertionError):
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=20)
            app.query_params['cve']='CVE-2026-12345'
            app.run()
            self.assertFalse(app.exception)
            app.sidebar.radio[0].set_value('Data Sources & Methodology').run()
            self.assertFalse(app.exception)
            self.assertIn('Active Data and Coverage',[s.value for s in app.subheader])
    def test_warning(self):
        import manager as m
        with patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'config',return_value=m.defaults()),patch.object(m,'busy',return_value=False):
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=20).run()
            self.assertFalse(app.exception)
            self.assertTrue(any('10 minutes or more' in s.value for s in app.warning))

class Progress(unittest.TestCase):
    setUp=test_full_build.FullBuild.setUp
    tearDown=test_full_build.FullBuild.tearDown
    def test_progress(self):
        plan=self.root/'plan.json'
        plan.write_text(json.dumps(freeze(self.path)))
        events=[]
        replay(plan,self.root/'staged.sqlite',progress=events.append)
        self.assertIn('Reading CVE records',events)
        self.assertEqual(events[-1],'Checking the completed search database')
