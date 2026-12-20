import os,sqlite3,unittest
from unittest.mock import patch
from contextlib import closing
import test_snapshots
import manager as m
from streamlit.testing.v1 import AppTest
from workspace import load

def button(app,label):
    return next(b for b in app.button if b.label==label)

class FirstVisit(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        env=patch.dict(os.environ,VULNWATCH_HOME=str(self.new.parent/'settings'),VULNWATCH_DB=str(self.new),VULNWATCH_BEFORE='',VULNWATCH_MANAGED='0')
        env.start()
        self.addCleanup(env.stop)
        with closing(sqlite3.connect(self.new)) as db,db:
            for cid in ['a','x']:
                db.execute("insert into products(cve_id,source_id,role,vendor,product,versions_json,raw_json) values(?,1,'CNA','Microsoft Corporation','Office','[]','{}')",(cid,))
    def app(self):
        return AppTest.from_file('dashboard_full.py',default_timeout=30).run()
    def test_quick_pick_and_dates(self):
        a=self.app()
        button(a,'Microsoft').click().run()
        self.assertFalse(a.exception)
        self.assertEqual(set(a.dataframe[0].value.CVE),{'a','x'})
        a.segmented_control[0].set_value(7).run()
        self.assertEqual(a.dataframe[0].value.CVE.tolist(),['x'])
        self.assertIn('Microsoft',load('watch'))
        self.assertEqual(set(self.app().dataframe[0].value.CVE),{'a','x'})
    def test_unmatched_never_saved(self):
        a=self.app()
        a.text_input(key='starter_vendor').set_value('unmatched')
        button(a,'Create My Watchlist').click().run()
        self.assertFalse(load('watch'))
        self.assertTrue(any('No matches yet' in x.value for x in a.info))
    def test_product_and_search(self):
        a=self.app()
        a.text_input(key='starter_product').set_value('office')
        button(a,'Create My Watchlist').click().run()
        self.assertIn('Office',a.dataframe[0].value['Vendor / Product'].iloc[0])
        next(t for t in a.text_input if t.label=='Find a CVE').set_value('CVE-9999-0000').run()
        self.assertTrue(any('No matching' in i.value for i in a.info))
    def test_fresh_defaults(self):
        c=m.defaults()
        self.assertEqual((c['schedule'],c['profile']),('Manual','Essential'))
        state=self.new.parent/'state'
        with patch.multiple(m,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json'),patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'save') as save,patch.object(m,'launch') as launch:
            a=self.app()
            self.assertFalse(a.exception)
            button(a,'Build My Briefing').click().run()
            self.assertFalse(a.exception)
            self.assertEqual(save.call_args.args[0]['profile'],'Essential')
            launch.assert_called_once_with('refresh','')
