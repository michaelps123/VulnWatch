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
        return AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
    def test_quick_pick_and_dates(self):
        a=self.app()
        button(a,'Microsoft').click().run()
        self.assertFalse(a.exception)
        self.assertEqual(a.segmented_control[0].value,7)
        self.assertEqual(list(a.segmented_control[0].options),['7 days','14 days','30 days'])
        self.assertEqual(a.dataframe[0].value.CVE.tolist(),['x'])
        a.segmented_control[0].set_value(30).run()
        self.assertEqual(set(a.dataframe[0].value.CVE),{'a','x'})
        self.assertIn('Microsoft',load('watch'))
        self.assertEqual(self.app().segmented_control[0].value,30)
        a.sidebar.radio[0].set_value('Watchlists').run()
        a.sidebar.radio[0].set_value('My Briefing').run()
        self.assertEqual(a.segmented_control[0].value,30)
        a.segmented_control[0].set_value(14).run()
        self.assertEqual(a.dataframe[0].value.CVE.tolist(),['x'])
        with patch.dict(os.environ,VULNWATCH_BEFORE=str(self.old)):
            b=self.app()
            self.assertFalse(b.exception)
            self.assertEqual(b.segmented_control[0].value,14)
            b.segmented_control[0].set_value(30).run()
            self.assertEqual(self.app().segmented_control[0].value,30)
        self.assertEqual(self.app().segmented_control[0].value,30)
    def test_period_validation(self):
        from workspace import briefing_days,set_briefing_days
        for n in [0,1,8,None,'All']:
            with self.assertRaises(ValueError):set_briefing_days(n)
        self.assertEqual(briefing_days(),7)
    def test_cannot_clear_period(self):
        a=self.app()
        button(a,'Microsoft').click().run()
        a.segmented_control[0].set_value(14).run()
        a.segmented_control[0].set_value(None).run()
        self.assertFalse(a.exception)
        self.assertEqual(a.segmented_control[0].value,14)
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
        self.assertEqual((c['schedule'],c['profile']),('Daily','Rolling 30'))
        state=self.new.parent/'state'
        with patch.multiple(m,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json'),patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'save') as save,patch.object(m,'launch') as launch:
            a=self.app()
            self.assertFalse(a.exception)
            button(a,'Build My Briefing').click().run()
            self.assertFalse(a.exception)
            self.assertEqual(save.call_args.args[0]['profile'],'Rolling 30')
            launch.assert_called_once_with('refresh','')
