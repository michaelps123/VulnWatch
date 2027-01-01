import os,sqlite3,unittest
from pathlib import Path
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import manager as m,test_snapshots
from watch_match import clause,candidate_clause

class Candidate(unittest.TestCase):
    def test_companies_and_alternatives(self):
        db=sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('create table products(vendor,product)')
        db.executemany('insert into products values(?,?)',[
            ('Microsoft Corporation','Internet Information Services'),('Adobe','Experience Manager Forms'),
            ('Mitel','MiCollab'),('Other','IIS'),('Adobe','MiCollab'),('Other','PHP'),(None,'PHP'),
            ('test','Another Name'),('Mitel',None),('Microsoft','MiCollab')])
        entries=[dict(vendor=v,vendor_mode='Company',mode='Auto',product=p) for v,p in
                 [('Microsoft','IIS'),('Adobe','AEM Forms'),('Mitel','Mi Collab')]]
        for extra in [[],[dict(product='PHP',mode='Auto'),dict(vendor='test',mode='Exact',product='One',aliases=['Another Name'])],
                      [dict(vendor='Microsoft',vendor_mode='Company',mode='Auto')]]:
            def rows(fn):
                condition,args=fn(db,dict(targets=entries+extra))
                return list(db.execute('select rowid from products where '+condition+' order by rowid',args))
            self.assertEqual(rows(clause),rows(candidate_clause))
            self.assertGreaterEqual(len(rows(candidate_clause)),3)

    def test_management_navigation(self):
        test_snapshots.Changes.setUp(self)
        root=self.new.parent/'imported'
        (root/'runs').mkdir(parents=True)
        self.new.rename(root/m.CURRENT)
        state=root.parent/'state'
        with patch.multiple(m,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json',BASE=root.parent),patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'launch') as launch,patch('library_view.usage',return_value=(0,0)) as usage:
            c=dict(m.defaults(),active=str(root),applied={'profile':'Rolling 30'})
            m.atomic(m.BASE/'library.json',{'format':m.FORMAT})
            m.atomic(m.CONFIG,c)
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=40).run()
            app.sidebar.radio[0].set_value('Data Sources & Methodology').run()
            self.assertFalse(app.exception)
            self.assertIn('Refresh While Running',[x.label for x in app.selectbox])
            usage.assert_not_called()
            for section,title in [('Backups','Backup and Recovery'),('Health & History','Activity History'),
                                  ('Storage & Cleanup','Retention and Cleanup'),('Sources & Reports','Analysis Report'),
                                  ('Configuration','Configuration')]:
                app.radio(key='data_section').set_value(section).run()
                self.assertFalse(app.exception)
                self.assertIn(title,[x.value for x in app.subheader])
            usage.assert_called_once()
            launch.assert_not_called()
