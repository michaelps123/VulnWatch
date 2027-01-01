import os
import unittest
from unittest.mock import patch
from pathlib import Path
import pandas as pd
from streamlit.testing.v1 import AppTest
import test_snapshots
import manager as m
from profile_guide import active_profile,pending_profile,PROFILES
from chart_coverage import four_dates,kev_summary,individual
from plotly.graph_objects import Figure

class Profiles(unittest.TestCase):
    def test_pending_and_restored(self):
        c=dict(m.defaults(),profile='Standard',years=[2024],auto_year=False)
        self.assertEqual(set(m.PROFILES),set(PROFILES))
        self.assertEqual(active_profile(c),'Imported or restored')
        c['applied']=dict(profile='Essential',years=c['years'])
        self.assertEqual(active_profile(c),'Essential')
        self.assertEqual(pending_profile(c),'Standard')
        c['applied']['profile']='Standard'
        self.assertFalse(pending_profile(c))
        c['years']=[]
        self.assertTrue(pending_profile(c))

    def test_profile_shortcut(self):
        test_snapshots.Changes.setUp(self)
        root=self.new.parent/'imported'
        (root/'runs').mkdir(parents=True)
        self.new.rename(root/m.CURRENT)
        state=root.parent/'state'
        with patch.multiple(m,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json'),patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'launch') as launch:
            c=dict(m.defaults(),profile='Standard',active=str(root),applied={'profile':'Essential'})
            m.atomic(m.CONFIG,c)
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=45).run()
            self.assertTrue(any('Data Profile · Essential' in x.value for x in app.sidebar.markdown))
            self.assertTrue(any('Next refresh · Standard' in x.value for x in app.sidebar.caption))
            app.button(key='profile_guide').click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.title[0].value,'Data Sources & Methodology')
            self.assertTrue(any(t.value.shape[0]==len(PROFILES) for t in app.table))
            launch.assert_not_called()
            self.assertEqual(m.config()['applied']['profile'],'Essential')

class Coverage(unittest.TestCase):
    def setUp(self):
        self.e=pd.DataFrame([dict(cve_id=cid,offset=d,model='one',probability=.02,added='2026-01-10',
            target='2026-01-10') for cid in ['A','B'] for d in [-7,-1,0,7]])
    def test_comparable_only(self):
        self.assertEqual(len(four_dates(self.e)),8)
        self.e.loc[0,'model']='two'
        self.assertEqual(set(four_dates(self.e).cve_id),{'B'})
        self.e.loc[5,'probability']=None
        self.assertTrue(four_dates(self.e).empty)
    @patch('chart_coverage.st')
    def test_checkpoints(self,ui):
        kev_summary(self.e.iloc[[3,7]],2)
        ui.plotly_chart.assert_not_called()
        ui.dataframe.assert_called_once()
        kev_summary(self.e,2)
        fig=ui.plotly_chart.call_args.args[0]
        self.assertEqual(list(fig.data[0].x),[-7,-1,0,7])
        self.assertEqual(fig.data[0].type,'scatter')
    @patch('chart_coverage.st')
    def test_cve_dates(self,ui):
        f=pd.DataFrame({'observed':['2026-12-01','2026-12-02','2026-12-03'],'probability':[0,.1,.2],'model':['v']*3})
        individual(f.head(1),Figure(),'a')
        ui.metric.assert_called_once()
        individual(f.head(2),Figure(),'a')
        ui.dataframe.assert_called_once()
        ui.plotly_chart.assert_not_called()
        individual(f,Figure(),'a')
        ui.plotly_chart.assert_called_once()

class DashboardDates(unittest.TestCase):
    def test_one_two_three_dates(self):
        from contextlib import closing
        import sqlite3,json
        test_snapshots.Changes.setUp(self)
        with patch.dict(os.environ,VULNWATCH_MANAGED='0',VULNWATCH_DB=str(self.new),VULNWATCH_HOME=str(self.new.parent/'local'),VULNWATCH_BEFORE=''):
            for days in [1,2,3]:
                with closing(sqlite3.connect(self.new)) as db:
                    if days>1:
                        d='2026-01-0'+str(4-days)
                        db.execute("insert into sources values(?,'EPSS','file',?,?,?,'{}')",(days+2,d,d,d))
                        db.execute("insert into epss values('a',?,'1',.05,NULL,?)",(d,days+2))
                    db.execute("""update sources set details='{"model":"1"}' where kind='EPSS'""")
                    db.commit()
                a=AppTest.from_file('../app/dashboard_full.py',default_timeout=45).run()
                a.sidebar.radio[0].set_value('Exploitation Probability (EPSS)').run()
                self.assertFalse(a.exception)
                titles=[s.value for s in a.subheader]
                self.assertEqual('CVEs at or Above the Threshold' in titles,days==3)
                self.assertEqual('Counts at or Above the Threshold' in titles,days==2)
                if days==1:
                    self.assertEqual(len(a.get('plotly_chart')),1)
                    self.assertEqual(json.loads(a.get('plotly_chart')[0].proto.spec)['data'][0]['type'],'bar')
                if days==3:
                    axes=[json.loads(t.proto.spec)['layout']['xaxis'] for t in a.get('plotly_chart')]
                    self.assertTrue(any(x.get('tickformat')=='%b %d\n%Y' for x in axes))
