import os,sqlite3,unittest
from unittest.mock import patch
from zipfile import ZipFile
from contextlib import closing
import pandas as pd
from streamlit.testing.v1 import AppTest
from vulnerability_data import connect
import test_snapshots
from workspace import load,save,remove,validate
from signals import signals,members,correlation
from digest import generate,collect

class Personal(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        env=patch.dict(os.environ,VULNWATCH_HOME=str(self.old.parent/'config'),VULNWATCH_DB=str(self.new),VULNWATCH_BEFORE=str(self.old))
        env.start()
        self.addCleanup(env.stop)

    def test_settings(self):
        save('watch','Test',{'kev':False})
        with self.assertRaises(ValueError): save('watch','test',{'kev':True})
        save('watch','Test',{'min_score':0},True)
        self.assertEqual(load('watch')['Test'],{'min_score':0})
        remove('watch','Test')
        self.assertFalse(load('watch'))
        for bad in ({},{'min_epss':2},{'ids':['invalid']}):
            with self.assertRaises(ValueError): validate(bad)

    def test_same_product_and_zero(self):
        with closing(connect(self.new)) as db:
            db.executemany("INSERT INTO products(cve_id,source_id,role,vendor,product,versions_json,raw_json) VALUES ('b',1,'CNA',?,?,'[]','{}')",[('X','A'),('Y','B'),('Y','B')])
            f,d,_=signals(db)
            self.assertEqual(list(members(db,f,d,{'vendor':'y','product':'B','min_score':0})),['b'])
            self.assertEqual(len(members(db,f,d,{'vendor':'X','product':'B'})),0)
            self.assertEqual(list(members(db,f,d,{'min_epss':.1})),['a','x'])

    def test_correlation(self):
        f=pd.DataFrame(dict(score=[1,2,2,4],epss=[.8,.4,.4,None],kev=[0,1,0,1],nvd_score=[3]*4,version=['3.1']*4))
        r,g=correlation(f,{'nvd_version':'3.1'})
        self.assertEqual(r.iloc[0].paired,3)
        self.assertAlmostEqual(r.iloc[0].spearman,-1)
        self.assertTrue(pd.isna(r.iloc[1].pearson))
        self.assertEqual(g.cves.sum(),4)

    def test_membership_and_models(self):
        with closing(connect(self.old)) as a,closing(connect(self.new)) as b:
            b.execute("insert into kev(cve_id,added,source_id) values('x','2026-01-02',3)")
            _,tables=collect(a,b,{'High':{'min_score':9}})
            allrow=tables['summary'].iloc[0]
            self.assertEqual(allrow.kev_added,2)
            self.assertTrue(pd.isna(allrow.epss_moves))
            self.assertEqual(tables['changes_001'].iloc[0].membership,'entered')
            b.execute("delete from kev")
            b.execute("delete from sources where kind='KEV'")
            _,t=collect(a,b,{'Listed':{'kev':True}})
            self.assertEqual(t['summary'].iloc[-1].status,'Missing KEV input')

    def test_digest_reuse(self):
        save('watch','<sample>',{'kev':True})
        p=generate(self.old,self.new)
        self.assertEqual(p,generate(self.old,self.new))
        with ZipFile(p) as z:
            self.assertIn(b'&lt;sample&gt;',z.read('summary.html'))
            self.assertIsNone(z.testzip())
        self.assertNotEqual(p,generate(self.old,self.new,step=2.))

    def test_refresh_summary(self):
        import test_full_build,json,sys,subprocess
        from refresh import freeze
        fixture=test_full_build.FullBuild()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        plan=self.old.parent/'plan.json'
        plan.write_text(json.dumps(freeze(fixture.path)))
        target=self.old.parent/'fresh.sqlite'
        subprocess.run([sys.executable,'refresh.py','replay',str(plan),str(target),'--summarize-from',str(fixture.path)],check=True)
        self.assertTrue(target.exists())
        self.assertEqual(len(list((self.old.parent/'config/summaries').glob('*.zip'))),1)

    def test_dashboard(self):
        app=AppTest.from_file('../app/dashboard_full.py',default_timeout=60).run()
        def act(label):
            next(b for b in app.button if b.label==label).click().run()
            self.assertFalse(app.exception or app.error,(app.exception,app.error))
        app.sidebar.radio[0].set_value('Scoring Variations').run()
        app.radio(key='section').set_value('Cross-Source Analysis').run()
        app.selectbox(key='sev_filter').set_value('Critical')
        app.selectbox(key='corr_version').set_value('4.0')
        next(x for x in app.text_input if x.label=='View name').set_value('Focused')
        act('Save view')
        self.assertIn('Focused',load('view'))
        app.sidebar.radio[0].set_value('Watchlists').run()
        next(x for x in app.text_input if x.label=='Watchlist name').set_value('Focus')
        next(x for x in app.selectbox if x.label=='CVSS Severity').set_value('Critical')
        act('Save watchlist')
        self.assertEqual(load('watch')['Focus'],{'severity':'Critical'})
        act('Load view')
        self.assertEqual(app.sidebar.radio[0].value,'Scoring Variations')
        self.assertEqual(app.radio(key='section').value,'Cross-Source Analysis')
        self.assertEqual(app.selectbox(key='sev_filter').value,'Critical')
        self.assertEqual(app.selectbox(key='corr_version').value,'4.0')
        app.sidebar.radio[0].set_value('Change Intelligence').run()
        act('Generate summary')
