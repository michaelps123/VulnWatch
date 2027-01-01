import sqlite3
import unittest
import pandas as pd
from kev_analysis import around,pairs,catalog
from probability import compare,scores

class EventTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript("""
        create table sources(kind,snapshot_date,sha256);
        insert into sources values ('EPSS','2026-01-09','a'),('EPSS','2026-01-17','b');
        create table epss(cve_id,observed,model,probability);
        insert into epss values ('A','2026-01-09','v',0),('A','2026-01-17','v',.5),
          ('B','2026-01-17','v',.7);
        create table selected(cve_id,published);
        insert into selected values ('A','2026-01-10');
        """)
        self.k=pd.DataFrame({'cve_id':['A','B','C'],'added':['2026-01-10','2026-01-10','2026-01-17']})

    def test_exact(self):
        e=around(self.db,self.k)
        self.assertEqual(len(e),12)
        self.assertEqual(set(e.status),{'No feed','Beyond latest feed','CVE absent','Observed'})
        self.assertEqual(pairs(e).change_pp.tolist(),[50])
        self.assertTrue(e.loc[e.status!='Observed','probability'].isna().all())

    def test_different_models(self):
        self.db.execute("update epss set model='other' where observed='2026-01-09'")
        self.assertTrue(pairs(around(self.db,self.k)).empty)

    def test_no_feeds(self):
        self.db.execute('delete from sources')
        self.assertTrue(pairs(around(self.db,self.k)).empty)

    def test_cohort(self):
        self.assertTrue(scores(self.db,'2026-01-09','cohort').empty)
        self.assertEqual(scores(self.db,'2026-01-17','cohort').index.tolist(),['A'])

    def test_threshold(self):
        a=pd.Series({'A':0,'B':.1,'C':.2})
        b=pd.Series({'A':.1,'B':.09,'D':.3})
        self.assertEqual(compare(a,b,.1).Crossing.to_dict(),{'A':'Up','B':'Down'})

    def test_ages(self):
        self.db.executescript("""
        create table kev(cve_id,added,vendor,product,source_id);
        create table cves(cve_id,published);
        create table scores(id,cve_id,score,version,severity,provider,role);
        insert into kev select 'A','2026-01-31','','',1 union all select 'B','2026-01-31','','',1
          union all select 'C','2026-01-31','','',1;
        insert into cves values ('A','2026-01-01'),('B','2026-02-01');
        """)
        self.assertEqual(catalog(self.db).age.tolist(),['30–90 days','Before publication','Unknown'])
        self.assertEqual(catalog(self.db,True).cve_id.tolist(),['A'])
