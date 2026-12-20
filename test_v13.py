import unittest,gzip,tempfile
from pathlib import Path
import pandas as pd
from event_view import transitions
from event_index import daily
from kev_analysis import around
import sqlite3

class DailyTests(unittest.TestCase):
    def frame(self):
        return pd.DataFrame(dict(cve_id=['A']*5,offset=[-2,-1,0,1,2],target=list('abcde'),
                                 model=['m']*5,probability=[0,.1,.05,.15,.1]))
    def test_equality_and_periods(self):
        x=transitions(self.frame(),.1)
        self.assertEqual(list(x.crossing),['Up','Down','Up','None'])
        self.assertEqual(list(x.period),['Before','Listing day','After','After'])
    def test_missing(self):
        f=self.frame()
        f.loc[1,'probability']=None
        self.assertEqual(list(transitions(f,.1).offset),[1,2])
        self.assertEqual(list(transitions(f.drop(index=1),.1).offset),[1,2])
    def test_model(self):
        f=self.frame()
        f.loc[1,'model']='unknown'
        f.loc[3:,'model']='new'
        self.assertEqual(list(transitions(f,.1).offset),[2])
    def test_daily_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'test.gz'
            with gzip.open(p,'wt') as out:
                out.write('#model_version:m,score_date:2026-01-01\ncve,epss,percentile\nA,0,0\nB,.5,.9\n')
            self.assertEqual(daily(p,'2026-01-01',{'A'})['values'],{'A':0})
            with self.assertRaises(ValueError): daily(p,'2026-01-02',{'A'})
    def test_supplement(self):
        db=sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('create table sources(kind,snapshot_date,sha256)')
        extra={'2026-01-01':dict(source={'sha256':'x'},model='m',values={'A':0})}
        k=pd.DataFrame(dict(cve_id=['A','B'],added=['2026-01-01']*2))
        e=around(db,k,extra,[0])
        self.assertEqual(e.status.tolist(),['Observed','CVE absent'])
        self.assertEqual(e.sha256.tolist(),['x','x'])
