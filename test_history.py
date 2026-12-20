import unittest,sqlite3,shutil
from io import BytesIO
from zipfile import ZipFile
import pandas as pd
import test_snapshots
from history import streaks,inventory,consolidate,catalogs
from history_report import package

def obs(day,values,model='A'):
    return f'2026-01-{day:02}',model,pd.Series(values,dtype=float)

class History(unittest.TestCase):
    setUp=test_snapshots.Changes.setUp

    def test_streak_boundaries(self):
        events=[obs(i+1,dict(up=.1*i,down=.9-.1*i,flat=.1)) for i in range(4)]
        f,d=streaks(events)
        self.assertEqual(d.iloc[-1][['rising','falling','elevated']].tolist(),[1,1,3])
        self.assertEqual(f.set_index('cve_id').loc['up','net_pp'],30)
        self.assertEqual(f.set_index('cve_id').loc['down','net_pp'],-30)
        self.assertEqual(len(streaks(events[:3])[0]),2)

    def test_resets(self):
        start=[obs(i,{'x':i/10}) for i in range(1,4)]
        for end in [obs(5,{'x':.5}),obs(4,{'x':.5},'B'),obs(4,{}),obs(4,{'x':.5},'unknown')]:
            f,_=streaks(start+[end])
            self.assertTrue(f.empty)
        f,_=streaks(start+[obs(4,{'x':.3})])
        self.assertEqual(f.iloc[0].up_steps,0)
        self.assertEqual(f.iloc[0].net_pp,0)

    def test_missing_id(self):
        events=[obs(1,{'x':.2}),obs(2,{'y':.3}),obs(3,{'x':.4}),obs(4,{'x':.5})]
        self.assertTrue(streaks(events)[0].empty)

    def test_catalog_return(self):
        feeds={'2026-01-01':(self.old,''),'2026-01-02':(self.new,''),'2026-01-04':(self.old,'')}
        k,c=catalogs(feeds)
        self.assertEqual(k[k.cve_id=='a'].change.tolist(),['removed','re-added'])
        self.assertEqual(len(c),3)

    def test_conflicting_inputs(self):
        with self.assertRaises(ValueError):inventory([self.new,self.old])
        with self.assertRaises(ValueError):inventory([self.old,self.old])
        with sqlite3.connect(self.new) as db:
            db.execute("update sources set snapshot_date='2026-01-01',sha256='different' where kind='KEV'")
        db.close()
        with self.assertRaises(ValueError):inventory([self.old,self.new])

    def test_report(self):
        m,d=consolidate([self.old,self.new])
        self.assertEqual(d['intervals'].iloc[0].band_changes,1)
        self.assertEqual(d['absent_cves'].iloc[0].state,'unresolved')
        self.assertEqual(d['window'].iloc[0].published_in_window,1)
        with ZipFile(BytesIO(package(m,d))) as z:
            self.assertIsNone(z.testzip())
            self.assertIn('sources.csv',z.namelist())
            self.assertIn(b'Preferred CVSS revisions',z.read('report.html'))
