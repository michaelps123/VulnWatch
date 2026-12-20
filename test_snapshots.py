import json,sqlite3,tempfile,unittest
from pathlib import Path
from snapshots import compare,summary,bundle
from vulnerability_data import SCHEMA,severity
from zipfile import ZipFile
from io import BytesIO

class Changes(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old,self.new=[Path(tmp.name)/name for name in ['old','new']]
        for i,path in enumerate((self.old,self.new)):
            db=sqlite3.connect(path)
            db.executescript(SCHEMA)
            day=['2026-01-01','2026-01-03'][i]
            for sid,k in enumerate(['CVE','EPSS','KEV'],1):
                db.execute("insert into sources values(?,?,?, ?,?,?,'{}')",(sid,k,'file',str(sid),day,day))
            for cid in ('abcdxy' if i else 'abcde'):
                pub='2026-01-01' if cid=='x' else '2025-12-15'
                db.execute('insert into cves(cve_id,published,source_id) values(?,?,1)',(cid,pub))
            for cid,n in ({'a':9,'b':0,'d':5} if i else {'a':8,'c':0,'d':5}).items():
                v='4.0' if i and cid=='d' else '3.1'
                db.execute("insert into scores(cve_id,source_id,role,version,score,severity) values(?,1,'CNA',?,?,?)",(cid,v,n,severity(n)))
            db.execute("insert into kev(cve_id,added,source_id) values(?,?,3)",('ab'[i],day))
            for cid,p in ({'a':.1,'b':.05,'x':.9} if i else {'a':0,'b':.1,'e':.7}).items():
                db.execute("insert into epss values(?,?,?,?,NULL,2)",(cid,day,str(i),p))
            db.commit()
            db.close()

    def test_deltas(self):
        info,out=compare(self.old,self.new)
        s=summary(info,out)
        self.assertEqual(s['publications'],{'new publication':1,'backfill':1})
        self.assertEqual(s['absent_cves'],1)
        self.assertEqual(s['severity_band_changes'],1)
        self.assertEqual(s['scores'],{'revised score':1,'first score':1,'lost score':1,'provider or version changed':1})
        self.assertEqual(s['kev'],{'added':1,'removed':1})
        self.assertEqual(s['threshold_crossings'],{'up':1,'down':1})
        self.assertEqual(s['epss'],{'up':1,'down':1,'entered':1,'exited':1})
        self.assertEqual(info['models'],['0','1'])
        self.assertEqual(out['epss'].delta_pp.isna().sum(),2)
        with ZipFile(BytesIO(bundle(info,out))) as z:
            self.assertEqual(json.loads(z.read('summary.json')),s)
    def test_identity(self):
        info,out=compare(self.old,self.old)
        for t in ['publications','scores','kev','absent_cves']: self.assertTrue(out[t].empty)
        self.assertEqual(summary(info,out)['epss'],{'unchanged':3})
    def test_reverse(self):
        with self.assertRaises(ValueError): compare(self.new,self.old)
        with self.assertRaises(ValueError): compare(self.old,self.new,1.1)
        with self.assertRaises(ValueError): compare(self.old,self.new,old_day='2025-01-01')
    def test_missing(self):
        db=sqlite3.connect(self.new)
        db.execute('delete from sources where id>1')
        db.commit()
        db.close()
        info,out=compare(self.old,self.new)
        self.assertNotIn('kev',out)
        self.assertNotIn('epss',out)
        self.assertTrue(out['coverage'].set_index('source').loc[['EPSS','KEV'],'change_pp'].isna().all())
