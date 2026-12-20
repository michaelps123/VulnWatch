import io,json,unittest
from unittest.mock import patch
import pandas as pd
from test_full_build import A,B
import test_full_build as fixtures
from vulnerability_data import connect,import_epss,import_nvd,sha
from refresh import freeze,replay
from acquire import capture
from nvd_stream import records
from epss_cache import prepare
from trends_analytics import epss_summary,manifest

class Refresh(unittest.TestCase):
    setUp=fixtures.FullBuild.setUp
    tearDown=fixtures.FullBuild.tearDown
    epss_file=fixtures.FullBuild.epss_file

    def test_chunk_boundary(self):
        item={'cve':{'id':A,'notes':'a'*140000+'é]}' }}
        payload=json.dumps({'vulnerabilities':[item],'totalResults':1})
        self.assertEqual(list(records(io.StringIO(payload),{})),[item])
        for bad in (payload[:-2],payload+'x',payload.replace('Results": 1','Results": 2')):
            with self.assertRaises(ValueError): list(records(io.StringIO(bad),{}))

    def test_nvd_rollback(self):
        path=self.root/'year.json'
        for ids in ([A,A],[A]):
            path.write_text(json.dumps({'totalResults':2,'vulnerabilities':[{'cve':{'id':i}} for i in ids]}))
            with self.assertRaises(ValueError): import_nvd(self.db,path,'2026-01-01')
            self.assertEqual(self.db.execute('select count(*) from sources').fetchone()[0],1)

    def test_cached_thresholds(self):
        import_epss(self.db,self.epss_file('2026-01-31',[(A,.1),(B,.8)]))
        thresholds=[0,.1,.2,.8,1]
        expected=[epss_summary(self.db,t) for t in thresholds]
        prepare(self.db)
        for t,frame in zip(thresholds,expected):
            pd.testing.assert_frame_equal(frame,epss_summary(self.db,t))
        import_epss(self.db,self.epss_file('2026-02-28',[(A,0)]))
        self.assertEqual(len(epss_summary(self.db)),2)

    def test_capture(self):
        path=self.epss_file('2026-01-31',[(A,.1)])
        args=(self.root/'new','EPSS','https://example.org/test','feed.csv.gz','2026-01-31')
        with patch('acquire.download',side_effect=lambda url,p:p.write_bytes(path.read_bytes())) as get:
            row=capture(*args)
            self.assertEqual(row,capture(*args))
            self.assertEqual(get.call_count,1)
            (self.root/'new/feed.csv.gz').write_bytes(b'bad')
            with self.assertRaises(ValueError): capture(*args)

    def test_resume(self):
        rows=freeze(self.path)
        for d in ('2025-01-31','2025-02-28'):
            f=self.epss_file(d,[(A,.1)])
            rows.append(dict(kind='EPSS',path=str(f),sha256=sha(f),snapshot_date=d,
                             url='https://example.org/'+d,retrieved_at='2026-01-01T00:00:00Z'))
        plan=self.root/'plan.json'
        plan.write_text(json.dumps(rows))
        target=self.root/'new.sqlite'
        with patch('refresh.import_epss',side_effect=lambda db,p,d:import_epss(db,p,d) if d.endswith('31') else 1/0):
            with self.assertRaises(ZeroDivisionError): replay(plan,target,self.path)
        self.assertFalse(target.exists())
        replay(plan,target,self.path)
        with self.assertRaises(FileExistsError): replay(plan,target,self.path)
        from contextlib import closing
        with closing(connect(target,True)) as db:
            self.assertEqual(freeze(target),rows)
            self.assertEqual(manifest(db).url.iloc[-1],rows[-1]['url'])
            self.assertEqual(len(epss_summary(db)),2)
        f.write_bytes(b'bad')
        with self.assertRaises(ValueError): replay(plan,self.root/'another.sqlite',self.path)
