import unittest,tempfile
from datetime import date,timedelta
from pathlib import Path
from urllib.error import HTTPError
from unittest.mock import patch
from contextlib import closing
import feeds24 as feeds,manager as m,briefing,test_snapshots
from vulnerability_data import connect
from profile_guide import pending_profile

class Rollover(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.cfg=dict(m.defaults(),profile='Essential',years=[2025,2026],start='2026-01-01')
    def test_resolution(self):
        c=self.cfg
        self.assertEqual(feeds.nvd_years(c,date(2026,12,31)),[2025,2026])
        self.assertEqual(feeds.nvd_years(c,date(2027,1,1)),[2025,2026,2027])
        self.assertEqual(c['years'],[2025,2026])
        self.assertEqual(feeds.nvd_years(dict(c,profile='Compact'),date(2027,1,1)),[])
        self.assertEqual(feeds.nvd_years(dict(c,auto_year=False),date(2027,1,1)),[2025,2026])
        with patch.object(m,'today',return_value=date(2027,1,1)):
            self.assertTrue(pending_profile(dict(c,applied=dict(c))))
            self.assertEqual(m.required(c)[1]-m.required(dict(c,auto_year=False))[1],45*1024**2)
    def test_new_year_setup_before_first_epss_day(self):
        import profile_guide as guide
        with patch.object(m,'today',return_value=date(2027,1,1)),patch.object(guide,'st'),patch.object(guide,'grid') as grid:
            guide.compare_profiles(m.defaults())
            estimates={row['Profile']:row['Est. new data'] for row in grid.call_args.args[1]}
            self.assertEqual(estimates['Custom'],'By date')
            self.assertNotEqual(estimates['Rolling 30'],'By date')

    def test_legacy(self):
        with patch.object(m,'CONFIG',self.root/'settings.json'),patch.object(m,'today',return_value=date(2027,1,1)):
            for years,enabled in [([2026],True),([2024],False),([],False)]:
                doc=dict(years=years,last='2026-12-31T23:00:00+00:00')
                m.atomic(m.CONFIG,doc)
                self.assertEqual(m.config()['auto_year'],enabled)
                self.assertEqual(m.read(m.CONFIG),doc)
    def acquire(self,code=None,previous=None):
        def fetch(folder,kind,url,name):
            if code and '2027' in name:raise HTTPError(url,code,'test',None,None)
            return dict(kind=kind,path=name)
        with patch.object(feeds,'today',return_value=date(2027,1,1)),patch.object(feeds,'cve',return_value={}),patch.object(feeds,'capture',return_value={}),patch.object(feeds,'refresh_mutable',side_effect=fetch),patch('refresh.freeze',return_value=previous or []):
            rows=feeds.prepare(self.root,dict(self.cfg,active='test'),lambda _:None)
        return [r['path'] for r in rows if r.get('kind')=='NVD']
    def test_unpublished_annual_feed(self):
        self.assertEqual(len(self.acquire(404)),2)
        self.assertEqual(len(self.acquire()),3)
        with self.assertRaises(HTTPError):self.acquire(500)
        with self.assertRaises(HTTPError):self.acquire(404,[dict(kind='NVD',path='nvdcve-2.0-2027.json.gz')])
        self.cfg['years'].append(2027)
        with self.assertRaises(HTTPError):self.acquire(404)
    def test_same_day_nvd(self):
        def fetch(url,p):p.write_bytes(content)
        results=[]
        with patch('acquire.download',side_effect=fetch):
            for content in [b'one',b'one',b'two']:
                results.append(feeds.refresh_mutable(self.root,'NVD','https://example.org/nvd','nvdcve-2.0-2027.json.gz'))
        self.assertEqual(results[0],results[1])
        self.assertNotEqual(results[1]['sha256'],results[2]['sha256'])
        self.assertEqual(Path(results[0]['path']).read_bytes(),b'one')

class ReportingWindows(unittest.TestCase):
    def test_listing_dates(self):
        test_snapshots.Changes.setUp(self)
        end=date(2026,1,7)
        for n in (7,14,30):
            with closing(connect(self.old)) as old,closing(connect(self.new)) as new:
                new.execute("UPDATE sources SET snapshot_date=? WHERE kind='KEV'",(end.isoformat(),))
                new.execute('delete from kev')
                for cid,offset in zip('abcd',[0,n-1,n,-1]):
                    new.execute('insert into kev(cve_id,added,source_id) values(?,?,3)',(cid,(end-timedelta(days=offset)).isoformat()))
                f,_,b,*_=briefing.evaluate(old,new,{'watch':dict(kev=True)},n)
                self.assertEqual(set(f[f.Reasons.str.contains('KEV addition')].CVE),{'a','b'})
                self.assertEqual(b['window_end'],'2026-01-02')
                self.assertEqual(b['kev_end'],'2026-01-07')

    def test_catalog_reconciliation(self):
        from kev_analysis import catalog
        test_snapshots.Changes.setUp(self)
        with closing(connect(self.new)) as db:
            db.execute("insert into kev(cve_id,added,source_id) values('missing','2026-01-04',3)")
            frame=catalog(db)
            self.assertEqual((len(frame),frame.has_cve_record.sum()),(2,1))
            self.assertTrue(frame.loc[frame.cve_id=='missing',['published','score']].isna().all().all())

    def test_first_snapshot_listing_dates(self):
        import onboarding
        from unittest.mock import MagicMock
        test_snapshots.Changes.setUp(self)
        end=date(2026,1,7)
        for n in (7,14,30,None):
            with closing(connect(self.new)) as db,patch.object(onboarding,'st'),patch.object(onboarding.drilldown,'table') as table:
                db.execute("update sources set snapshot_date=? where kind='KEV'",(end.isoformat(),))
                db.execute("update cves set published='2020-01-01'")
                db.execute('delete from kev')
                for cid,offset in zip('abcd',[0,(n or 7)-1,n or 7,-1]):
                    db.execute('insert into kev(cve_id,added,source_id) values(?,?,3)',(cid,(end-timedelta(days=offset)).isoformat()))
                table.return_value.selection.rows=[]
                onboarding.current(db,['list'],{'list':{'kev':True}},'',n,MagicMock())
                self.assertEqual(set(table.call_args.args[0].CVE),set('ab' if n else 'abcd'))

class AppliedCoverage(unittest.TestCase):
    def test_retry_then_remember_new_year(self):
        from unittest.mock import patch
        import operations
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            state=base/'state'
            root=base/'data'/'active'
            (root/'runs').mkdir(parents=True)
            (base/'backups').mkdir()
            with patch.multiple(m,BASE=base,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json'),patch.object(m,'today',return_value=date(2027,1,1)),patch.object(m,'headlines'):
                c=dict(m.defaults(),active=str(root),years=[2026],profile='Essential',start='2026-01-01')
                with m.lock():m.atomic(m.CONFIG,c)
                rows=[dict(kind=k,snapshot_date='2027-01-01',sha256=k) for k in ('CVE','KEV','EPSS')]
                rows.append(dict(kind='NVD',path='nvdcve-2.0-2026.json.gz',sha256='one',snapshot_date='2027-01-01'))
                with patch.object(m,'prepare',return_value=rows),patch.object(m,'freeze',return_value=rows):
                    m.execute('automatic')
                    saved=m.config()
                    self.assertEqual(saved['applied']['years'],[2026])
                    self.assertTrue(pending_profile(saved))
                    self.assertEqual(operations.history()[0]['result'],'Warning')
                    rows.append(dict(kind='NVD',path='nvdcve-2.0-2027.json.gz',sha256='two',snapshot_date='2027-01-01'))
                    m.execute('refresh')
                    saved=m.config()
                    self.assertEqual(saved['years'],[2026,2027])
                    self.assertFalse(pending_profile(saved))
                    self.assertEqual(operations.history()[0]['result'],'Success')
