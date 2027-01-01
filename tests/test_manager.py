import unittest,tempfile,os
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from datetime import datetime,timezone,timedelta,date
import manager as m
import feeds24 as f
from streamlit.testing.v1 import AppTest

class Tools(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.base=Path(d.name)
        state=self.base/'state'
        for key,val in [('CONFIG',state/'settings.json'),('STATE',state),('STATUS',state/'status.json')]:
            p=patch.object(m,key,val);p.start();self.addCleanup(p.stop)
        self.c=dict(m.defaults(),data=str(self.base/'data'),backups=str(self.base/'backup'))

    def test_welcome(self):
        with patch.dict(os.environ,VULNWATCH_MANAGED='1'):
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
            self.assertFalse(app.exception)
            self.assertTrue(any(b.label=='Build My Dashboard' for b in app.button))
            app.selectbox[0].set_value('Essential').run()
            self.assertEqual(app.metric[0].value,'1')
            self.assertFalse(app.exception)

    def test_days(self):
        end=date(2026,12,19)
        self.assertEqual(f.days('Essential',end),['2026-12-19'])
        dates=f.days('Standard',end)
        self.assertIn('2024-02-29',dates)
        self.assertEqual(len(set(dates)),len(dates))
        self.assertEqual(dates[-90],'2026-09-21')
        self.assertEqual(f.days('Research',end)[0],'2021-04-14')
        self.assertEqual(len(f.days('Custom',end,date(2026,12,17))),3)
        with self.assertRaises(ValueError): f.days('Custom',end,date(2027,1,1))

    def test_schedule(self):
        now=datetime.now(timezone.utc)
        self.c.update(schedule='Daily',active='example',last=(now-timedelta(days=2)).isoformat())
        self.assertTrue(m.due(self.c,now))
        for mode in ['Weekly','Manual']:
            self.assertFalse(m.due(dict(self.c,schedule=mode),now))
        self.assertFalse(m.due(dict(self.c,attempt=now.isoformat()),now))

    def test_rollback(self):
        m.save(self.c)
        with patch.object(m,'refresh',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):m.execute('refresh')
        self.assertFalse(m.config()['active'])
        self.assertEqual(m.read(m.STATUS)['phase'],'error')

    def test_paths(self):
        with self.assertRaises(ValueError):m.save(dict(self.c,backups=self.c['data']+'/backup'))
        with m.lock():self.assertTrue(m.busy())

    def test_recent(self):
        now=datetime.now(timezone.utc)
        data=dict(items=[[(now-timedelta(hours=h)).isoformat()] for h in (-1,1,24,25,48,49)])
        self.assertEqual(len(f.window(data,24,now)),2)
        self.assertEqual(len(f.window(data,48,now)),4)

    def test_legacy_epss(self):
        from vulnerability_data import SCHEMA,import_epss
        import gzip,sqlite3
        path=self.base/'old.csv.gz'
        with gzip.open(path,'wt') as out: out.write('cve,epss\nCVE-2020-5902,0.65117\n')
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript(SCHEMA)
            import_epss(db,path,'2021-04-14')
            self.assertEqual(db.execute('select probability,percentile from epss').fetchone(),(.65117,None))
            with self.assertRaises(ValueError):import_epss(db,path,'2026-01-02')

    def test_automatic_lock(self):
        from launch import tick
        m.atomic(m.CONFIG,dict(self.c,schedule='Daily',active=str(self.base/'active')))
        with patch.object(m,'launch') as launch:
            with m.lock(): tick()
            launch.assert_not_called()
            tick()
            launch.assert_called_once_with('automatic')

    def test_distinct_baselines(self):
        old=self.base/'old'
        (old/'runs').mkdir(parents=True)
        stamps={name:day for name,day in zip([*m.HISTORY,m.CURRENT],['2026-01-01','2026-01-02','2026-01-03'])}
        for name in stamps:(old/name).touch()
        with patch.object(m,'freeze',side_effect=lambda p:[{'snapshot_date':stamps[p.relative_to(old).as_posix()]}]):
            paths=m.baseline(old,[{'snapshot_date':'2026-01-03'}])
            self.assertEqual(paths,[old/k for k in m.HISTORY])

    def test_setup_action_and_saved_paths(self):
        m.save(self.c)
        with patch.dict(os.environ,VULNWATCH_MANAGED='1'),patch.object(m,'launch') as launch:
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
            app.selectbox[0].set_value('Essential').run()
            next(b for b in app.button if b.label=='Build My Dashboard').click().run()
            self.assertFalse(app.exception)
            self.assertEqual(m.config()['profile'],'Essential')
            self.assertEqual(m.config()['data'],self.c['data'])
            launch.assert_called_once_with('refresh','')

    def test_no_switch_on_backup_failure(self):
        old=self.base/'data'/'imported'
        (old/'runs').mkdir(parents=True)
        (old/m.CURRENT).touch()
        c=dict(self.c,active=str(old),profile='Essential')
        Path(c['backups']).mkdir()
        rows=[dict(kind=k,snapshot_date='2026-01-01') for k in ['CVE','KEV','EPSS']]
        def fake_replay(plan,target,progress=None):
            target.parent.mkdir(parents=True,exist_ok=True)
            target.touch()
            Path(str(target)+'.lock').touch()
        with patch.object(m,'prepare',return_value=rows),patch.object(m,'freeze',return_value=[]),patch.object(m,'baseline',return_value=[]),patch.object(m,'replay',side_effect=fake_replay),patch.object(m,'backup',side_effect=OSError('full')):
            with self.assertRaisesRegex(OSError,'full'):m.refresh(c)
        self.assertEqual(c['active'],str(old))
        self.assertEqual(list(old.parent.glob('snapshot-*')),[])

    def test_storage_increases(self):
        profiles=['Essential','Rolling 30','Standard','Research']
        estimates=[m.required(dict(self.c,profile=p)) for p in profiles]
        self.assertLess(estimates[0][2],estimates[1][2])
        self.assertLess(estimates[1][2],estimates[2][2])
        self.assertLess(estimates[2][2],estimates[3][2])
