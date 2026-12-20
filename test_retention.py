from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest,sqlite3,os,json
from contextlib import closing
import manager as m,retention as r,incremental as inc
import test_snapshots,test_full_build
from vulnerability_data import sha,import_epss,connect
from refresh import replay,freeze

class Safety(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        state=patch.object(m,'STATE',self.base/'state')
        state.start();self.addCleanup(state.stop)
        self.active=self.base/'data/imported'
        (self.active/'runs').mkdir(parents=True)
        (self.active/'local').mkdir()
        (self.active/m.CURRENT).touch()
        self.c=dict(m.defaults(),active=str(self.active),data=str(self.active.parent),backups=str(self.base/'copies'),keep_snapshots=0,keep_backups=1)

    def make(self,n):
        p=self.active.parent/f'snapshot-20261220-12000{n}-abc123'
        (p/'runs').mkdir(parents=True)
        (p/'settings-owner.txt').write_text(self.active.name)
        (p/m.CURRENT).write_bytes(b'a'*8192)
        r.register(p)
        return p

    def test_protected_and_shared(self):
        a,b=self.make(1),self.make(2)
        (self.active/'runs/before.sqlite').hardlink_to(a/m.CURRENT)
        self.c.update(keep_snapshots=1)
        selected,_,token=r.preview(self.c)
        self.assertEqual(selected,[a])
        self.assertEqual(r.allocated(selected),r.disk_bytes((a/'settings-owner.txt').stat()))
        self.assertEqual(r.remove(self.c,token),1)
        self.assertTrue(b.exists() and (self.active/'local').exists())
        self.assertEqual((self.active/'runs/before.sqlite').stat().st_size,8192)
        self.assertFalse(a.exists())

    def test_changed_after_preview(self):
        a=self.make(1)
        token=r.preview(self.c)[2]
        (a/'private.txt').write_text('keep')
        with self.assertRaises(ValueError):r.remove(self.c,token)
        self.assertTrue(a.exists())

    def test_symlink_substitution(self):
        a=self.make(1)
        token=r.preview(self.c)[2]
        a.rename(self.base/'original')
        try: a.symlink_to(self.active,target_is_directory=True)
        except OSError as exc:
            if getattr(exc,'winerror',None)==1314: self.skipTest('Symlink privilege unavailable')
            raise
        with self.assertRaises(ValueError):r.remove(self.c,token)
        self.assertTrue((self.active/m.CURRENT).exists())

    def test_ignore_older_versions(self):
        p=self.active.parent/'snapshot-20260101-010101-123abc'
        p.mkdir()
        a=self.make(1)
        self.c.update(active=str(a))
        self.assertFalse(r.preview(self.c)[0])

    def test_backup_integrity_gate(self):
        test_snapshots.Changes.setUp(self)
        import shutil
        shutil.copyfile(self.new,self.active/m.CURRENT)
        with closing(sqlite3.connect(self.active/m.m.PREF)) as db:db.execute('create table settings(body)')
        copies=[]
        for i in [1,2]:
            p=self.base/f'copies/backup-20261220-12000{i}-123abc'
            m.m.snapshot(self.active,p);r.register(p);copies.append(p)
        selected,retained,token=r.preview(self.c)
        self.assertEqual(selected,copies[:1])
        self.assertEqual(retained,copies[1:])
        with patch.object(m.m,'check',side_effect=ValueError('damaged')):
            with self.assertRaises(ValueError):r.remove(self.c,token)
        self.assertTrue(copies[0].exists())
        self.assertEqual(r.remove(self.c,token),1)
        self.assertTrue(copies[1].exists())

class RollForward(unittest.TestCase):
    setUp=test_full_build.FullBuild.setUp
    tearDown=test_full_build.FullBuild.tearDown
    epss_file=test_full_build.FullBuild.epss_file
    def test_window(self):
        rows=freeze(self.path)
        for day in ['2026-01-01','2026-01-02','2026-01-03']:
            p=self.epss_file(day,[(test_full_build.A,0.1)])
            rows.append(dict(kind='EPSS',snapshot_date=day,path=str(p),sha256=sha(p)))
        plan=self.root/'plan.json';old=self.root/'old';new=self.root/'new'
        plan.write_text(json.dumps(rows[:3]))
        replay(plan,old,self.path)
        before=sha(old)
        with patch.object(inc,'import_epss',wraps=import_epss) as imported:
            self.assertEqual(inc.update(old,new,[rows[0],*rows[2:]]),1)
            self.assertEqual(imported.call_count,1)
        self.assertEqual(before,sha(old))
        self.assertEqual(freeze(new),[rows[0],*rows[2:]])
        with closing(connect(new,True)) as db:
            self.assertEqual(db.execute('select observed from epss order by observed').fetchall(),[('2026-01-02',),('2026-01-03',)])
        self.assertFalse(inc.compatible(rows,rows[:2]))
