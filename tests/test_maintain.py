from contextlib import closing
import unittest,sqlite3,shutil
from unittest.mock import patch
import test_snapshots
import maintain as m

class Recovery(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.src=self.old.parent/'working'
        self.dest=self.old.parent/'backup'
        self.restore=self.old.parent/'restored'
        (self.src/'runs').mkdir(parents=True)
        (self.src/'local/summaries').mkdir(parents=True)
        for name in m.HISTORY+[m.CURRENT]:
            shutil.copyfile(self.new,self.src/name)
        with closing(sqlite3.connect(self.src/m.PREF)) as c, c:
            c.executescript("create table settings(body);insert into settings values('{}');")
        (self.src/'local/summaries/report.zip').write_bytes(b'example')

    def test_roundtrip(self):
        m.snapshot(self.src,self.dest)
        m.snapshot(self.dest,self.restore,restore=True)
        self.assertEqual(m.files(self.src).keys(),m.files(self.restore).keys())
        with self.assertRaises(FileExistsError): m.snapshot(self.dest,self.restore,restore=True)

    def test_damaged(self):
        m.snapshot(self.src,self.dest)
        (self.dest/m.PREF).write_bytes(b'bad')
        with self.assertRaises(ValueError): m.snapshot(self.dest,self.restore,restore=True)
        self.assertFalse(self.restore.exists())

    def test_wrong_index(self):
        (self.src/m.EVENT).write_text('{"snapshot":[]}')
        with self.assertRaises(ValueError): m.snapshot(self.src,self.dest)
        self.assertFalse(self.dest.exists())

    def test_failed_refresh(self):
        before=m.sha(self.src/m.CURRENT)
        plan=self.old.parent/'plan.json'
        plan.write_text(m.json.dumps(m.freeze(self.src/m.CURRENT)))
        with patch.object(m,'replay',side_effect=ValueError('bad feed')):
            with self.assertRaises(ValueError): m.snapshot(self.src,self.dest,plan=plan)
        self.assertFalse(self.dest.exists())
        self.assertEqual(before,m.sha(self.src/m.CURRENT))

    def test_missing_history(self):
        rows=m.freeze(self.src/m.CURRENT)
        newer=dict(rows[1],snapshot_date='2026-02-01')
        with self.assertRaisesRegex(ValueError,'history'):
            m.validate_change(rows,[rows[0],newer,rows[2]])

    def test_wrong_year(self):
        nvd=dict(kind='NVD',path='/feeds/2025.gz',snapshot_date='2026-03-01')
        with self.assertRaisesRegex(ValueError,'NVD'):
            m.validate_change([nvd],[dict(nvd,path='/feeds/2026.gz')])

    def test_older_feed(self):
        rows=m.freeze(self.src/m.CURRENT)
        with self.assertRaisesRegex(ValueError,'older'):
            m.validate_change(rows,[dict(r,snapshot_date='2025-12-01') for r in rows])

    def test_portable_refresh(self):
        import test_full_build, preserve
        fixture=test_full_build.FullBuild()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        fixture.db.close()
        shutil.copyfile(fixture.path,self.src/m.CURRENT)
        archive=self.old.parent/'archive'
        plan=self.old.parent/'offline.json'
        preserve.save(self.src/m.CURRENT,archive)
        fixture.archive.unlink()
        preserve.rebase(archive,plan)
        m.snapshot(self.src,self.dest,plan=plan)
        self.assertEqual(m.freeze(self.dest/m.CURRENT),m.json.loads(plan.read_text()))

    def test_refresh_index_before_publication(self):
        import test_full_build,event_index
        fixture=test_full_build.FullBuild()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        catalog=fixture.root/"kev.json"
        catalog.write_text(m.json.dumps(dict(dateReleased="2026-12-13",count=1,vulnerabilities=[dict(cveID=test_full_build.A,dateAdded="2026-01-02")])))
        test_full_build.import_kev(fixture.db,catalog)
        fixture.db.close()
        shutil.copyfile(fixture.path,self.src/m.CURRENT)
        with m.closing(m.db(self.src/m.CURRENT)) as conn:
            index=dict(snapshot=m.fingerprint(conn),feeds={},issues=[],nvd=[])
        (self.src/m.EVENT).write_text(m.json.dumps(index))
        plan=self.old.parent/'plan.json'
        rows=m.freeze(self.src/m.CURRENT)
        rows[0]['snapshot_date']='2026-12-14'
        plan.write_text(m.json.dumps(rows))
        with self.assertRaisesRegex(ValueError,'event-cache'):
            m.snapshot(self.src,self.dest,plan=plan)
        self.assertFalse(self.dest.exists())
        m.snapshot(self.src,self.dest,plan=plan,event_cache=self.old.parent/'feeds')
        with m.closing(m.db(self.dest/m.CURRENT)) as conn:
            self.assertEqual(m.json.loads((self.dest/m.EVENT).read_text())['snapshot'],event_index.fingerprint(conn))
