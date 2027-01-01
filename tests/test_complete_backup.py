import sqlite3, unittest, json
from unittest.mock import patch
from contextlib import closing
import manager, maintain as m
import test_maintain

class BackupOptions(unittest.TestCase):
    def setUp(self):
        test_maintain.Recovery.setUp(self)
        self.base=self.src.parent
        self.raw=self.base/'archive.zip'
        self.raw.write_bytes(b'example data')
        self.digest=m.sha(self.raw)
        for name in [m.CURRENT,*m.HISTORY]:
            with closing(sqlite3.connect(self.src/name)) as con,con:
                con.execute('update sources set path=?,sha256=?',(str(self.raw),self.digest))
        ctx=patch.object(manager,'BASE',self.base)
        ctx.start()
        self.addCleanup(ctx.stop)

    def test_complete_recovery(self):
        m.snapshot(self.src,self.dest,complete=True)
        manifest=m.check(self.dest)
        self.assertEqual(manifest['format'],3)
        archives=[k for k in manifest['files'] if k.startswith('objects/')]
        self.assertEqual(len(archives),1)
        self.raw.write_bytes(b'changed')
        fresh=self.base/'clean'
        fresh.mkdir()
        with patch.object(manager,'BASE',fresh):
            m.snapshot(self.dest,self.restore,restore=True)
            self.assertEqual(m.sha(fresh/archives[0]),self.digest)
            self.assertFalse((fresh/archives[0]).samefile(self.dest/archives[0]))
            self.assertTrue((self.restore/'local/summaries/report.zip').exists())

    def test_standard_without_sources(self):
        self.raw.write_bytes(b'changed')
        m.snapshot(self.src,self.dest)
        self.assertEqual(m.check(self.dest)['format'],2)
        with self.assertRaises(ValueError):m.snapshot(self.src,self.restore,complete=True)
        self.assertFalse(self.restore.exists())

    def test_damaged_evidence(self):
        m.snapshot(self.src,self.dest,complete=True)
        next((self.dest/'objects').rglob('archive.zip')).write_bytes(b'broken')
        with self.assertRaises(ValueError):m.snapshot(self.dest,self.restore,restore=True)
        self.assertFalse(self.restore.exists())

    def test_conflicting_object(self):
        m.snapshot(self.src,self.dest,complete=True)
        key=next((self.dest/'objects').rglob('archive.zip')).relative_to(self.dest)
        conflict=self.base/key
        conflict.parent.mkdir(parents=True)
        conflict.write_bytes(b'keep me')
        with self.assertRaises(ValueError):m.snapshot(self.dest,self.restore,restore=True)
        self.assertEqual(conflict.read_bytes(),b'keep me')
        self.assertFalse(self.restore.exists())

    def test_unlisted_archive(self):
        m.snapshot(self.src,self.dest,complete=True)
        f=self.dest/'manifest.json'
        manifest=json.loads(f.read_text())
        key=next(k for k in manifest['files'] if k.startswith('objects/'))
        manifest['files'].pop(key)
        (self.dest/key).rename(self.base/'withheld')
        f.write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):m.check(self.dest)

    def test_automatic_and_one_time_types(self):
        import manager as app
        config=dict(app.defaults(),active=str(self.src),backups=str(self.base/'copies'))
        with patch.object(app,'note'),patch('retention.register'):
            standard=app.backup(config)
            config['backup_type']='Complete'
            complete=app.backup(config)
            once=app.backup(config,'Standard')
        self.assertEqual([m.check(p)['format'] for p in [standard,complete,once]],[2,3,2])
        self.assertEqual(config['backup_type'],'Complete')
        self.assertEqual(app.backup_size(config,'Complete')-app.backup_size(config,'Standard'),self.raw.stat().st_size)
