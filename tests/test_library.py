from pathlib import Path
from contextlib import closing
from unittest.mock import patch
import json,os,sqlite3,unittest,shutil
import test_snapshots
import manager as m
import library_paths as lib
from library_import import migrate,attach
from library_view import usage
from vulnerability_data import sha
from trends_analytics import manifest

class LibraryTests(unittest.TestCase):
    def setUp(self):
        test_snapshots.Changes.setUp(self)
        self.folder=self.new.parent
        self.library=self.folder/'shared'
        self.legacy=self.folder/'release'/'data'/'imported'
        self.cfg=self.folder/'release/state/settings.json'
        state=self.library/'state'
        patches=patch.multiple(m,BASE=self.library,STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json')
        patches.start();self.addCleanup(patches.stop)
        (self.legacy/'runs').mkdir(parents=True)
        (self.legacy/'local').mkdir()
        self.feed=self.folder/'release/input.zip'
        self.feed.write_bytes(b'fixture')
        self.digest=sha(self.feed)
        with closing(sqlite3.connect(self.new)) as db,db:
            db.execute('update sources set path=?,sha256=?',(str(self.feed),self.digest))
        shutil.copyfile(self.new,self.legacy/m.CURRENT)
        with closing(sqlite3.connect(self.legacy/m.m.PREF)) as db,db:
            db.executescript("create table settings(kind,name,body,updated);insert into settings values('watch','one','{}','today');")
        m.atomic(self.cfg,dict(m.defaults(),active=str(self.legacy)))

    def test_independent_paths_and_preferences(self):
        migrate(self.cfg)
        c=m.config()
        self.assertEqual(c['schedule'],'Manual')
        active=Path(c['active'])
        self.assertFalse(os.path.samefile(active/m.m.PREF,self.legacy/m.m.PREF))
        with closing(sqlite3.connect(active/m.m.PREF)) as db,db:
            db.execute("update settings set name='preview'")
        with closing(m.m.db(self.legacy/m.m.PREF)) as db:
            self.assertEqual(db.execute('select name from settings').fetchone(),('one',))
        self.cfg.parent.parent.rename(self.folder/'offline')
        self.assertEqual(lib.verify_evidence(c),1)
        with closing(m.m.db(active/m.CURRENT)) as db:
            s=manifest(db)
            self.assertTrue(all(Path(p).is_file() for p in s.path))
            self.assertTrue(all(not Path(p).exists() for p in s.original_path))
        backup=self.folder/'backup'
        m.m.snapshot(active,backup)
        m.m.snapshot(backup,self.folder/'restore',restore=True)
        self.assertEqual(lib.verify_evidence(dict(c,active=str(self.folder/'restore'))),1)

    def test_corrupt_input_does_not_activate(self):
        self.feed.write_bytes(b'corrupt')
        with self.assertRaises(ValueError):migrate(self.cfg)
        self.assertFalse(m.CONFIG.exists())
        self.assertTrue((self.legacy/m.CURRENT).exists())

    def test_existing_library_is_never_overwritten(self):
        migrate(self.cfg)
        before=m.CONFIG.read_bytes()
        with self.assertRaises(FileExistsError):migrate(self.cfg)
        self.assertEqual(m.CONFIG.read_bytes(),before)

    def test_explicit_copy(self):
        stats=migrate(self.cfg,copy=True)
        self.assertTrue(stats['copied'])
        self.assertFalse(stats['linked'])
        self.assertFalse(os.path.samefile(Path(m.config()['active'])/m.CURRENT,self.legacy/m.CURRENT))

    def test_copy_fallback_and_corrupt_destination(self):
        target=self.folder/'new-file'
        with patch('os.link',side_effect=OSError('cross-device')):
            self.assertEqual(attach(self.feed,target,self.digest),'copied')
        target.write_bytes(b'different')
        with self.assertRaises(ValueError):attach(self.feed,target,self.digest)
        self.assertEqual(target.read_bytes(),b'different')

    def test_external_link_counted_once(self):
        self.library.mkdir()
        inside=self.library/'one'
        inside.hardlink_to(self.feed)
        (self.library/'two').hardlink_to(inside)
        total,shared=usage([self.library,self.library])
        self.assertGreater(total,0)
        self.assertEqual(total,shared)

    def test_unknown_schema_rejected(self):
        m.atomic(self.library/'library.json',dict(format=900))
        with self.assertRaises(ValueError):m.config()

    def test_override(self):
        with patch.dict(os.environ,VULNWATCH_LIBRARY=str(self.library)):
            self.assertEqual(lib.location(),self.library.resolve())
        with patch.dict(os.environ,VULNWATCH_LIBRARY='relative'):
            with self.assertRaises(ValueError):lib.location()

    def test_same_inputs_ignore_only_location_and_capture_metadata(self):
        r=dict(kind='EPSS',sha256='a'*64,snapshot_date='2026-12-01',path='original')
        self.assertTrue(m.same_inputs([r],[dict(r,path='shared',retrieved_at='today')]))
        self.assertFalse(m.same_inputs([r],[dict(r,snapshot_date='2026-12-02')]))
        self.assertFalse(m.same_inputs([r],[dict(r,sha256='b'*64)]))

    def test_archive_reuse_after_import(self):
        import feeds24
        from io import BytesIO
        migrate(self.cfg)
        old=dict(snapshot_date='2026-01-03',path=str(self.feed),sha256=self.digest,outer_sha256='a'*64)
        fake=dict(assets=[dict(name='2026-01-03_all_CVEs_at_midnight.zip.zip',
                    browser_download_url='https://github.com/CVEProject/cvelistV5/releases/download/example',
                    digest='sha256:'+'a'*64)])
        with patch('urllib.request.urlopen',return_value=BytesIO(json.dumps(fake).encode())) as download:
            current=feeds24.cve(self.folder/'feeds',old)
            self.assertEqual(download.call_count,1)
            self.assertTrue(Path(current['path']).is_relative_to(self.library))

    def test_two_launchers_see_one_lock(self):
        import subprocess,sys
        env=dict(os.environ,VULNWATCH_LIBRARY=str(self.library))
        with m.lock():
            out=subprocess.check_output([sys.executable,'-c','import manager; print(manager.busy())'],env=env)
            self.assertEqual(out.strip(),b'True')
