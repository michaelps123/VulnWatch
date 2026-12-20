from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from platform_io import exclusive, publish_new, settings_dir, share_settings

class Desktop(unittest.TestCase):
    def setUp(self):
        folder=TemporaryDirectory(prefix='Beta check é ')
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)

    def test_no_overwrite(self):
        stage=self.root/'stage'
        target=self.root/'destination'
        stage.write_bytes(b'first')
        publish_new(stage,target)
        stage.write_bytes(b'second')
        with self.assertRaises(FileExistsError): publish_new(stage,target)
        self.assertEqual(target.read_bytes(),b'first')

    def test_lock(self):
        path=self.root/'lock'
        with exclusive(path):
            with self.assertRaises(BlockingIOError):
                with exclusive(path): pass
        with exclusive(path): pass

    def test_preferences_across_updates(self):
        old=self.root/'imported'
        (old/'local').mkdir(parents=True)
        (old/'local/preferences.sqlite').touch()
        for n in [1,2]:
            new=self.root/f'snapshot-20261220-12000{n}-abc123'
            new.mkdir()
            share_settings(new,old)
            self.assertEqual(settings_dir(new),self.root/'imported/local')
            old=new
        (new/'settings-owner.txt').write_text('../imported')
        with self.assertRaises(ValueError): settings_dir(new)
