import gzip,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import csv_export as exports
import feeds24, manager, lifecycle

class News(unittest.TestCase):
    def test_windows_unicode(self):
        desc='“Security” – café, 日本語'
        data=dict(timestamp='2026-12-31T17:09:00Z',totalResults=1,vulnerabilities=[dict(cve=dict(
            id='CVE-2026-12345',published='2026-12-30T12:00:00Z',descriptions=[dict(lang='en',value=desc)]))])
        body=json.dumps(data,ensure_ascii=False).encode()
        with self.assertRaises(UnicodeDecodeError):body.decode('cp1252')
        original=gzip.open
        def windows_open(path,mode,**kw):
            kw.setdefault('encoding','cp1252')
            return original(path,mode,**kw)
        with tempfile.TemporaryDirectory() as d, patch.object(manager,'STATE',Path(d)), patch('gzip.open',windows_open):
            for raw in (body,b'\xef\xbb\xbf'+body):
                with patch.object(feeds24,'download',side_effect=lambda url,p:p.write_bytes(gzip.compress(raw))):
                    manager.headlines()
                    self.assertEqual(manager.read(Path(d)/'recent.json')['items'][0][2],desc)
            with patch.object(feeds24,'download',side_effect=lambda url,p:p.write_bytes(gzip.compress(b'\xff'))):
                with self.assertRaises(UnicodeDecodeError):manager.headlines()
            self.assertEqual(manager.read(Path(d)/'recent.json')['items'][0][2],desc)
        self.assertEqual(lifecycle.diagnostic({'message':"'charmap' codec can't decode"})['problem'],'text encoding')

class Names(unittest.TestCase):
    def test_pages_and_modes(self):
        for view,label in [('Scoring Variations','Scoring-Variations'),('Known Exploited Vulnerabilities','KEV'),('Exploitation Probability (EPSS)','EPSS')]:
            token=exports.page.set(view)
            try:
                a,b=[exports.download_name('Cross-Source-Signals.csv') for _ in range(2)]
                self.assertNotEqual(a,b)
                self.assertRegex(a,r'^VWT-'+label+r'-Cross-Source-Signals-\d{8}-\d{6}Z-[0-9a-f]{8}\.csv$')
            finally:exports.page.reset(token)
        self.assertTrue(exports.download_name('history.zip',raw=True).startswith('RAW-VWT-'))
        self.assertTrue(exports.download_name('CVE-2026-1234.json',raw=False).endswith('.json'))
        self.assertNotIn(':',exports.download_name('test.csv',view='A: B / C'))
