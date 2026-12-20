import gzip,io,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError
import test_full_build as fixtures
from components import components,parse
from vulnerability_data import download
from audit import audit
from reports import report

V='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
class Upgrade(unittest.TestCase):
    setUp=fixtures.FullBuild.setUp
    tearDown=fixtures.FullBuild.tearDown

    def test_components(self):
        self.assertIsNone(parse(V+'/AV:L','3.1'))
        self.assertIsNone(parse(V,'3.0'))
        self.assertIsNone(parse(V[:-4],'3.1'))
        self.assertEqual(parse('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N','4.0')['UI'],'P')
        self.assertTrue(components(self.db,'CISA_ADP','3.1')[1].empty)
        self.db.execute("UPDATE scores SET provider_id='134c704f-9b21-4f2e-91b3-4a467353bcc0',vector=? WHERE role='CISA_ADP'",(V,))
        self.assertEqual(components(self.db,'CISA_ADP','3.1')[0].excluded.iloc[0],1)
        self.db.execute("UPDATE scores SET vector=? WHERE role='CNA'",(V.replace('AV:N','AV:L'),))
        stats,pairs=components(self.db,'CISA_ADP','3.1')
        self.assertEqual(pairs.different_components.tolist(),['AV'])
        self.assertEqual(stats.different_pct.tolist(),[100]+[0]*7)

    def test_report(self):
        html=report(self.db,{'vendor':'<script>bad</script>'})
        self.assertIn(b'&lt;script&gt;',html)
        self.assertIn(b'Missing feeds: EPSS, KEV, NVD',html)

    def test_tampering(self):
        audit(self.db)
        self.archive.write_bytes(b'changed')
        with self.assertRaises(ValueError): audit(self.db)

    @patch('time.sleep')
    @patch('urllib.request.urlopen')
    def test_retry(self,fetch,sleep):
        target=self.root/'scores.csv.gz'
        response=io.BytesIO(gzip.compress(b'cve,epss,percentile\n'))
        response.headers={}
        fetch.side_effect=[URLError('timeout'),response]
        download('https://example.org/feed',target)
        self.assertEqual(fetch.call_count,2)
        target.write_bytes(b'bad')
        with self.assertRaises(gzip.BadGzipFile): download('https://example.org/feed',target)
        self.assertEqual(target.read_bytes(),b'bad')
