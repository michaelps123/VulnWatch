from storage_view import measure,observations,span,size
from pathlib import Path
import unittest,tempfile

class Storage(unittest.TestCase):
    def test_link_and_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'a'
            p.write_bytes(b'abc')
            q=p.with_name('b')
            q.hardlink_to(p)
            self.assertEqual(measure([p,q,p,p.with_name('c')],set()),(3,1))

    def test_dates(self):
        self.assertEqual(span([]),'Unavailable')
        self.assertEqual(observations(['2024-02-28','2024-03-01','2024-03-01']),'2 of 3 days')
        self.assertEqual(size(1024**3),'1.00 GiB')

    def test_summary(self):
        from storage_view import summary
        rows=[{'Coverage':'1999 – 2026','Source Dates':'2026','Input Size':'1 MiB','Missing Files':0} for _ in range(3)]
        rows[2].update({'Coverage':'42 of 688 days','Source Dates':'2025 – 2026'})
        info=([{'Size':'3 GiB'}],rows,1024,True,0,512,1024,None)
        result=summary(info)
        for expected in ('CVE Publications','KEV Additions','EPSS Scores','42 of 688 days sampled','at least 2.00 KiB'):
            self.assertIn(expected,result)
