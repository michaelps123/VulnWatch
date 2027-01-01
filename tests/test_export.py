import csv,io,unittest
from unittest.mock import patch
from zipfile import ZipFile
import pandas as pd
import csv_export as c
import snapshots,history_report,digest

class Exports(unittest.TestCase):
    def setUp(self):
        self.values=['=1','+1','-2','@name','  =1','\ttext','\rtext','\ntext','\x00=2','\ufeff  +1','＝2','－2']
        self.frame=pd.DataFrame({'=title':self.values,'score':[-1.5]*len(self.values)})

    def test_protected(self):
        rows=list(csv.reader(io.StringIO(c.export(self.frame))))
        self.assertEqual(rows[0],["'=title",'score'])
        self.assertEqual(rows[1:],[["'"+v,'-1.5'] for v in self.values])
        self.assertEqual(self.frame.iloc[0,0],'=1')

    def test_normal(self):
        text='CVE-2026-1234, "test"\n=2'
        frame=pd.DataFrame({'Product':[text],'Score':[None]},index=['@name'])
        rows=list(csv.reader(io.StringIO(c.export(frame,index=True))))
        self.assertEqual(rows[1],["'@name",text,''])

    def test_archives(self):
        for raw in [True,False]:
            token=c.raw_mode.set(raw)
            try:
                for module,func,renderer in [(snapshots,snapshots.bundle,'summary'),(history_report,history_report.package,'html_report'),(digest,digest.package,'html')]:
                    with patch.object(module,renderer,return_value='ok'):
                        with ZipFile(io.BytesIO(func({},dict(sample=self.frame)))) as z:
                            self.assertEqual(z.read('CSV-MODE.txt').startswith(b'RAW'),raw)
                            self.assertEqual(z.read('sample.csv').decode(),self.frame.to_csv(index=False) if raw else c.export(self.frame,raw=False))
                self.assertEqual(c.filename('test.csv').startswith('RAW-'),raw)
            finally:
                c.raw_mode.reset(token)
