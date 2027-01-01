import unittest
import pandas as pd
from briefing import review_rows

class ReviewSort(unittest.TestCase):
    def test_dates_and_percentages(self):
        f=pd.DataFrame(dict(CVE=list('ABCDE'),Published=['2025-08-05','2026-12-07','2026-07-13',None,'2026-12-07'],
            EPSS=[.84461,.08437,.78461,None,0],Products='Test',Reasons='New publication',
            Watchlist='Example',KEV=None,**{'CVSS 3.x':None,'CVSS 4.0':None,'KEV Status':'Not listed'}))
        details,display=review_rows(f)
        self.assertEqual(display.CVE.tolist(),list('BECAD'))
        self.assertEqual(details.CVE.tolist(),display.CVE.tolist())
        self.assertEqual(display.sort_values('EPSS',ascending=False).CVE.tolist(),list('ACBED'))
        self.assertEqual(display.sort_values('EPSS').CVE.tolist(),list('EBCAD'))
        self.assertAlmostEqual(display.iloc[0].EPSS,8.437)
        self.assertEqual(details.iloc[0].EPSS,.08437)
