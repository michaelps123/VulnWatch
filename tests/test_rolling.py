import unittest
from datetime import date,timedelta
from feeds24 import days
from manager import defaults
from incremental import compatible
from profile_guide import PROFILES
class Rolling(unittest.TestCase):
    def test_new_default(self):
        profile=defaults()['profile']
        self.assertEqual(profile,'Rolling 30')
        self.assertIn(profile,PROFILES)
        for end in [date(2026,12,24),date(2024,3,1),date(2027,1,1)]:
            self.assertEqual(days(profile,end),[(end-timedelta(days=i)).isoformat() for i in reversed(range(30))])
    def test_refresh_rolls_one_date_at_a_time(self):
        def rows(end):
            return [dict(kind='EPSS',snapshot_date=d,sha256=d) for d in days('Rolling 30',end)]
        before,after=rows(date(2026,12,24)),rows(date(2026,12,25))
        self.assertEqual(before[1:],after[:-1])
        self.assertTrue(compatible(before,after))
        self.assertEqual(after[0]['snapshot_date'],'2026-11-26')
        self.assertEqual(after[-1]['snapshot_date'],'2026-12-25')
    def test_older_options_still_available(self):
        end=date(2026,12,24)
        self.assertEqual(len(days('Essential',end)),1)
        self.assertEqual(len(days('Standard',end)),155)
        self.assertNotIn('2026-10-31',days('Rolling 30',end))
