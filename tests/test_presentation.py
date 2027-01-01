from contextlib import closing
from datetime import date
import os,json,unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import pandas as pd
from presentation import month_data,preset_range,PAGES,CHARTS
import test_snapshots

class Layout(unittest.TestCase):
    def test_calendar(self):
        f=month_data(pd.DataFrame({'month':['2025-12','2026-02'],'count':[2,4]}),'2025-12-05','2026-02-19')
        self.assertEqual(f['count'].tolist(),[2,0,4])
        self.assertEqual(f.partial.tolist(),[True,False,True])
        self.assertEqual(f.cumulative.tolist(),[2,0,4])
        self.assertFalse(month_data(pd.DataFrame({'month':['2024-02'],'count':[2]}),'2024-02-01','2024-02-29').partial.item())

    def test_ranges(self):
        first=date(2024,4,1);last=date(2026,12,18)
        self.assertEqual(preset_range('Last 7 Days',first,last),(date(2026,12,12),last))
        self.assertEqual(preset_range('Previous Year',first,last),(date(2025,1,1),date(2025,12,31)))
        self.assertEqual(preset_range('Last 90 Days',last,last),(last,last))

    def test_copy(self):
        self.assertEqual(len(PAGES),12)
        for text in [*PAGES.values(),*(v[1] for v in CHARTS.values())]:
            self.assertTrue(text.endswith('.'))
            self.assertNotIn('. ',text)

    def test_reset(self):
        test_snapshots.Changes.setUp(self)
        with patch.dict(os.environ,VULNWATCH_DB=str(self.new),VULNWATCH_HOME=str(self.old.parent/'home')):
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
            app.sidebar.radio[0].set_value('Overview').run()
            app.selectbox(key='period').set_value('Last 7 Days').run()
            self.assertEqual(list(app.date_input[0].value),[date(2025,12,27),date(2026,1,2)])
            app.selectbox(key='sev_filter').set_value('Critical').run()
            next(b for b in app.button if b.label=='Reset Filters').click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.selectbox(key='period').value,'Custom Range')
            self.assertIsNone(app.selectbox(key='sev_filter').value)
            self.assertEqual(app.date_input[0].value[0],date(2025,12,15))
            self.assertEqual([s.value for s in app.subheader][:2],['Monthly CVE Publications','Cumulative CVE Publications'])

    def test_vendor_change_clears_product(self):
        import sqlite3
        test_snapshots.Changes.setUp(self)
        with closing(sqlite3.connect(self.new)) as db, db:
            db.executemany("INSERT INTO products(cve_id,source_id,role,vendor,product,versions_json,raw_json) VALUES ('a',1,'CNA',?,?,'[]','{}')",
                           [('First','Widget'),('Second','Other')])
        with patch.dict(os.environ,VULNWATCH_DB=str(self.new),VULNWATCH_HOME=str(self.old.parent/'home')):
            app=AppTest.from_file('../app/dashboard_full.py',default_timeout=30).run()
            app.sidebar.radio[0].set_value('Overview').run()
            app.selectbox(key='vendor_filter').set_value('First').run()
            app.selectbox(key='product_filter').set_value('Widget').run()
            self.assertEqual(app.selectbox(key='product_filter').value,'Widget')
            app.selectbox(key='vendor_filter').set_value('Second').run()
            self.assertFalse(app.exception)
            self.assertIsNone(app.selectbox(key='product_filter').value)
