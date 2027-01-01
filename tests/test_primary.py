import unittest
from unittest.mock import patch,MagicMock
import pandas as pd
import drilldown
from chart_notes import WHY
from presentation import CHARTS
from ssvc_view import assessments
from streamlit.testing.v1 import AppTest
from pathlib import Path
import os,test_snapshots

class Primary(unittest.TestCase):
    def test_chart_help(self):
        self.assertFalse(set(CHARTS)-set(WHY))
        self.assertTrue(all(WHY.values()))

    @patch('drilldown.st')
    def test_links(self,ui):
        ui.context.url='http://127.0.0.1:8535/?old=1'
        f=pd.DataFrame({'CVE':['CVE-2026-125615']})
        drilldown.table(f)
        self.assertEqual(f.iloc[0,0],'CVE-2026-125615')
        self.assertEqual(ui.dataframe.call_args.args[0].iloc[0,0],'http://127.0.0.1:8535/?cve=CVE-2026-125615')
        self.assertIsNone(drilldown.link('CVE-2026-125615&other=bad'))
        self.assertIsNone(drilldown.link('https://example.org'))

    def test_route(self):
        test_snapshots.Changes.setUp(self)
        with patch.dict(os.environ,VULNWATCH_MANAGED='0',VULNWATCH_DB=str(self.new),VULNWATCH_HOME=str(self.new.parent/'settings'),VULNWATCH_BEFORE=''):
            a=AppTest.from_file('../app/dashboard_full.py',default_timeout=45)
            a.query_params['cve']='CVE-2026-125615'
            a.run()
            self.assertFalse(a.exception)
            self.assertEqual(a.title[0].value,'CVE Explorer')
            self.assertEqual(a.text_input(key='explore_id').value,'CVE-2026-125615')
            a.sidebar.radio[0].set_value('Overview').run()
            self.assertEqual(a.title[0].value,'Overview')
            self.assertNotIn('cve',a.query_params)

    def test_ssvc_provenance(self):
        cid='CVE-2026-125615'
        item={'id':cid,'timestamp':'2026-12-23T00:00:00Z','options':[{'Automatable':'yes'},{'Exploitation':'active'}]}
        adp={'providerMetadata':{'shortName':'CISA-ADP'},'metrics':[{'other':{'type':'ssvc','content':item}}]}
        data={'cveMetadata':{'cveId':cid},'containers':{'adp':[adp]}}
        row,=assessments(data,cid)
        self.assertEqual(row['Exploitation'],'active')
        self.assertEqual(row['Technical Impact'],'Unavailable')
        self.assertEqual(row['Assessed'],item['timestamp'])
        item['id']='CVE-2026-9999'
        self.assertFalse(assessments(data,cid))
        item['id']=cid
        adp['providerMetadata']['shortName']='Other'
        self.assertFalse(assessments(data,cid))
