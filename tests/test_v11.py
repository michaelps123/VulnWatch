import json,unittest
import test_full_build as fixtures
from components import parse,components
from scoring import differences,version_frames
from attribution import normalize,vendor_counts,attribution_rows
from vulnerability_data import severity,english_description,import_nvd,score_rows,SCORE_SQL
from trends_analytics import pair_scores,pair_summary,select_cohort
from explorer import record,original

V='AV:N/AC:M/Au:S/C:N/I:P/A:N'

class Legacy(unittest.TestCase):
    setUp=fixtures.FullBuild.setUp
    tearDown=fixtures.FullBuild.tearDown

    def test_severity(self):
        self.assertEqual([severity(n,'2.0') for n in (0,3.9,4,6.9,7,9,10)],['Low','Low','Medium','Medium','High','High','High'])
        self.assertEqual(severity(0,'3.1'),'None')
        self.assertEqual(severity(9,'4.0'),'Critical')

    def test_vectors(self):
        self.assertEqual(parse(V,'2.0'),parse('CVSS:2.0/'+V,'2.0'))
        self.assertEqual(parse('('+V+')','2.0')['Au'],'S')
        for bad in (V+'/Au:N',V[:-4],V.replace('I:P','I:H'),'CVSS:3.1/'+V):
            self.assertIsNone(parse(bad,'2.0'))
        f=differences(V,V.replace('Au:S','Au:N'),'2.0')
        self.assertEqual(f[f.changed].metric.tolist(),['Authentication'])

    def test_both_importers(self):
        v=dict(baseScore=9.9,vectorString=V)
        self.db.executemany(SCORE_SQL,score_rows(fixtures.C,1,'CNA','Test',None,[{'cvssV2_0':v}],{}))
        path=self.root/'nvd.json'
        rows=[dict(source=source,cvssData=dict(baseScore=6.5,vectorString=V.replace('Au:S','Au:N'))) for source in ['nvd@nist.gov','other']]
        path.write_text(json.dumps({'vulnerabilities':[{'cve':{'id':fixtures.C,'metrics':{'cvssMetricV2':rows}}}]}))
        self.assertEqual(import_nvd(self.db,path,'2026-12-13')['score_rows'],1)
        select_cohort(self.db,'2025-01-01','2026-10-31',version='2.0')
        self.assertEqual(self.db.execute('SELECT cve_id,severity FROM selected').fetchall(),[(fixtures.C,'High')])
        stats,detail=components(self.db,'NVD','2.0')
        self.assertEqual(detail.different_components.tolist(),['Au'])
        self.assertIsNone(pair_summary(pair_scores(self.db,'CNA vs NVD','2.0'),'2.0')['down_critical'])

    def test_family(self):
        self.db.executemany(SCORE_SQL,score_rows(fixtures.A,1,'CNA','Test',None,[{'cvssV3_0':{'baseScore':7}}],{}))
        self.assertEqual(version_frames(self.db,True)[1]['count'].sum(),3)
        self.assertEqual(version_frames(self.db,False)[1]['count'].sum(),4)

    def test_attribution(self):
        self.assertIsNone(normalize(' N/A '))
        self.assertEqual(normalize('Some Vendor'),'Some Vendor')
        self.db.execute("update products set vendor=case when product='A' then 'Microsoft Corporation' else 'microsoft' end")
        counts,unknown=vendor_counts(self.db)
        self.assertEqual((counts.iloc[0].vendor,counts.iloc[0].cves,unknown),('Microsoft',3,0))
        self.assertEqual(len(attribution_rows(self.db,'Microsoft',True)),2)
        self.assertEqual(len(vendor_counts(self.db,False)[0]),2)

    def test_global_lookup(self):
        select_cohort(self.db,'2026-01-01','2026-12-12')
        hit=record(self.db,fixtures.A).iloc[0]
        self.assertFalse(hit.in_selection)
        self.assertEqual(json.loads(original(hit.path,hit.sha256,fixtures.A))['cveMetadata']['cveId'],fixtures.A)
        with self.assertRaises(ValueError):original(hit.path,'wrong',fixtures.A)

    def test_description(self):
        d={'descriptions':[{'lang':'fr','value':'Autre'},{'lang':'en-US','value':'Regional'}]}
        self.assertEqual(english_description(d),'Regional')
        d['descriptions'].append({'lang':'en','value':'English'})
        self.assertEqual(english_description(d),'English')
