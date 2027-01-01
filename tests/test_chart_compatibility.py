from pathlib import Path
import ast
import unittest
import pandas as pd
from score_view import density,ranked

class ScoreCharts(unittest.TestCase):
    def setUp(self):
        self.pairs=pd.DataFrame({'a':[0.,2.,2.,10.],'b':[9.8,0.,0.,10.],'delta':[9.8,-2.,-2.,0.]})

    def test_density_preserves_exact_counts(self):
        fig=density(self.pairs,'CNA','NVD')
        trace,=fig.data
        self.assertEqual(trace.type,'scatter')
        self.assertEqual(dict(zip(zip(trace.x,trace.y),trace.customdata)),{(0,9.8):1,(2,0):2,(10,10):1})
        self.assertIn('CNA',fig.layout.xaxis.title.text)
        self.assertIn('NVD',fig.layout.yaxis.title.text)

    def test_rank_filter_only_hides_first_score_zero(self):
        self.assertEqual(ranked(self.pairs,False).index.tolist(),[1,2,3])
        self.assertEqual(ranked(self.pairs,True).index.tolist(),[0,1,2,3])
        self.assertEqual(len(self.pairs),4)
        self.assertTrue(ranked(self.pairs.iloc[:1],False).empty)

    def test_large_plotly_charts_use_svg(self):
        for path in (Path(__file__).resolve().parents[1]/'app').glob('*.py'):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node,ast.Call) and ast.unparse(node.func) in ('px.scatter','px.line'):
                    self.assertTrue(any(k.arg=='render_mode' and ast.unparse(k.value)=="'svg'" for k in node.keywords),str(path))
