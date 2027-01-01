from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock,patch
import ast,unittest
import pandas as pd
import sort_status

class SortStatus(unittest.TestCase):
    def test_every_grid_uses_shared_indicator(self):
        for path in Path(sort_status.__file__).parent.glob('*.py'):
            for call in ast.walk(ast.parse(path.read_bytes())):
                if isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute):
                    self.assertNotIn(call.func.attr,('dataframe','data_editor'),(path.name,call.lineno))
                    self.assertNotEqual(ast.unparse(call.func),'st.table',(path.name,call.lineno))

    @patch('sort_status.st')
    def test_no_reorder_and_selection_preserved(self,ui):
        ui.container.return_value=nullcontext()
        f=pd.DataFrame({'score':[4,9,1]},index=[3,2,1])
        render=Mock()
        returned=sort_status.grid(render,f,order='Score <test> ↓',on_select='rerun')
        self.assertIs(returned,render.return_value)
        render.assert_called_once_with(f,on_select='rerun')
        self.assertEqual(f.score.to_list(),[4,9,1])
        self.assertIn('Score &lt;test&gt; ↓',ui.html.call_args.args[0])

    @patch('sort_status.st')
    def test_no_inferred_sort(self,ui):
        ui.container.return_value=nullcontext()
        for frame,label in [(pd.DataFrame(),'No rows'),([{'a':1},{'a':2}],'Original order')]:
            sort_status.grid(Mock(),frame)
            self.assertIn(label,ui.html.call_args.args[0])
