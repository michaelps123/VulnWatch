import unittest,json
from lifecycle import diagnostic
class Diagnostics(unittest.TestCase):
    def test_no_personal_data(self):
        for message,expected in [('certificate verify failed','certificate'),('failure','unspecified')]:
            report=diagnostic(dict(message=message+' /private/path',watchlist='secret'))
            self.assertEqual(report['problem'],expected)
            self.assertNotIn('private',json.dumps(report))
            self.assertNotIn('secret',json.dumps(report))
