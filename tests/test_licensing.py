import unittest
from pathlib import Path
import re
class Distribution(unittest.TestCase):
    def test_terms_and_pins(self):
        root=Path(__file__).resolve().parents[1]
        terms=(root/'LICENSE').read_text(encoding='utf-8')
        self.assertIn('Copyright (c) 2026 MichaelPS123',terms)
        self.assertIn('Permission is hereby granted',terms)
        readme=(root/'README.md').read_text(encoding='utf-8')
        self.assertIn('[MIT License](LICENSE)',readme)
        self.assertIn('## Project Philosophy',readme)
        doc=(root/'docs/DEPENDENCIES.md').read_text(encoding='utf-8')
        for line in (root/'app/requirements.lock').read_text().splitlines():
            self.assertIn('['+line.replace('==',' ')+'](https://files.pythonhosted.org/',doc)
        self.assertEqual(len(re.findall(r'`[a-f0-9]{64}`',doc)),35)
