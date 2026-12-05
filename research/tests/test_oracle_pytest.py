import tempfile
import unittest
from pathlib import Path
from research.lab.oracle_pytest import classify


class OracleTests(unittest.TestCase):
    def test_receipt_classification(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'report.xml'
            expected = {('tests', 'test_case')}
            for rc, body, result in [(0, '', 0), (1, '<failure/>', 1), (1, '<error/>', 2), (0, '<skipped/>', 2), (5, '', 2), (1, '', 2)]:
                with self.subTest(rc=rc, body=body):
                    p.write_text(f'<testsuite><testcase classname="tests" name="test_case">{body}</testcase></testsuite>')
                    self.assertEqual(classify(rc, p, expected), result)
            p.write_text('<testsuite/>')
            self.assertEqual(classify(0, p, expected), 2)
            p.write_text('<bad')
            self.assertEqual(classify(0, p, expected), 2)


if __name__ == '__main__':
    unittest.main()
