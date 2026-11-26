import unittest
from pathlib import Path
from research.lab.run_sqlparse_functional import command


class FunctionalLauncherTests(unittest.TestCase):
    def test_isolation_and_no_mutable_image(self):
        image = 'python@sha256:' + 'a' * 64
        argv = command(image, Path('/lab/source'), Path('/lab/functional.py'), 'test')
        for flag in ('--pull=never', '--network=none', '--read-only', '--cap-drop=ALL', '--user=65534:65534'):
            self.assertIn(flag, argv)
        self.assertIn('type=bind,src=/lab/source,dst=/workspace,readonly', argv)
        self.assertEqual(argv[-2:], [image, '/oracle/functional.py'])
        with self.assertRaises(ValueError):
            command('python:latest', Path('/lab/source'), Path('/lab/test.py'), 'test')
        with self.assertRaises(ValueError):
            command(image, Path('/lab/a,b'), Path('/lab/test.py'), 'test')


if __name__ == '__main__':
    unittest.main()
