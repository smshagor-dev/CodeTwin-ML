import subprocess
import tempfile
import unittest
from pathlib import Path
from research.lab.stage_sources import prepare


class StageTests(unittest.TestCase):
    def test_exact_pair_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            repo = root / 'repo'
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(['git', '-C', str(repo), *args]).decode().strip()
            git('init', '-q')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'user.name', 'test')
            git('config', 'core.autocrlf', 'false')
            git('config', 'core.eol', 'lf')
            (repo / 'file.py').write_bytes(b'old\r\n')
            git('add', '.')
            git('commit', '-qm', 'before')
            before = git('rev-parse', 'HEAD')
            (repo / 'file.py').write_bytes(b'new\n')
            git('add', '.')
            git('commit', '-qm', 'after')
            after = git('rev-parse', 'HEAD')
            out = root / 'out'
            data = prepare(repo, before, after, out)
            self.assertEqual((out / 'vulnerable/file.py').read_bytes(), b'old\r\n')
            self.assertEqual((out / 'fixed/file.py').read_bytes(), b'new\n')
            self.assertEqual(data['kind'], 'source_preparation_only')
            with self.assertRaises(FileExistsError):
                prepare(repo, before, after, out)
            with self.assertRaises(ValueError):
                prepare(repo, after, after, root / 'bad')
            try:
                (repo / 'link').symlink_to('file.py')
            except OSError as exc:
                if getattr(exc, 'winerror', None) == 1314:
                    self.skipTest('Windows symlink creation requires SeCreateSymbolicLinkPrivilege')
                raise
            git('add', '.')
            git('commit', '-qm', 'symlink')
            with self.assertRaises(ValueError):
                prepare(repo, after, git('rev-parse', 'HEAD'), root / 'bad')
            self.assertFalse((root / 'bad').exists())


if __name__ == '__main__':
    unittest.main()
