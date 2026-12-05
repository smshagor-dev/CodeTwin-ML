"""Materialize exact Git blobs from a reviewed local repository; never execute project code."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

PINS = {
    'CVE-2019-10800': ('73b1b138ec40912eee6fed02636be6011105706e', '2a80aa434f74feb31242b6f213b75ce63ae97902'),
    'CVE-2021-28363': ('5e3432646ad63749ff0d655c157fe293cdc6c2aa', '8d65ea1ecf6e2cdc27d42124e587c1b83a3118b0'),
    'CVE-2021-32839': ('e66046785b816e5c2d22f101f36faefd19c4a771', '8238a9e450ed1524e40cb3a8b0b3c00606903aeb'),
}


def git(repo, *args):
    env = {**os.environ, 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1', 'GIT_TERMINAL_PROMPT': '0'}
    return subprocess.check_output(['git', '-C', str(repo), *args], env=env, timeout=60)


def export(repo, revision, dest):
    if not re.fullmatch(r'[0-9a-f]{40}', revision) or git(repo, 'rev-parse', revision + '^{commit}').decode().strip() != revision:
        raise ValueError('Expected exact commit SHA-1')
    entries = git(repo, 'ls-tree', '-r', '-z', '-l', revision).split(b'\0')[:-1]
    if not 0 < len(entries) <= 10000:
        raise ValueError('File quota exceeded or empty tree')
    total = 0
    rows = []
    for entry in entries:
        header, raw = entry.split(b'\t', 1)
        mode, kind, oid, size = header.decode('ascii').split()
        name = raw.decode('utf-8', 'strict')
        path = PurePosixPath(name)
        if (mode not in ('100644', '100755') or kind != 'blob' or path.is_absolute()
                or any(p in ('', '.', '..', '.git') for p in name.split('/')) or '\\' in name):
            raise ValueError('Unsupported Git tree entry: ' + name)
        total += int(size)
        if total > 256 * 1024 * 1024:
            raise ValueError('Byte quota exceeded')
        rows.append((mode, oid, int(size), name))
    dest.mkdir()
    manifest = []
    for mode, oid, size, name in rows:
        content = git(repo, 'cat-file', 'blob', oid)
        if len(content) != size or hashlib.sha1(b'blob ' + str(size).encode() + b'\0' + content).hexdigest() != oid:
            raise ValueError('Git blob identity mismatch')
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as f:
            f.write(content)
        target.chmod(0o755 if mode == '100755' else 0o644)
        manifest.append({'path': name, 'mode': mode, 'git_blob': oid, 'sha256': hashlib.sha256(content).hexdigest(), 'bytes': size})
    return {'commit': revision, 'files': manifest, 'bytes': total}


def prepare(repo, before, after, out):
    if git(repo, 'rev-parse', after + '^').decode().strip() != before:
        raise ValueError('Fix first-parent differs from vulnerable revision')
    if out.exists() or out.is_symlink():
        raise FileExistsError(out)
    if out.is_relative_to(repo) or repo.is_relative_to(out):
        raise ValueError('Output and repository must be disjoint')
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.stage-', dir=out.parent) as tmp:
        stage = Path(tmp) / 'pair'
        stage.mkdir()
        data = {'kind': 'source_preparation_only', 'vulnerable': export(repo, before, stage / 'vulnerable'), 'fixed': export(repo, after, stage / 'fixed')}
        (stage / 'source-manifest.json').write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
        stage.rename(out)
    return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--case', choices=PINS, required=True)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    prepare(a.repo.resolve(strict=True), *PINS[a.case], a.output.absolute())


if __name__ == '__main__':
    main()
