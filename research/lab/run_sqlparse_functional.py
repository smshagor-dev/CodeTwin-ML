#!/usr/bin/env python3
"""Run paired normal API controls on pinned sqlparse source snapshots in an offline lab."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

from research.lab.stage_sources import PINS, prepare

CASE = 'CVE-2021-32839'
IMAGE = re.compile(r'[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}\Z')


def command(image, workspace, script, name):
    if not IMAGE.fullmatch(image):
        raise ValueError('Use a reviewed repository digest, not an image tag')
    for path in (workspace, script):
        if any(c in str(path) for c in ',\n\r\x00'):
            raise ValueError('Unsafe Docker mount path')
    workspace = str(workspace).replace('\\', '/')
    script = str(script).replace('\\', '/')
    return ['docker', 'run', '--rm', '--pull=never', '--name', name,
            '--network=none', '--read-only', '--cap-drop=ALL',
            '--security-opt=no-new-privileges', '--pids-limit=64',
            '--memory=512m', '--memory-swap=512m', '--cpus=1.0',
            '--user=65534:65534', '--tmpfs=/tmp:rw,nosuid,nodev,size=64m',
            '--env=PYTHONDONTWRITEBYTECODE=1', '--env=HOME=/tmp',
            '--mount', f'type=bind,src={workspace},dst=/workspace,readonly',
            '--mount', f'type=bind,src={script},dst=/oracle/functional.py,readonly',
            '--workdir=/workspace', '--entrypoint=python', image,
            '/oracle/functional.py']


def local_docker(image):
    if os.environ.get('CODETWIN_DISPOSABLE_VM') != 'acknowledged':
        raise ValueError('Disposable isolated Linux VM acknowledgement required')
    if not IMAGE.fullmatch(image):
        raise ValueError('Use a reviewed repository digest, not an image tag')
    if os.environ.get('DOCKER_HOST') or os.environ.get('DOCKER_CONTEXT'):
        raise ValueError('Remote Docker context overrides are not allowed')
    if not shutil.which('docker'):
        raise ValueError('Docker CLI unavailable')
    endpoint = subprocess.check_output(['docker', 'context', 'inspect', '--format',
                                         '{{.Endpoints.docker.Host}}'], text=True, timeout=10).strip()
    if endpoint != 'unix:///var/run/docker.sock':
        raise ValueError('Dedicated local Linux Docker daemon required')
    subprocess.run(['docker', 'image', 'inspect', image], stdout=subprocess.DEVNULL,
                   check=True, timeout=10)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--python-image', required=True)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    try:
        local_docker(a.python_image)
        repo = a.repo.resolve(strict=True)
        out = a.output.resolve()
        code_root = Path(__file__).resolve().parents[2]
        if any(out.is_relative_to(r) or r.is_relative_to(out) for r in (repo, code_root)):
            raise ValueError('Output must be disjoint from both repositories')
        if out.exists():
            raise FileExistsError(out)
        script = Path(__file__).with_name('sqlparse_functional_oracle.py').resolve(strict=True)
        from research.tools.oracle_runner import _execute, tree_sha256
        os.umask(0o077)
        out.mkdir(parents=True, exist_ok=False)
        source = out / 'source'
        manifest = prepare(repo, *PINS[CASE], source)
        rows = []
        for phase in ('vulnerable', 'fixed'):
            workspace = source / phase
            # The evidence parent stays private; mounted snapshot directories
            # need to be traversable by the container's unprivileged user.
            for directory, _, _ in os.walk(workspace):
                Path(directory).chmod(0o755)
            before = tree_sha256(workspace)
            log = out / f'{phase}.log'
            name = 'codetwin-functional-' + secrets.token_hex(8)
            result = _execute(command(a.python_image, workspace, script, name), log, 120, name)
            after = tree_sha256(workspace)
            if before != after:
                result = {**result, 'status': 'unavailable', 'detail': 'source_snapshot_mutated'}
            rows.append({'phase': phase, 'commit': manifest[phase]['commit'],
                         'tree_before_sha256': before, 'tree_after_sha256': after,
                         'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest(), **result})
        receipt = {'kind': 'local_paired_functional_controls_only', 'case_id': CASE,
                   'python_image': a.python_image, 'script_sha256': hashlib.sha256(script.read_bytes()).hexdigest(),
                   'rows': rows, 'limitations': ['not an independent security oracle', 'not a complete upstream regression suite',
                                                 'not CodeTwin baseline or candidate evaluation']}
        with (out / 'functional-result.json').open('x', encoding='utf-8') as f:
            json.dump(receipt, f, indent=2)
            f.write('\n')
        return 0 if all(r['status'] == 'passed' for r in rows) else 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'Functional pilot refused: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
