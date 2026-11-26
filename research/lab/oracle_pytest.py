#!/usr/bin/env python3
"""Translate explicitly selected reviewed pytest cases into the oracle exit contract."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

UNAVAILABLE = 2


def classify(returncode, xml_path, expected):
    if returncode not in (0, 1):
        return UNAVAILABLE
    try:
        if xml_path.stat().st_size > 1024 * 1024:
            return UNAVAILABLE
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError):
        return UNAVAILABLE
    observed = {}
    for case in root.iter('testcase'):
        key = (case.get('classname'), case.get('name'))
        if key in observed or key not in expected:
            return UNAVAILABLE
        if case.find('error') is not None or case.find('skipped') is not None:
            return UNAVAILABLE
        observed[key] = case.find('failure') is not None
    if set(observed) != expected or bool(returncode) != any(observed.values()):
        return UNAVAILABLE
    return returncode


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--node', action='append', required=True)
    p.add_argument('--identity', action='append', required=True, help='JUnit classname::name')
    a = p.parse_args()
    if any(n.startswith('-') or not n.startswith('/oracle/tests/') for n in a.node):
        return UNAVAILABLE
    identities = [tuple(x.split('::', 1)) for x in a.identity]
    if any(len(x) != 2 or not all(x) for x in identities) or len(set(identities)) != len(identities):
        return UNAVAILABLE
    env = dict(os.environ)
    env.pop('PYTEST_ADDOPTS', None)
    env['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['PYTHONPATH'] = '/workspace:/workspace/src'
    with tempfile.TemporaryDirectory() as d:
        report = Path(d) / 'result.xml'
        result = subprocess.run([sys.executable, '-m', 'pytest', '-c', '/dev/null', '-p', 'no:cacheprovider', '--junitxml', str(report), '--', *a.node], cwd='/workspace', env=env, check=False)
        return classify(result.returncode, report, set(identities))


if __name__ == '__main__':
    raise SystemExit(main())
