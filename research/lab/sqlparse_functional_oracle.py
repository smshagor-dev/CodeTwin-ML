#!/usr/bin/env python3
"""Run normal sqlparse API controls against an explicit source snapshot.

This is a functional oracle candidate, not an independent security oracle.
"""
import argparse
import importlib
import json
from pathlib import Path
import sys


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', type=Path, default=Path('/workspace'))
    args = p.parse_args()
    root = args.workspace.resolve()
    expected = root / 'sqlparse' / '__init__.py'
    if not expected.is_file():
        print(json.dumps({'status': 'unavailable', 'reason': 'source_missing'}))
        return 2
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    try:
        sqlparse = importlib.import_module('sqlparse')
        if Path(sqlparse.__file__).resolve() != expected:
            raise RuntimeError('unexpected package import')
        controls = [
            ('crlf', lambda: sqlparse.format('select * -- comment\r\nfrom foo', strip_comments=True), 'select *\nfrom foo'),
            ('lf', lambda: sqlparse.format('select * -- comment\nfrom foo', strip_comments=True), 'select *\nfrom foo'),
            ('cr', lambda: sqlparse.format('select * -- comment\rfrom foo', strip_comments=True), 'select *\nfrom foo'),
            ('double_crlf', lambda: sqlparse.format('select * -- comment\r\n\r\nfrom foo', strip_comments=True), 'select *\n\nfrom foo'),
            ('double_lf', lambda: sqlparse.format('select * -- comment\n\nfrom foo', strip_comments=True), 'select *\n\nfrom foo'),
            ('split', lambda: sqlparse.split('select 1; select 2;'), ['select 1;', 'select 2;']),
            ('parse', lambda: len(sqlparse.parse('select 1;')), 1),
            ('keyword_case', lambda: sqlparse.format('select 1', keyword_case='upper'), 'SELECT 1'),
        ]
        results = [{'id': name, 'pass': operation() == wanted} for name, operation, wanted in controls]
    except Exception as exc:
        print(json.dumps({'status': 'unavailable', 'reason': type(exc).__name__}))
        return 2
    passed = all(row['pass'] for row in results)
    print(json.dumps({'status': 'passed' if passed else 'failed', 'controls': results, 'version': sqlparse.__version__}))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
