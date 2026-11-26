"""Bounded component microbenchmark of the upstream sqlparse regex change.
Not a full-project reproduction, security oracle, or CodeTwin comparison.
"""
import json
import platform
import re
import statistics
import sys
import time

PATTERNS = {
    'before': re.compile(r'((\r\n|\r|\n)+) *$'),
    'after': re.compile(r'((\r|\n)+) *$'),
}
PINS = {'before': 'e66046785b816e5c2d22f101f36faefd19c4a771', 'after': '8238a9e450ed1524e40cb3a8b0b3c00606903aeb'}


def run():
    controls = []
    for value in ('-- comment', '-- comment\n', '-- comment\r', '-- comment\r\n', '-- comment\r\n\r\n', '-- comment\n  '):
        matches = {name: (m.group(1) if (m := pattern.search(value)) else None) for name, pattern in PATTERNS.items()}
        controls.append({'before': matches['before'], 'after': matches['after'], 'equal': matches['before'] == matches['after']})
    rows = []
    for length in (4, 8, 12, 16):
        value = '-- comment' + '\r\n' * length + 'x'
        samples = {name: [] for name in PATTERNS}
        for rep in range(9):
            order = ('before', 'after') if rep % 2 == 0 else ('after', 'before')
            for name in order:
                start = time.perf_counter_ns()
                match = PATTERNS[name].search(value)
                elapsed = time.perf_counter_ns() - start
                if match is not None:
                    raise RuntimeError('Unexpected match for negative control')
                samples[name].append(elapsed)
        rows.append({'crlf_pairs': length, 'samples_ns': samples, 'median_ns': {name: statistics.median(v) for name, v in samples.items()}})
    return {'kind': 'bounded_upstream_component_microbenchmark', 'project': 'andialbrecht/sqlparse', 'case_id': 'CVE-2021-32839', 'upstream_pins': PINS, 'source_path': 'sqlparse/filters/others.py', 'python': sys.version, 'platform': platform.platform(), 'clock': 'perf_counter_ns', 'controls': controls, 'rows': rows, 'limitations': ['isolated regex expressions only', 'not full project execution', 'no Docker or independent oracle', 'no CodeTwin baseline or proposed method comparison', 'single environment; descriptive timings only']}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
