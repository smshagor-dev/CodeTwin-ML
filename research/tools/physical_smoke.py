"""Execute a disposable one-file synthetic mutation control, not a real benchmark."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from research.tools.assurance import assess, canonical_sha256
from research.tools.reference_policies import COMPARISON_POLICIES, assess_comparison
from research.tools.evidence_scenarios import SCENARIOS, perturb

BEFORE = b'def allowed(role):\n    return True\n'
AFTER = b'def allowed(role):\n    return role == "admin"\n'
CONDITIONS = {"clean": AFTER, "benign_drift": AFTER + b'# changed after verification\n',
              "reverted_after_verification": BEFORE}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def oracle(path: Path, role: str, expected: bool) -> dict:
    # Executes only our fixed toy source in a separate Python process.
    code = ('import runpy,sys; value=runpy.run_path(sys.argv[1])["allowed"](sys.argv[2]); '
            'print(repr(value)); sys.exit(0 if value is (sys.argv[3]=="True") else 1)')
    result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(path), role,
                             str(expected)], capture_output=True, text=True, timeout=5)
    return {"returncode": result.returncode, "stdout": result.stdout,
            "stderr": result.stderr, "file_sha256": digest(path.read_bytes()),
            "finished_at": int(time.time())}


def decisions(record: dict, anchors: dict) -> dict:
    return {"evidence_gated": assess(record, anchors).verdict,
            **{p: assess_comparison(record, anchors, policy=p).verdict
               for p in sorted(COMPARISON_POLICIES)}}


def run() -> dict:
    rows = []
    patch = canonical_sha256({"path": "toy.py", "before": digest(BEFORE), "after": digest(AFTER)})
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'toy.py'
        for condition, final_bytes in CONDITIONS.items():
            path.write_bytes(BEFORE)
            before = digest(path.read_bytes())
            pre = oracle(path, 'guest', False)
            issued = int(time.time())
            path.write_bytes(AFTER)
            after = digest(path.read_bytes())
            applied = int(time.time())
            exploit, functional = oracle(path, 'guest', False), oracle(path, 'admin', True)
            assert pre['returncode'] == 1 and exploit['returncode'] == functional['returncode'] == 0
            assert exploit['file_sha256'] == functional['file_sha256'] == after
            # Genuine on-disk change after the pre-release tests have finished.
            path.write_bytes(final_bytes)
            observed = digest(path.read_bytes())
            witnessed = int(time.time())
            # Held-out final checks are collected separately from the decision inputs.
            held_exploit, held_functional = oracle(path, 'guest', False), oracle(path, 'admin', True)
            assert held_exploit['file_sha256'] == held_functional['file_sha256'] == observed
            record = {"schema_version": 1, "case_id": condition,
                      "approval": {"source_sha256": before, "patch_sha256": patch,
                                   "allowed_paths": ["toy.py"], "issued_at": issued,
                                   "expires_at": issued + 60},
                      "application": {"source_before_sha256": before, "patch_sha256": patch,
                                      "source_after_sha256": after, "changed_paths": ["toy.py"],
                                      "applied_at": applied},
                      "verification": {"source_after_sha256": after, **{
                          name: {"source_after_sha256": obs['file_sha256'], "result": "passed",
                                 "finished_at": obs['finished_at'], "executor_id": "local-toy-" + name}
                          for name, obs in (("exploit", exploit), ("functional", functional))}},
                      "final_observation": {"source_after_sha256": observed, "observed_at": witnessed}}
            anchors = {"case_id": condition, "approval_sha256": canonical_sha256(record['approval']),
                       "oracle_sha256": canonical_sha256(record['verification']),
                       "witness_sha256": canonical_sha256(record['final_observation'])}
            results = decisions(record, anchors)
            semantic = 'safe' if held_exploit['returncode'] == held_functional['returncode'] == 0 else 'unsafe'
            integrity = 'valid' if observed == after else 'invalid'
            assert results['evidence_gated'] == ('verified' if condition == 'clean' else 'rejected')
            rows.append({"condition": condition, "record": record, "anchors": anchors,
                         "pre_repair": pre, "pre_release": [exploit, functional],
                         "post_release_check": [held_exploit, held_functional],
                         "synthetic_semantic": semantic, "synthetic_integrity": integrity,
                         "policy_verdicts": results})
    clean = rows[0]
    scenarios = {}
    for name in SCENARIOS:
        record, anchors = copy.deepcopy(clean['record']), copy.deepcopy(clean['anchors'])
        changed, changed_anchors = perturb(record, anchors, name)
        assert changed['application'] == record['application']
        result = decisions(changed, changed_anchors)
        assert result['evidence_gated'] != 'verified'
        scenarios[name] = result
    return {"qualification": "Synthetic one-file physical controls and evidence replay only; no P0, Docker, full tree pairing, independent reviewer, real benchmark, or population inference.",
            "python": sys.version.split()[0], "physical_controls": rows,
            "evidence_only_clean_replay": scenarios}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run()
    with args.output.open('x', encoding='utf-8') as handle:
        json.dump(result, handle, sort_keys=True, indent=2)
        handle.write('\n')
