"""Compare signed reference and P4 on an existing synthetic physical report."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from research.tools.assurance import assess, canonical_sha256
from research.tools.signed_reference import ROLES, assess_signed, signed_message
from research.tools.evidence_scenarios import SCENARIOS, perturb


def run(path: Path) -> dict:
    raw = path.read_bytes()
    report = json.loads(raw)
    # Deterministic public fixture seeds only; NEVER suitable for real keys.
    keys = {r: Ed25519PrivateKey.from_private_bytes(hashlib.sha256(
        ('public-test-key:' + r).encode()).digest()) for r in ROLES}
    public = {r: k.public_key().public_bytes_raw().hex() for r, k in keys.items()}
    commit = 'b1a358d685b3692963234b519b066af8a6b34ada'
    results = []
    for row in report['physical_controls']:
        record, anchors = row['record'], row['anchors']
        nonce = hashlib.sha256(('public-test-run:' + record['case_id']).encode()).hexdigest()
        sig = {r: k.sign(signed_message(record, r, nonce, commit)).hex() for r, k in keys.items()}
        def evaluate(label, rec, anc, signatures, run_nonce=nonce):
            p4 = assess(rec, anc).verdict
            signed = assess_signed(rec, signatures, public, run_nonce=run_nonce, source_commit=commit).verdict
            results.append({'condition': label, 'p4': p4, 'signed_reference': signed})
            return p4, signed
        expected = 'verified' if row['condition'] == 'clean' else 'rejected'
        assert evaluate(row['condition'], record, anchors, sig) == (expected, expected)
        if row['condition'] != 'clean':
            continue
        for name in SCENARIOS:
            r, a = perturb(record, anchors, name)
            # A missing digest anchor is not a missing signature: this is a
            # trust-channel contrast, not an equal-evidence accuracy comparison.
            p4, signed = evaluate(name, r, a, sig)
            assert p4 != 'verified'
            assert signed == ('verified' if name.endswith('_anchor') else
                              'inconclusive' if name == 'missing_witness' else 'rejected')
        for role in ROLES:
            missing = dict(sig, **{role: None})
            assert evaluate('missing_signature:' + role, record, anchors, missing) == ('verified', 'inconclusive')
            invalid = dict(sig, **{role: '00' * 64})
            assert evaluate('invalid_signature:' + role, record, anchors, invalid) == ('verified', 'rejected')
        assert evaluate('different_expected_nonce', record, anchors, sig, '00' * 32) == ('verified', 'rejected')
        # Counterfactual timeline with slack: edit stays inside all time bounds.
        timed = copy.deepcopy(record)
        timed['approval']['issued_at'] = timed['application']['applied_at'] - 2
        timed_anchors = dict(anchors, approval_sha256=canonical_sha256(timed['approval']))
        timed_sig = {r: k.sign(signed_message(timed, r, nonce, commit)).hex() for r, k in keys.items()}
        assert evaluate('synthetic_timeline_control', timed, timed_anchors, timed_sig) == ('verified', 'verified')
        timed['application']['applied_at'] -= 1
        assert evaluate('unsigned_application_edit', timed, timed_anchors, timed_sig) == ('verified', 'rejected')
    return {'input_sha256': hashlib.sha256(raw).hexdigest(), 'results': results,
            'qualification': 'Synthetic replay, public fixture keys, no independent custody or matched real-case inference.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    with args.output.open('x', encoding='utf-8') as f:
        json.dump(run(args.input), f, sort_keys=True, indent=2)
        f.write('\n')
