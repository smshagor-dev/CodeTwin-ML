"""Executed synthetic signed authorization tests; no real project evidence."""
import copy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from research.tools.assurance import assess, canonical_sha256
from research.tools.signed_reference import ROLES, signed_message
from research.tools.authenticated_release import ReleaseLedger, assess_authenticated


class AuthenticatedReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'ledger.db'
        self.ledger = ReleaseLedger(self.path, 'p4_authenticated')
        self.ledger.initialize()
        self.nonce = 'a' * 64
        self.commit = 'e' * 40
        self.keys = {r: Ed25519PrivateKey.generate() for r in ROLES}
        self.public = {r: k.public_key().public_bytes_raw().hex() for r, k in self.keys.items()}
        self.record = {
            'schema_version': 1, 'case_id': 'fixture',
            'approval': {'source_sha256': 'a'*64, 'patch_sha256': 'b'*64,
                         'allowed_paths': ['toy.py'], 'issued_at': 10, 'expires_at': 100},
            'application': {'source_before_sha256': 'a'*64, 'patch_sha256': 'b'*64,
                            'source_after_sha256': 'c'*64, 'changed_paths': ['toy.py'], 'applied_at': 20},
            'verification': {'source_after_sha256': 'c'*64, **{
                r: {'source_after_sha256': 'c'*64, 'result': 'passed', 'finished_at': 30,
                    'executor_id': r} for r in ('exploit', 'functional')}},
            'final_observation': {'source_after_sha256': 'c'*64, 'observed_at': 40},
        }
        self.anchors = {'case_id': 'fixture', **{k: canonical_sha256(self.record[r]) for k, r in (
            ('approval_sha256','approval'), ('oracle_sha256','verification'), ('witness_sha256','final_observation'))}}
        self.signatures = self.sign(self.record)

    def sign(self, record, nonce=None, keys=None):
        return {r: k.sign(signed_message(record, r, nonce or self.nonce, self.commit)).hex()
                for r, k in (keys or self.keys).items()}

    def issue(self, ledger=None, expires=None):
        (ledger or self.ledger).issue(case_id='fixture', run_nonce=self.nonce,
                                     source_commit=self.commit, keys=self.public,
                                     expires_at=expires or int(time.time()) + 60)

    def authorize(self, ledger=None, **changes):
        args = dict(record=self.record, anchors=self.anchors, signatures=self.signatures,
                    keys=self.public, run_nonce=self.nonce, source_commit=self.commit)
        args.update(changes)
        return (ledger or self.ledger).authorize(**args)

    def test_unissued_and_duplicate_issuance(self):
        self.assertEqual(self.authorize().reasons, ('unissued_run_nonce',))
        self.issue()
        with self.assertRaises(sqlite3.IntegrityError):
            self.issue()
        self.assertEqual(self.authorize().verdict, 'verified')

    def test_restart_preserves_consumption_and_no_reset(self):
        self.issue()
        self.assertEqual(self.authorize().verdict, 'verified')
        reopened = ReleaseLedger(self.path, 'p4_authenticated')
        self.assertEqual(self.authorize(reopened).reasons, ('run_nonce_already_consumed',))
        with self.assertRaises(FileExistsError):
            reopened.initialize()

    def test_concurrent_authorization_exactly_one_verified(self):
        self.issue()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.authorize(), range(16)))
        self.assertEqual(sum(r.verdict == 'verified' for r in results), 1)
        self.assertEqual(sum(r.reasons == ('run_nonce_already_consumed',) for r in results), 15)

    def test_tampering_and_missing_evidence_do_not_consume(self):
        self.issue()
        rec = copy.deepcopy(self.record)
        rec['application']['applied_at'] = 21
        self.assertEqual(assess(rec, self.anchors).verdict, 'verified')
        self.assertEqual(self.authorize(record=rec).verdict, 'rejected')
        self.assertEqual(self.authorize(signatures=dict(self.signatures, application=None)).verdict, 'inconclusive')
        self.assertEqual(self.authorize().verdict, 'verified')

    def test_expiration_is_checked_at_consumption(self):
        deadline = int(time.time()) + 60
        self.issue(expires=deadline)
        with patch('research.tools.authenticated_release.time.time', return_value=deadline):
            self.assertEqual(self.authorize().reasons, ('run_authorization_expired',))

    def test_key_substitution_rejected_even_with_valid_signatures(self):
        self.issue()
        keys = {r: Ed25519PrivateKey.generate() for r in ROLES}
        public = {r: k.public_key().public_bytes_raw().hex() for r, k in keys.items()}
        self.assertEqual(self.authorize(keys=public, signatures=self.sign(self.record, keys=keys)).reasons,
                         ('run_identity_mismatch',))
        self.assertEqual(self.authorize().verdict, 'verified')

    def test_cross_nonce_and_cross_commit_signatures_rejected(self):
        self.issue()
        self.assertEqual(self.authorize(run_nonce='b'*64).verdict, 'rejected')
        self.assertEqual(self.authorize(source_commit='f'*40).verdict, 'rejected')
        self.assertEqual(self.authorize().verdict, 'verified')

    def test_no_silent_database_recreation_or_policy_switch(self):
        with self.assertRaises(ValueError):
            self.authorize(ReleaseLedger(self.path, 'p3_plus_signed_workflow'))
        self.path.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.authorize()
        self.assertFalse(self.path.exists())

    def test_strong_reference_gets_same_replay_protection(self):
        other = ReleaseLedger(self.path.with_name('reference.db'), 'p3_plus_signed_workflow')
        other.initialize()
        self.issue(other)
        self.assertEqual(self.authorize(other).verdict, 'verified')
        self.assertEqual(self.authorize(other).reasons, ('run_nonce_already_consumed',))
        self.issue()
        self.assertEqual(self.authorize().verdict, 'verified')

    def test_authentication_and_digest_availability_are_distinct(self):
        args = dict(run_nonce=self.nonce, source_commit=self.commit)
        self.assertEqual(assess_authenticated(self.record, self.anchors, self.signatures, self.public, **args).verdict, 'verified')
        self.assertEqual(assess_authenticated(self.record, dict(self.anchors, oracle_sha256=None),
                                              self.signatures, self.public, **args).verdict, 'inconclusive')


if __name__ == '__main__':
    unittest.main()
