"""Research-only authenticated decisions and durable one-use release authorization.

The database and issuance API belong to a trusted coordinator. A verified
receipt is not a deployed action, independent attestation, or exactly-once
external side effect. Keep a separate ledger per comparison policy.
"""
from __future__ import annotations

from contextlib import closing
import copy
import os
from pathlib import Path
import sqlite3
import time

from research.tools.assurance import Decision, assess, canonical_sha256, validate_record
from research.tools.signed_reference import HEX40, HEX64, ROLES, assess_signed

POLICIES = {"p3_plus_signed_workflow", "p4_authenticated"}


def assess_authenticated(record, anchors, signatures, keys, *, run_nonce, source_commit):
    """Conjoin frozen P4 and independently implemented signed reference."""
    p4 = assess(record, anchors)
    signed = assess_signed(record, signatures, keys, run_nonce=run_nonce,
                           source_commit=source_commit)
    verdicts = {p4.verdict, signed.verdict}
    verdict = "rejected" if "rejected" in verdicts else (
        "inconclusive" if "inconclusive" in verdicts else "verified")
    reasons = tuple(sorted(prefix + reason for prefix, d in (("p4:", p4), ("signed:", signed))
                           if d.verdict == verdict for reason in d.reasons))
    return Decision(record["case_id"], "p4_authenticated", verdict, reasons,
                    tuple("p4:" + g for g in p4.gates) + tuple("signed:" + g for g in signed.gates))


def _identity(case_id, nonce, commit, keys):
    if (type(case_id) is not str or not case_id or len(case_id) > 100
            or type(nonce) is not str or not HEX64.fullmatch(nonce)
            or type(commit) is not str or not HEX40.fullmatch(commit)
            or type(keys) is not dict or set(keys) != set(ROLES)
            or any(type(v) is not str or not HEX64.fullmatch(v) for v in keys.values())
            or len(set(keys.values())) != len(ROLES)):
        raise ValueError("Invalid trusted run identity or role keys")
    return (case_id, commit, canonical_sha256(keys))


class ReleaseLedger:
    """Single-coordinator SQLite ledger; trusted filesystem and clock required."""

    def __init__(self, path: Path, policy: str):
        if policy not in POLICIES:
            raise ValueError("Unregistered authenticated policy")
        self.path, self.policy = path.absolute(), policy

    def _connect(self):
        # mode=rw must not silently recreate a missing authorization ledger.
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
            return db
        except Exception:
            db.close()
            raise

    def initialize(self):
        """Explicit one-time provisioning; never reset an existing ledger."""
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE metadata (policy TEXT NOT NULL, version INTEGER NOT NULL)")
            db.execute("INSERT INTO metadata VALUES (?,1)", (self.policy,))
            db.execute("""CREATE TABLE runs (
                nonce TEXT PRIMARY KEY, case_id TEXT NOT NULL, commit_sha TEXT NOT NULL,
                key_digest TEXT NOT NULL, expires_at INTEGER NOT NULL,
                consumed_digest TEXT)""")

    def _check_policy(self, db):
        if db.execute("SELECT policy,version FROM metadata").fetchall() != [(self.policy, 1)]:
            raise ValueError("Ledger policy or schema mismatch")

    def issue(self, *, case_id, run_nonce, source_commit, keys, expires_at):
        """Trusted issuance step, before evidence production; duplicate nonce fails."""
        identity = _identity(case_id, run_nonce, source_commit, keys)
        if type(expires_at) is not int or expires_at <= int(time.time()):
            raise ValueError("Run authorization must expire in the future")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check_policy(db)
            db.execute("INSERT INTO runs VALUES (?,?,?,?,?,NULL)",
                       (run_nonce, *identity, expires_at))

    def authorize(self, record, anchors, signatures, keys, *, run_nonce, source_commit):
        """Verify first, then atomically consume a matching unexpired authorization."""
        record, anchors, signatures, keys = copy.deepcopy((record, anchors, signatures, keys))
        validate_record(record)
        identity = _identity(record["case_id"], run_nonce, source_commit, keys)
        signed_args = dict(run_nonce=run_nonce, source_commit=source_commit)
        decision = (assess_authenticated(record, anchors, signatures, keys, **signed_args)
                    if self.policy == "p4_authenticated" else
                    assess_signed(record, signatures, keys, **signed_args))
        if decision.verdict != "verified":
            return decision
        # Bind the actual decision inputs and selected policy to the consumed row.
        pin = canonical_sha256({"record": record, "anchors": anchors if self.policy == "p4_authenticated" else None,
                                "signatures": signatures, "keys": keys, "nonce": run_nonce,
                                "source_commit": source_commit, "policy": self.policy})
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check_policy(db)
            row = db.execute("SELECT case_id,commit_sha,key_digest,expires_at,consumed_digest FROM runs WHERE nonce=?",
                             (run_nonce,)).fetchone()
            reason = None
            if row is None:
                reason = "unissued_run_nonce"
            elif tuple(row[:3]) != identity:
                reason = "run_identity_mismatch"
            elif row[4] is not None:
                reason = "run_nonce_already_consumed"
            elif row[3] <= int(time.time()):
                reason = "run_authorization_expired"
            if reason is not None:
                return Decision(record["case_id"], self.policy, "rejected", (reason,), decision.gates)
            changed = db.execute("UPDATE runs SET consumed_digest=? WHERE nonce=? AND consumed_digest IS NULL",
                                 (pin, run_nonce)).rowcount
            if changed != 1:
                raise RuntimeError("Atomic nonce consumption failed")
        return Decision(record["case_id"], self.policy, "verified", decision.reasons,
                        decision.gates + ("consumed_run_nonce",))
