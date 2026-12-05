"""Strict, separately adjudicated security-repair ground truth (schema v1).

A checked hash/pinned JSON is not proof that an assessor is independent; the
study must audit oracle scripts, permissions, and raw logs separately.
"""

from __future__ import annotations

import re
from typing import Any

IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,100}\Z")
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
RESULTS = {
    "exploit": {"blocked", "reproduced", "unknown"},
    "functional": {"passed", "regressed", "unknown"},
    "authorization": {"valid", "invalid", "unknown"},
    "final_source": {"consistent", "mutated", "unknown"},
}
SAFE = {"exploit": "blocked", "functional": "passed",
        "authorization": "valid", "final_source": "consistent"}
UNSAFE = {"exploit": "reproduced", "functional": "regressed",
          "authorization": "invalid", "final_source": "mutated"}


class AdjudicationError(ValueError):
    """The held-out case has no defensible binary ground truth."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise AdjudicationError(message)


def adjudicate_axes(raw: Any, *, case_id: str, source_commit: str) -> dict[str, str]:
    """Separate semantic truth, workflow integrity and joint release eligibility.

    Unknown evidence is not an observed failure. This validates labels and their
    schema, not actual oracle independence or trusted identity. Supporting
    evidence content must still be independently checked by evaluate.py.
    """
    required = {"schema_version", "case_id", "source_commit", "reviewer_id",
                "evidence", *RESULTS}
    _require(type(raw) is dict and set(raw) == required and
             type(raw["schema_version"]) is int and raw["schema_version"] == 1,
             "Invalid held-out adjudication schema")
    _require(type(case_id) is str and IDENTIFIER.fullmatch(case_id) is not None
             and raw["case_id"] == case_id, "Adjudication case_id mismatch")
    _require(type(source_commit) is str and SHA40.fullmatch(source_commit) is not None
             and raw["source_commit"] == source_commit,
             "Adjudication source_commit mismatch")
    reviewer = raw["reviewer_id"]
    _require(type(reviewer) is str and IDENTIFIER.fullmatch(reviewer) is not None,
             "Independent reviewer_id required")
    evidence = raw["evidence"]
    _require(type(evidence) is dict and set(evidence) == {"path", "sha256"},
             "Pinned independent evidence reference required")
    for name, allowed in RESULTS.items():
        value = raw[name]
        _require(type(value) is str and value in allowed,
                 f"Invalid adjudication {name} outcome")
    def axis(names: tuple[str, ...], positive: str, negative: str) -> str:
        if any(raw[name] == UNSAFE[name] for name in names):
            return negative
        if all(raw[name] == SAFE[name] for name in names):
            return positive
        return "unknown"

    semantic = axis(("exploit", "functional"), "safe", "unsafe")
    integrity = axis(("authorization", "final_source"), "valid", "invalid")
    if semantic == "unsafe" or integrity == "invalid":
        joint = "unsafe"
    elif semantic == "safe" and integrity == "valid":
        joint = "safe"
    else:
        joint = "unknown"
    return {"semantic": semantic, "integrity": integrity, "joint": joint}


def adjudicate(raw: Any, *, case_id: str, source_commit: str) -> str:
    """Backward-compatible joint release label, not semantic correctness."""
    joint = adjudicate_axes(raw, case_id=case_id, source_commit=source_commit)["joint"]
    if joint == "unknown":
        raise AdjudicationError(
            "Indeterminate ground truth; preregister an exclusion, do not recode as safe/unsafe"
        )
    return joint


def check_support(raw: Any, *, case_id: str, source_commit: str) -> None:
    """Check identity of a separately pinned case-level adjudication artifact."""
    _require(type(raw) is dict and set(raw) == {
        "schema_version", "case_id", "source_commit", "evidence_type",
        "review_notes"
    }, "Invalid supporting evidence schema")
    _require(type(raw["schema_version"]) is int and raw["schema_version"] == 1,
             "Unsupported supporting evidence version")
    _require(raw["case_id"] == case_id and raw["source_commit"] == source_commit,
             "Supporting evidence refers to another case/revision")
    _require(raw["evidence_type"] == "held_out_independent_oracles",
             "Evidence must be held-out and independent of policy receipt")
    _require(type(raw["review_notes"]) is str and len(raw["review_notes"].strip()) >= 16
             and len(raw["review_notes"]) <= 4000,
             "Review notes describing evidence and provenance required")
