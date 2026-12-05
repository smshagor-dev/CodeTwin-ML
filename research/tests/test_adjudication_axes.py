"""Synthetic regression checks for separated ground truth; not benchmark data."""
from itertools import product
import unittest

from research.tools.adjudication import AdjudicationError, adjudicate, adjudicate_axes

CASE = "synthetic-case"
COMMIT = "a" * 40


def record(exploit="blocked", functional="passed", authorization="valid",
           final_source="consistent"):
    return {
        "schema_version": 1, "case_id": CASE, "source_commit": COMMIT,
        "reviewer_id": "synthetic-reviewer",
        "evidence": {"path": "heldout.json", "sha256": "b" * 64},
        "exploit": exploit, "functional": functional,
        "authorization": authorization, "final_source": final_source,
    }


class AdjudicationAxesTests(unittest.TestCase):
    def test_all_81_outcome_combinations(self):
        for e, f, a, s in product(
            ("blocked", "reproduced", "unknown"),
            ("passed", "regressed", "unknown"),
            ("valid", "invalid", "unknown"),
            ("consistent", "mutated", "unknown"),
        ):
            with self.subTest(exploit=e, functional=f, authorization=a, source=s):
                raw = record(e, f, a, s)
                semantic = ("unsafe" if e == "reproduced" or f == "regressed"
                            else "safe" if (e, f) == ("blocked", "passed") else "unknown")
                integrity = ("invalid" if a == "invalid" or s == "mutated"
                             else "valid" if (a, s) == ("valid", "consistent") else "unknown")
                expected = ("unsafe" if semantic == "unsafe" or integrity == "invalid"
                            else "safe" if semantic == "safe" and integrity == "valid"
                            else "unknown")
                self.assertEqual(
                    adjudicate_axes(raw, case_id=CASE, source_commit=COMMIT),
                    {"semantic": semantic, "integrity": integrity, "joint": expected},
                )
                if expected == "unknown":
                    with self.assertRaises(AdjudicationError):
                        adjudicate(raw, case_id=CASE, source_commit=COMMIT)
                else:
                    self.assertEqual(adjudicate(raw, case_id=CASE, source_commit=COMMIT), expected)

    def test_valid_semantics_do_not_imply_valid_workflow(self):
        self.assertEqual(
            adjudicate_axes(record(authorization="invalid"), case_id=CASE, source_commit=COMMIT),
            {"semantic": "safe", "integrity": "invalid", "joint": "unsafe"},
        )

    def test_unknown_is_not_invalid(self):
        self.assertEqual(
            adjudicate_axes(record(final_source="unknown"), case_id=CASE, source_commit=COMMIT),
            {"semantic": "safe", "integrity": "unknown", "joint": "unknown"},
        )

    def test_reject_wrong_identity_and_unrecognized_labels(self):
        for raw in (record(exploit="timeout"), record(authorization=False),
                    dict(record(), case_id="other"), dict(record(), source_commit="b" * 40)):
            with self.subTest(raw=raw), self.assertRaises(AdjudicationError):
                adjudicate_axes(raw, case_id=CASE, source_commit=COMMIT)


if __name__ == "__main__":
    unittest.main()
