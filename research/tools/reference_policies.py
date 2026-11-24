"""Research-only reference policies evaluated on the same pinned P4 inputs.

No reference executes a test or authenticates a signer. The P1 functional
reference is not a general build-only baseline: the v1 record lacks a separate
build result. P2 and P3 are explicit executable controls, not implementations
of external attestation standards. Do not use for production release decisions.
"""
from __future__ import annotations

from typing import Any

from research.tools.assurance import (
    AssuranceError, CONTROL_NAMES, Decision, assess, validate_anchors,
    validate_record,
)

REFERENCE_POLICIES = frozenset({
    "p1_functional_only", "p2_dual_oracle_bound", "p3_approval_bound",
})
P2_CONTROLS = frozenset({"oracle_anchor", "oracle_binding"})
P3_CONTROLS = frozenset({
    "approval_anchor", "oracle_anchor", "authorization_binding",
    "scope", "freshness", "oracle_binding",
})


def assess_reference(record: dict[str, Any], anchors: dict[str, Any] | None,
                     *, policy: str) -> Decision:
    """Return a deterministic reference verdict with explicit policy identity."""
    if policy not in REFERENCE_POLICIES:
        raise AssuranceError("Unknown reference policy")
    record = validate_record(record)
    if anchors is not None:
        anchors = validate_anchors(anchors)
        if anchors["case_id"] != record["case_id"]:
            raise AssuranceError("Wrong case's trust anchors")
    if policy == "p1_functional_only":
        oracle = record["verification"]["functional"]
        if oracle is None or oracle["result"] == "unavailable":
            verdict, reasons, gates = "inconclusive", ("missing_or_unavailable:functional",), ()
        elif oracle["result"] == "failed":
            verdict, reasons, gates = "rejected", ("failed:functional",), ()
        else:
            verdict, reasons, gates = "verified", ("all_enabled_gates_passed",), ("passed:functional",)
        return Decision(record["case_id"], policy, verdict, reasons, gates)

    # Reuse precisely the same gate implementations, not separately drifting
    # copies. P2 binds independently pinned dual oracles to the applied bytes
    # and execution order. P3 adds pinned approval, freshness and scope.
    # P4 adds the final witness and its independent anchor.
    enabled = P2_CONTROLS if policy == "p2_dual_oracle_bound" else P3_CONTROLS
    result = assess(record, anchors, disabled_controls=CONTROL_NAMES - enabled)
    # The current P4 implementation reports missing_final_observation even
    # when its final-observation gate is disabled. Reference policies never
    # require a final witness: if it alone made the decision inconclusive,
    # all enabled gates passed. Keep any other unknown evidence explicit.
    reasons = tuple(r for r in result.reasons if r != "missing_final_observation")
    verdict = result.verdict
    if verdict == "inconclusive" and not reasons:
        verdict, reasons = "verified", ("all_enabled_gates_passed",)
    return Decision(result.case_id, policy, verdict, reasons, result.gates)
