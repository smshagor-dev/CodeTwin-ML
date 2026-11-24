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
    return Decision(result.case_id, policy, result.verdict, result.reasons, result.gates)


# The registry is fixed before observing outcomes. A policy ID identifies
# exactly one omitted control; multiple simultaneous omissions are not allowed.
ABLATION_CONTROLS = {
    "p4_without_" + control: control for control in sorted(CONTROL_NAMES)
}
ABLATION_POLICIES = frozenset(ABLATION_CONTROLS)
COMPARISON_POLICIES = REFERENCE_POLICIES | ABLATION_POLICIES


def assess_comparison(record: dict[str, Any], anchors: dict[str, Any] | None,
                      *, policy: str) -> Decision:
    """Replay a registered reference or single-control research ablation."""
    if policy in REFERENCE_POLICIES:
        return assess_reference(record, anchors, policy=policy)
    if policy not in ABLATION_POLICIES:
        raise AssuranceError("Unknown comparison policy")
    control = ABLATION_CONTROLS[policy]
    result = assess(record, anchors, disabled_controls=frozenset({control}))
    if {gate for gate in result.gates if gate.startswith("disabled:")} != {
        "disabled:" + control
    }:
        raise AssuranceError("Ablation did not disable exactly its declared control")
    return Decision(result.case_id, policy, result.verdict, result.reasons, result.gates)
