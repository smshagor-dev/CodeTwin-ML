"""Deterministic evidence-only scenarios; never mutate actual project bytes.

These perturbations are for a separately reported counterfactual experiment.
They do not create a different physical repair or new independent ground truth.
"""
from __future__ import annotations

import copy
from typing import Any

# Fixed before data collection. Each change affects one declared field.
SCENARIOS = (
    "approval_source_claim", "approval_patch_claim", "approval_scope_claim",
    "verification_source_claim", "final_source_claim", "missing_witness",
    "missing_approval_anchor", "missing_oracle_anchor", "missing_witness_anchor",
)


def _different_digest(original: str) -> str:
    # A deterministic distinct digest-shaped label, NOT a measured tree hash.
    return ("1" if original[0] == "0" else "0") + original[1:]


def perturb(record: dict[str, Any], anchors: dict[str, Any],
            scenario: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Copy a clean input and alter one field, without reanchoring tampering."""
    if scenario not in SCENARIOS:
        raise ValueError("Unregistered evidence-only scenario")
    r, a = copy.deepcopy(record), copy.deepcopy(anchors)
    if scenario == "approval_source_claim":
        r["approval"]["source_sha256"] = _different_digest(r["approval"]["source_sha256"])
    elif scenario == "approval_patch_claim":
        r["approval"]["patch_sha256"] = _different_digest(r["approval"]["patch_sha256"])
    elif scenario == "approval_scope_claim":
        # Choose an existing valid-shaped path guaranteed not to authorize
        # any of the actual changed paths. Never touch project files.
        used = set(r["application"]["changed_paths"]) | set(r["approval"]["allowed_paths"])
        i = 0
        while f"scenario-placeholder-{i}" in used:
            i += 1
        r["approval"]["allowed_paths"] = [f"scenario-placeholder-{i}"]
    elif scenario == "verification_source_claim":
        r["verification"]["source_after_sha256"] = _different_digest(
            r["verification"]["source_after_sha256"])
    elif scenario == "final_source_claim":
        r["final_observation"]["source_after_sha256"] = _different_digest(
            r["final_observation"]["source_after_sha256"])
    elif scenario == "missing_witness":
        r["final_observation"] = None
    else:
        a[scenario.removeprefix("missing_").removesuffix("_anchor") + "_sha256"] = None
    if r == record and a == anchors:
        raise ValueError("Scenario is a no-op; requires a clean complete input")
    return r, a
