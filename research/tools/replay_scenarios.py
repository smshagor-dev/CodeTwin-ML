#!/usr/bin/env python3
"""Replay predeclared evidence-only scenarios on validated strict v2 pairs.

This is a conditional counterfactual stress study, not a physical mutation,
real oracle execution, or P0-versus-P4 benchmark. The original CodeTwin
receipt is used only to establish clean-pair provenance, never as a replayed
prediction. Ground truth is not changed by tampering with a supplied claim.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Any

from research.tools.assurance import assess, canonical_sha256
from research.tools.evaluate import (
    EvidenceError, _bounded_pinned_bytes, _evaluate_snapshot, _read_pinned,
)
from research.tools.evidence_scenarios import SCENARIOS, perturb
from research.tools.reference_policies import COMPARISON_POLICIES, assess_comparison


def replay_scenarios(manifest_path: Path) -> dict[str, Any]:
    """Keep the measured strict pairing separate from transformed input claims."""
    manifest_path = manifest_path.absolute()
    initial = _bounded_pinned_bytes(manifest_path)
    validated, manifest, cases, observations = _evaluate_snapshot(manifest_path)
    if manifest["schema_version"] != 2:
        raise EvidenceError("Scenario study requires strict schema-v2 byte pairing")
    root = manifest_path.parent
    pairings = _read_pinned(root, manifest["pairings"])
    by_run = {(r["case_id"], r["repetition"], r["policy"]): r for r in observations}
    policies = ("evidence_gated", *sorted(COMPARISON_POLICIES))
    results: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []
    counts = {s: {p: Counter() for p in policies} for s in SCENARIOS}
    for entry in sorted(pairings, key=lambda x: (x["case_id"], x["repetition"])):
        case_id, repetition = entry["case_id"], entry["repetition"]
        case = cases[case_id]
        record = _read_pinned(root, entry["candidate_record"])
        anchors = _read_pinned(root, entry["candidate_anchors"])
        receipt = _read_pinned(root, entry["receipt"])
        clean = assess(record, anchors).as_dict()
        saved = _read_pinned(root, by_run[(case_id, repetition, "evidence_gated")]["receipt"])
        if clean != saved:
            raise EvidenceError("Clean P4 decision differs from validated paired receipt")
        if case["ground_truth"] != "safe" or clean["verdict"] != "verified":
            excluded.append({
                "case_id": case_id, "repetition": repetition,
                "reason": ("joint_truth_not_safe" if case["ground_truth"] != "safe"
                           else "clean_p4_not_verified"),
            })
            continue
        for scenario in SCENARIOS:
            changed_record, changed_anchors = perturb(record, anchors, scenario)
            # Neither simulated claims nor their hashes replace the independently
            # measured before/after/patch identity in the original pair receipt.
            decisions = {}
            for policy in policies:
                d = (assess(changed_record, changed_anchors)
                     if policy == "evidence_gated" else
                     assess_comparison(changed_record, changed_anchors, policy=policy))
                decisions[policy] = d.as_dict()
                counts[scenario][policy][d.verdict] += 1
            results.append({
                "case_id": case_id, "project_id": case["project_id"],
                "repetition": repetition, "scenario": scenario,
                "clean_pairing_sha256": entry["receipt"]["sha256"],
                "clean_record_sha256": entry["candidate_record"]["sha256"],
                "clean_anchors_sha256": entry["candidate_anchors"]["sha256"],
                "measured_source_before_sha256": receipt["source_before_sha256"],
                "measured_source_after_sha256": receipt["source_after_sha256"],
                "measured_patch_set_sha256": receipt["patch_set_sha256"],
                "simulated_record_canonical_sha256": canonical_sha256(changed_record),
                "simulated_anchors_canonical_sha256": canonical_sha256(changed_anchors),
                "unchanged_underlying_joint_truth": case["ground_truth"],
                "decisions": decisions,
            })
    if initial != _bounded_pinned_bytes(manifest_path):
        raise EvidenceError("Manifest changed during scenario replay")
    if not results:
        raise EvidenceError("No joint-safe, P4-verified clean pairs eligible for conditional replay")
    return {
        "schema_version": 1, "study_id": manifest["study_id"],
        "source_commit": manifest["source_commit"],
        "clean_manifest_sha256": hashlib.sha256(initial).hexdigest(),
        "clean_pairs": validated["pairing_validation"]["pairs"],
        "eligible_pairs": len(results) // len(SCENARIOS),
        "excluded_pairs": excluded,
        "scenarios": list(SCENARIOS), "policies": list(policies),
        "counts": {
            s: {p: {v: counts[s][p][v] for v in ("verified", "rejected", "inconclusive")}
                for p in policies} for s in SCENARIOS
        },
        "results": results,
        "qualification": (
            "Conditional evidence-only counterfactual replay on joint-safe P4-verified clean pairs. "
            "Underlying ground truth is unchanged; an altered claim is not a measured physical violation. "
            "No P0 scenario prediction, vulnerability execution, unconditional accuracy, independent "
            "attestation or statistical significance is established."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = replay_scenarios(args.manifest)
        # Refuse to overwrite prior evidence or publish into the input study.
        output = args.output.absolute()
        if output.resolve().is_relative_to(args.manifest.resolve().parent):
            raise EvidenceError("Scenario output must be outside the clean study directory")
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
    except (EvidenceError, OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Scenario replay refused: {exc}\n")
    print(f"Replayed {len(report['results'])} conditional evidence scenarios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
