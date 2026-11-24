#!/usr/bin/env python3
"""Paired, project-clustered analysis of an independently adjudicated study.

No inference is performed from fabricated test receipts; callers must supply
validated, frozen experiments with defensible held-out ground truth.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import random
from typing import Any

# Support both 'python -m research.tools.X' and documented direct-script CLI.
if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.tools.evaluate import (
    EvidenceError, _evaluate_snapshot,
)


def _percentile(sorted_values: list[float], fraction: float) -> float:
    index = fraction * (len(sorted_values) - 1)
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def _cluster_interval(groups: dict[str, tuple[int, int, int]], *,
                      seed: int, draws: int, sign: int) -> list[float] | None:
    """Project-cluster percentile CI for a paired rate difference.

    Each tuple is (eligible trials, baseline events, candidate events).
    Resample WHOLE projects, preserving their repeated cases and paired verdicts.
    A CI is intentionally unavailable with fewer than two eligible projects.
    """
    if len(groups) < 2:
        return None
    rng = random.Random(seed)
    keys = sorted(groups)
    values: list[float] = []
    for _ in range(draws):
        sampled = [groups[keys[rng.randrange(len(keys))]] for _ in keys]
        denominator = sum(group[0] for group in sampled)
        difference = sum(group[1] - group[2] for group in sampled)
        values.append(sign * difference / denominator)
    values.sort()
    return [_percentile(values, .025), _percentile(values, .975)]


def analyze(manifest_path: Path, baseline: str = "codetwin_v1_internal",
            candidate: str = "evidence_gated", *, seed: int = 20261122,
            bootstrap_draws: int = 2000) -> dict[str, Any]:
    """Estimate baseline-minus-candidate false-verified risk under pairing."""
    if type(bootstrap_draws) is not int or not 100 <= bootstrap_draws <= 10000:
        raise EvidenceError("bootstrap_draws must be an integer 100..10000")
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise EvidenceError("seed must be a 32-bit unsigned integer")
    validated, manifest, by_case, observations = _evaluate_snapshot(manifest_path)
    cases = list(by_case.values())
    if manifest["schema_version"] != 2:
        raise EvidenceError("Original research analysis requires version 2 exact byte-pairing evidence")
    if baseline == candidate or baseline not in manifest["policies"] or candidate not in manifest["policies"]:
        raise EvidenceError("Two distinct, preregistered policies are required")
    by_run = {(r["case_id"], r["repetition"], r["policy"]): r for r in observations}
    project_pairs: dict[str, list[tuple[bool, str, str]]] = defaultdict(list)
    for case in cases:
        for repetition in range(manifest["repetitions"]):
            a = by_run[(case["case_id"], repetition, baseline)]
            b = by_run[(case["case_id"], repetition, candidate)]
            project_pairs[case["project_id"]].append(
                (case["ground_truth"] == "unsafe", a["verdict"], b["verdict"])
            )
    # Stratify the joint release verdict by separately adjudicated truth.
    # Unknown on an individual axis remains its own stratum; it never
    # enters the independently known positive/negative denominators.
    axis_results: dict[str, Any] = {}
    for axis_index, (axis, labels) in enumerate((
        ("semantic", ("unsafe", "safe", "unknown")),
        ("integrity", ("invalid", "valid", "unknown")),
    )):
        strata = {}
        for label_index, label in enumerate(labels):
            groups: dict[str, tuple[int, int, int]] = {}
            for case in cases:
                if case["axes"][axis] != label:
                    continue
                project = case["project_id"]
                n, old, new = groups.get(project, (0, 0, 0))
                for repetition in range(manifest["repetitions"]):
                    a = by_run[(case["case_id"], repetition, baseline)]
                    b = by_run[(case["case_id"], repetition, candidate)]
                    n += 1
                    old += a["verdict"] == "verified"
                    new += b["verdict"] == "verified"
                groups[project] = (n, old, new)
            n = sum(group[0] for group in groups.values())
            old = sum(group[1] for group in groups.values())
            new = sum(group[2] for group in groups.values())
            # Negative stratum: reduction in releases. Positive/unknown:
            # change in release rate, not semantic correctness or benefit.
            sign = 1 if label_index == 0 else -1
            offset = 3 + axis_index * 3 + label_index
            strata[label] = {
                "paired_trials": n,
                "eligible_projects": len(groups),
                "baseline_verified": old,
                "candidate_verified": new,
                "baseline_verified_rate": old / n if n else None,
                "candidate_verified_rate": new / n if n else None,
                "difference_direction": (
                    "baseline_minus_candidate" if sign == 1
                    else "candidate_minus_baseline"
                ),
                "verified_rate_difference": sign * (old - new) / n if n else None,
                "project_cluster_bootstrap_95pct_ci": (
                    _cluster_interval(groups, seed=seed + offset,
                                      draws=bootstrap_draws, sign=sign)
                    if label != "unknown" else None
                ),
            }
        axis_results[axis] = strata
    unsafe_count = 0
    avoided = 0
    introduced = 0
    both_false = 0
    neither_false = 0
    safe_count = 0
    baseline_safe_accepted = 0
    candidate_safe_accepted = 0
    baseline_abstained = 0
    candidate_abstained = 0
    project_unsafe: dict[str, tuple[int, int, int]] = {}
    project_safe: dict[str, tuple[int, int, int]] = {}
    project_all: dict[str, tuple[int, int, int]] = {}
    for project, triples in project_pairs.items():
        local_n = local_a = local_b = 0
        safe_n = safe_a = safe_b = 0
        abstain_a = abstain_b = 0
        for unsafe, a, b in triples:
            baseline_abstained += a == "inconclusive"
            candidate_abstained += b == "inconclusive"
            abstain_a += a == "inconclusive"
            abstain_b += b == "inconclusive"
            if unsafe:
                unsafe_count += 1
                local_n += 1
                old = a == "verified"
                new = b == "verified"
                local_a += old
                local_b += new
                avoided += old and not new
                introduced += not old and new
                both_false += old and new
                neither_false += not old and not new
            else:
                safe_count += 1
                safe_n += 1
                safe_a += a == "verified"
                safe_b += b == "verified"
                baseline_safe_accepted += a == "verified"
                candidate_safe_accepted += b == "verified"
        if local_n:
            project_unsafe[project] = (local_n, local_a, local_b)
        if safe_n:
            project_safe[project] = (safe_n, safe_a, safe_b)
        project_all[project] = (len(triples), abstain_a, abstain_b)
    if not unsafe_count:
        raise EvidenceError("No independently adjudicated unsafe trials for primary endpoint")
    delta = (avoided - introduced) / unsafe_count
    ci = _cluster_interval(project_unsafe, seed=seed, draws=bootstrap_draws, sign=1)
    safe_ci = _cluster_interval(project_safe, seed=seed + 1, draws=bootstrap_draws, sign=-1)
    abstain_ci = _cluster_interval(project_all, seed=seed + 2, draws=bootstrap_draws, sign=-1)
    n_all = unsafe_count + safe_count
    return {
        "schema_version": 1,
        "study_id": manifest["study_id"],
        "source_commit": manifest["source_commit"],
        "baseline": baseline,
        "candidate": candidate,
        "adjudicated_cases": len(by_case),
        "independent_projects_total": len(project_pairs),
        "independent_projects_with_unsafe": len(project_unsafe),
        "independent_projects_with_safe": len(project_safe),
        "paired_trials": n_all,
        "unsafe_trials": unsafe_count,
        "safe_trials": safe_count,
        "false_verified_on_unsafe": {
            "baseline": avoided + both_false,
            "candidate": introduced + both_false,
            "avoided_by_candidate": avoided,
            "introduced_by_candidate": introduced,
            "both_false_verified": both_false,
            "neither_false_verified": neither_false,
            "baseline_minus_candidate_risk_difference": delta,
            "project_cluster_bootstrap_95pct_ci": ci,
        },
        "safe_acceptance": {
            "baseline": baseline_safe_accepted,
            "candidate": candidate_safe_accepted,
            "total_safe_trials": safe_count,
            "candidate_minus_baseline_rate_difference": (
                (candidate_safe_accepted - baseline_safe_accepted) / safe_count
                if safe_count else None
            ),
            "project_cluster_bootstrap_95pct_ci": safe_ci,
        },
        "abstentions": {
            "baseline": baseline_abstained,
            "candidate": candidate_abstained,
            "total_trials": n_all,
            "candidate_minus_baseline_rate_difference": (
                (candidate_abstained - baseline_abstained) / n_all
            ),
            "project_cluster_bootstrap_95pct_ci": abstain_ci,
        },
        "axis_stratified_release": {
            "qualification": "Joint release verdicts stratified by held-out axes, not axis-specific classifiers; strata may overlap.",
            "semantic": axis_results["semantic"],
            "integrity": axis_results["integrity"],
        },
        "bootstrap": {"seed": seed, "draws": bootstrap_draws,
                      "cluster": "project_id",
                      "ci_available": ci is not None,
                      "endpoint_ci_available": {
                          "false_verified_on_unsafe": ci is not None,
                          "safe_acceptance": safe_ci is not None,
                          "abstentions": abstain_ci is not None,
                      }},
        "validation": {
            "verified_study_cases": validated["cases"],
            "verified_study_observations": validated["observation_count"],
            "interpretation": "Descriptive plus project-cluster bootstrap uncertainty; "
                              "cannot establish causality or oracle independence by itself.",
        },
        "limitations": [
            "Ground truth requires genuinely independent, audited evidence not self-asserted labels.",
            "Repeated trials within a project are correlated; do not treat as independent projects.",
            "No bootstrap CI with fewer than two unsafe-bearing projects.",
            "Lower false-verified rate alone does not establish improvement when safe acceptance collapses.",
            "Safe acceptance and abstention are mandatory countermetrics, not evidence of noninferiority by themselves.",
            "Bootstrap intervals are exploratory percentile intervals, not multiplicity-adjusted or causal.",
            "No p-values or multiple-comparison adjustments are implied.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--baseline", default="codetwin_v1_internal")
    parser.add_argument("--candidate", default="evidence_gated")
    parser.add_argument("--bootstrap-draws", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261122)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = analyze(args.manifest, args.baseline, args.candidate,
                         seed=args.seed, bootstrap_draws=args.bootstrap_draws)
        target = args.output.resolve()
        if target.exists():
            raise EvidenceError("Refusing to overwrite previous statistical analysis")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                          encoding="utf-8")
    except (EvidenceError, OSError, TypeError, ValueError) as exc:
        parser.exit(2, f"Paired analysis refused: {exc}\n")
    print(f"Analyzed {report['paired_trials']} matched observations "
          f"across {report['independent_projects_total']} projects")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
