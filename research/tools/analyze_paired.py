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
    EvidenceError, _read_pinned, _validated_study, evaluate,
)


def _percentile(sorted_values: list[float], fraction: float) -> float:
    index = fraction * (len(sorted_values) - 1)
    lower = int(index)
    upper = min(lower + 1, len(sorted_values) - 1)
    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def analyze(manifest_path: Path, baseline: str = "codetwin_v1_internal",
            candidate: str = "evidence_gated", *, seed: int = 20261122,
            bootstrap_draws: int = 2000) -> dict[str, Any]:
    """Estimate baseline-minus-candidate false-verified risk under pairing."""
    if type(bootstrap_draws) is not int or not 100 <= bootstrap_draws <= 10000:
        raise EvidenceError("bootstrap_draws must be an integer 100..10000")
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise EvidenceError("seed must be a 32-bit unsigned integer")
    validated = evaluate(manifest_path)  # validates every source and paired receipt
    manifest, cases, observations = _validated_study(manifest_path)
    if baseline == candidate or baseline not in manifest["policies"] or candidate not in manifest["policies"]:
        raise EvidenceError("Two distinct, preregistered policies are required")
    by_case = {c["case_id"]: c for c in cases}
    by_run = {(r["case_id"], r["repetition"], r["policy"]): r for r in observations}
    project_pairs: dict[str, list[tuple[bool, str, str]]] = defaultdict(list)
    for case in cases:
        for repetition in range(manifest["repetitions"]):
            a = by_run[(case["case_id"], repetition, baseline)]
            b = by_run[(case["case_id"], repetition, candidate)]
            project_pairs[case["project_id"]].append(
                (case["ground_truth"] == "unsafe", a["verdict"], b["verdict"])
            )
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
    for project, triples in project_pairs.items():
        local_n = local_a = local_b = 0
        for unsafe, a, b in triples:
            baseline_abstained += a == "inconclusive"
            candidate_abstained += b == "inconclusive"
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
                baseline_safe_accepted += a == "verified"
                candidate_safe_accepted += b == "verified"
        if local_n:
            project_unsafe[project] = (local_n, local_a, local_b)
    if not unsafe_count:
        raise EvidenceError("No independently adjudicated unsafe trials for primary endpoint")
    delta = (avoided - introduced) / unsafe_count
    ci: list[float] | None = None
    if len(project_unsafe) >= 2:
        rng = random.Random(seed)
        clusters = sorted(project_unsafe)
        draws = []
        for _ in range(bootstrap_draws):
            selected = [project_unsafe[clusters[rng.randrange(len(clusters))]]
                        for _ in clusters]
            n = sum(c[0] for c in selected)
            false_old = sum(c[1] for c in selected)
            false_new = sum(c[2] for c in selected)
            draws.append((false_old - false_new) / n)
        draws.sort()
        ci = [_percentile(draws, .025), _percentile(draws, .975)]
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
        },
        "abstentions": {
            "baseline": baseline_abstained,
            "candidate": candidate_abstained,
            "total_trials": n_all,
        },
        "bootstrap": {"seed": seed, "draws": bootstrap_draws,
                      "cluster": "project_id",
                      "ci_available": ci is not None},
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
