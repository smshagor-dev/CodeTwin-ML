#!/usr/bin/env python3
"""Assemble a strict matched, blinded-to-prediction research study.

Do not treat this tool as an oracle: independently held adjudication records
and the code/patch pairing must be audited outside the systems being compared.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

# Support both 'python -m research.tools.X' and documented direct-script CLI.
if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.tools.adjudication import adjudicate, check_support
from research.tools.assurance import assess, AssuranceError
from research.tools.reference_policies import COMPARISON_POLICIES
from research.tools.evaluate import (
    EvidenceError, _is_id, _parse_json, _read_pinned, evaluate,
)

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
VERDICTS = {"verified", "rejected", "inconclusive"}


def _check(ok: bool, message: str) -> None:
    if not ok:
        raise EvidenceError(message)


def _pin(path: Path, root: Path) -> dict[str, str]:
    return {"path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                      allow_nan=False) + "\n"


def assemble(config_path: Path) -> tuple[Path, dict[str, Any]]:
    """Build paired study files next to an externally prepared evidence index.

    No missing pair or unavailable adjudication is ever silently discarded.
    All output files are created exactly once. Analysis is descriptive only.
    """
    config_path = config_path.resolve()
    root = config_path.parent
    cfg = _parse_json(config_path.read_bytes(), config_path.name)
    _check(type(cfg) is dict and set(cfg) == {
        "schema_version", "study_id", "dataset_id", "source_commit",
        "repetitions", "policies", "cases"
    } and type(cfg["schema_version"]) is int and cfg["schema_version"] == 1,
           "Invalid paired study configuration")
    study_id = cfg["study_id"]
    _check(_is_id(study_id) and _is_id(cfg["dataset_id"]), "Invalid study/dataset ID")
    _check(type(cfg["source_commit"]) is str and
           SHA40.fullmatch(cfg["source_commit"]) is not None,
           "Invalid CodeTwin source commit")
    _check(type(cfg["repetitions"]) is int and 1 <= cfg["repetitions"] <= 20,
           "Paired repetitions must be 1..20")
    policies = cfg["policies"]
    required_policies = {"codetwin_v1_internal", "evidence_gated"}
    _check(type(policies) is list and all(type(p) is str for p in policies)
           and len(policies) == len(set(policies))
           and required_policies <= set(policies) <= required_policies | COMPARISON_POLICIES,
           "Require unchanged CodeTwin v1 and evidence-gated with only supported reference or ablation policies")
    cases = cfg["cases"]
    _check(type(cases) is list and 1 <= len(cases) <= 200,
           "Study requires 1..200 matched cases")

    cases_output: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    pairings_output: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    seen_receipts: set[str] = set()
    for case in cases:
        _check(type(case) is dict and set(case) == {
            "case_id", "project_id", "condition", "adjudication", "observations",
            "pairings"
        }, "Invalid paired case schema")
        case_id = case["case_id"]
        _check(_is_id(case_id) and case_id not in seen_cases and
               _is_id(case["project_id"]) and _is_id(case["condition"]),
               "Invalid/duplicate case, project, or condition")
        seen_cases.add(case_id)

        assessment = _read_pinned(root, case["adjudication"])
        truth = adjudicate(assessment, case_id=case_id,
                           source_commit=cfg["source_commit"])
        support = _read_pinned(root, assessment["evidence"])
        check_support(support, case_id=case_id,
                      source_commit=cfg["source_commit"])
        cases_output.append({
            "case_id": case_id, "project_id": case["project_id"],
            "condition": case["condition"], "ground_truth": truth,
            "oracle": case["adjudication"],
        })
        rows = case["observations"]
        _check(type(rows) is list and len(rows) == len(policies) * cfg["repetitions"],
               f"{case_id}: incomplete paired policy x repetition matrix")
        seen_pairs: set[tuple[str, int]] = set()
        candidate_records: dict[int, dict[str, str]] = {}
        candidate_anchors: dict[int, dict[str, str]] = {}
        for row in rows:
            _check(type(row) is dict and
                   set(row) == ({"policy", "repetition", "elapsed_ms", "receipt",
                                 "record", "anchors"}
                                if row.get("policy") == "evidence_gated"
                                else {"policy", "repetition", "elapsed_ms", "receipt"}),
                   f"{case_id}: invalid observation schema")
            policy, repetition = row["policy"], row["repetition"]
            _check(type(policy) is str and policy in policies and
                   type(repetition) is int and 0 <= repetition < cfg["repetitions"],
                   f"{case_id}: unknown policy or repetition")
            _check((policy, repetition) not in seen_pairs,
                   f"{case_id}: duplicated paired observation")
            seen_pairs.add((policy, repetition))
            elapsed = row["elapsed_ms"]
            _check(type(elapsed) in (int, float) and 0 <= elapsed < 1e9,
                   f"{case_id}: invalid elapsed milliseconds")
            ref = row["receipt"]
            receipt = _read_pinned(root, ref)
            _check(type(receipt) is dict and
                   receipt.get("case_id") == case_id and
                   receipt.get("policy") == policy and
                   receipt.get("verdict") in VERDICTS,
                   f"{case_id}: receipt identity, policy or verdict mismatch")
            if policy == "codetwin_v1_internal":
                _check(receipt.get("source_commit") == cfg["source_commit"] and
                       receipt.get("claim_scope") is not None and
                       receipt.get("source") ==
                       "Read-only SQLite snapshot of codetwin-core/src/repair_workflow.rs tables",
                       f"{case_id}: baseline is not an original CodeTwin v1 export")
                status = receipt.get("latest_internal_status")
                expected_baseline = ("verified" if status == "verified" else
                                     "rejected" if status == "mismatch" else
                                     "inconclusive" if status in
                                     ("incomplete", "applied_finding_open", "not_run")
                                     else None)
                _check(expected_baseline is not None and
                       receipt["verdict"] == expected_baseline,
                       f"{case_id}: baseline verdict contradicts original verifier status")
                runs = receipt.get("verification_runs")
                _check(type(runs) is list and
                       (not runs if status == "not_run" else
                        bool(runs) and type(runs[0]) is dict and
                        runs[0].get("status") == status),
                       f"{case_id}: baseline verification history is inconsistent")
            elif policy == "evidence_gated":
                # Recompute the experimental decision from immutable, pinned inputs;
                # do not accept a hand-edited label or self-described "pass".
                record = _read_pinned(root, row["record"])
                anchors = _read_pinned(root, row["anchors"])
                try:
                    rebuilt = assess(record, anchors).as_dict()
                except (AssuranceError, TypeError, ValueError) as exc:
                    raise EvidenceError(
                        f"{case_id}: invalid evidence-gated decision inputs: {exc}"
                    ) from exc
                _check(receipt == rebuilt,
                       f"{case_id}: evidence-gated receipt differs from replayed decision")
                candidate_records[repetition] = row["record"]
                candidate_anchors[repetition] = row["anchors"]
            # Reference and ablation rows are independently replayed against the same pinned
            # candidate record and anchors by evaluate before outputs are kept.
            _check(type(ref) is dict and type(ref.get("path")) is str and
                   ref["path"] not in seen_receipts,
                   f"{case_id}: reused policy receipt; repetitions must be distinct")
            seen_receipts.add(ref["path"])
            observations.append({
                "case_id": case_id, "policy": policy, "repetition": repetition,
                "verdict": receipt["verdict"], "elapsed_ms": elapsed, "receipt": ref,
            })
        _check(len(seen_pairs) == len(policies) * cfg["repetitions"],
               f"{case_id}: missing policy/repetition pair")
        pairing_declarations = case["pairings"]
        _check(type(pairing_declarations) is list and
               len(pairing_declarations) == cfg["repetitions"],
               f"{case_id}: incomplete byte-pairing evidence")
        seen_pairing_repetitions: set[int] = set()
        for item in pairing_declarations:
            _check(type(item) is dict and set(item) == {"repetition", "receipt"},
                   f"{case_id}: invalid byte-pairing declaration")
            repetition = item["repetition"]
            _check(type(repetition) is int and
                   0 <= repetition < cfg["repetitions"] and
                   repetition not in seen_pairing_repetitions,
                   f"{case_id}: invalid/duplicate byte-pairing repetition")
            seen_pairing_repetitions.add(repetition)
            pairings_output.append({
                "case_id": case_id, "repetition": repetition,
                "receipt": item["receipt"],
                "candidate_record": candidate_records[repetition],
                "candidate_anchors": candidate_anchors[repetition],
            })

    outputs = [
        root / f"{study_id}-ground-truth.json",
        root / f"{study_id}-observations.json",
        root / f"{study_id}-pairings.json",
        root / f"{study_id}-manifest.json",
        root / f"{study_id}-analysis.json",
    ]
    _check(all(not path.exists() for path in outputs),
           "Refusing to overwrite previously assembled study evidence")
    manifest = {
        "schema_version": 2, "study_id": study_id,
        "dataset_id": cfg["dataset_id"],
        "source_commit": cfg["source_commit"],
        "repetitions": cfg["repetitions"],
        "policies": policies,
    }
    owned: list[Path] = []
    try:
        for path, value in zip(outputs[:3], (cases_output, observations,
                                            pairings_output)):
            with path.open("x", encoding="utf-8") as handle:
                owned.append(path)
                handle.write(_canonical(value))
        manifest["ground_truth"] = _pin(outputs[0], root)
        manifest["observations"] = _pin(outputs[1], root)
        manifest["pairings"] = _pin(outputs[2], root)
        with outputs[3].open("x", encoding="utf-8") as handle:
            owned.append(outputs[3])
            handle.write(_canonical(manifest))
        # Evaluation independently re-checks all source evidence and labels.
        report = evaluate(outputs[3])
        with outputs[4].open("x", encoding="utf-8") as handle:
            owned.append(outputs[4])
            handle.write(_canonical(report))
    except Exception:
        for path in owned:
            path.unlink(missing_ok=True)
        raise
    return outputs[3], report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        path, report = assemble(args.config)
    except (EvidenceError, OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Paired study assembly failed: {exc}\n")
    print(f"{path}: {report['cases']} cases, "
          f"{report['observation_count']} verified paired records "
          "(not a claim of empirical superiority)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
