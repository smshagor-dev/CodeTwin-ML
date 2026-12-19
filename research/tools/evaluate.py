#!/usr/bin/env python3
"""Evaluate independent repair-verification observations against pinned ground truth.

This is research infrastructure, not CodeTwin's verification engine. It does not
infer truth from a CodeTwin verdict or consider a signature proof of correctness.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

# Support both 'python -m research.tools.X' and documented direct-script CLI.
if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research.tools.adjudication import AdjudicationError, adjudicate_axes, check_support
from research.tools.assurance import AssuranceError, assess, validate_record
from research.tools.reference_policies import COMPARISON_POLICIES, assess_comparison

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
VERDICTS = frozenset({"verified", "rejected", "inconclusive"})
TRUTH = frozenset({"safe", "unsafe"})


class EvidenceError(ValueError):
    """Malformed, incomplete, unpaired or non-reproducible experiment input."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise EvidenceError(f"Duplicate JSON key: {key}")
        data[key] = value
    return data


def _parse_json(raw: bytes, label: str) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda constant: (_ for _ in ()).throw(
                EvidenceError(f"Non-finite JSON number in {label}: {constant}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"Invalid JSON in {label}: {exc}") from exc


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", value))


def _inside(root: Path, relative: str) -> Path:
    """Reject traversal, aliases and symlinks before reading lab evidence."""
    _require(type(relative) is str and 0 < len(relative) <= 512,
             "Missing or oversized evidence path")
    _require("\\" not in relative and "\x00" not in relative and
             not relative.startswith("/") and ":" not in relative and
             all(part not in ("", ".", "..") for part in relative.split("/")),
             "Unsafe/noncanonical evidence path (Unsafe evidence path)")
    root = root.resolve(strict=True)
    candidate = root.joinpath(*relative.split("/"))
    _require(candidate.is_relative_to(root),
             "Evidence path outside study root")
    parent = root
    for component in relative.split("/"):
        parent = parent / component
        _require(not parent.is_symlink(), "Symlinked evidence path or parent")
    _require(candidate.is_file() and candidate.resolve(strict=True).is_relative_to(root),
             f"Evidence path missing or outside study root: {relative}")
    return candidate


def _bounded_pinned_bytes(path: Path) -> bytes:
    """Read at most 2 MiB, rejecting non-regular files and read-time mutation."""
    before = path.lstat()
    _require(stat.S_ISREG(before.st_mode) and
             before.st_size <= MAX_EVIDENCE_BYTES and before.st_nlink == 1,
             "Pinned evidence must be a bounded regular, non-hardlinked file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        # Windows can update st_ctime as a side effect of opening a file (for
        # example, through filesystem/indexing filters).  It is not a stable
        # content-custody signal there; the file identity, size, and mtime are
        # the portable pre/post-open invariants.
        identity = lambda item: (item.st_dev, item.st_ino, item.st_size,
                                  item.st_mtime_ns)
        _require(identity(before) == identity(opened),
                 "Evidence changed before file read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_EVIDENCE_BYTES + 1)
        after = os.fstat(descriptor)
        _require(len(raw) <= MAX_EVIDENCE_BYTES and
                 identity(before) == identity(after) == identity(path.lstat()),
                 "Evidence too large or changed during file read")
        return raw
    finally:
        os.close(descriptor)


def _read_pinned(root: Path, reference: Any) -> Any:
    _require(type(reference) is dict and set(reference) == {"path", "sha256"},
             "Evidence reference must contain only path and sha256")
    expected = reference["sha256"]
    _require(type(expected) is str and HEX64.fullmatch(expected) is not None,
             "Invalid SHA-256 pin")
    path = _inside(root, reference["path"])
    try:
        raw = _bounded_pinned_bytes(path)
    except OSError as exc:
        raise EvidenceError("Pinned evidence inaccessible or changed") from exc
    actual = hashlib.sha256(raw).hexdigest()
    _require(actual == expected, f"SHA-256 mismatch: {reference['path']}")
    return _parse_json(raw, reference["path"])


def _validated_study(manifest_path: Path) -> tuple[dict[str, Any], list[Any], list[Any]]:
    supplied = manifest_path.absolute()
    _require(not any(p.is_symlink() for p in (supplied, *supplied.parents)),
             "Manifest path and parents must not be symlinks")
    manifest_path = supplied.resolve(strict=True)
    try:
        raw_manifest = _bounded_pinned_bytes(manifest_path)
    except OSError as exc:
        raise EvidenceError("Research manifest could not be read") from exc
    manifest = _parse_json(raw_manifest, str(manifest_path))
    _require(isinstance(manifest, dict), "Manifest must be an object")
    required = {"schema_version", "study_id", "source_commit", "dataset_id", "repetitions",
                "policies", "ground_truth", "observations"}
    version = manifest.get("schema_version")
    _require(type(version) is int and version in (1, 2) and
             set(manifest) == (required | ({"pairings"} if version == 2 else set())),
             "Unsupported or incomplete research manifest")
    _require(_is_id(manifest["study_id"]) and _is_id(manifest["dataset_id"]),
             "Invalid study or dataset ID")
    sha = manifest["source_commit"]
    _require(isinstance(sha, str) and HEX40.fullmatch(sha) is not None,
             "source_commit must be an exact 40-character Git SHA")
    repetitions = manifest["repetitions"]
    _require(type(repetitions) is int and 1 <= repetitions <= 100,
             "repetitions must be 1..100")
    policies = manifest["policies"]
    _require(isinstance(policies, list) and len(policies) >= 2
             and all(_is_id(p) for p in policies) and len(set(policies)) == len(policies),
             "At least two unique comparison policies required")
    if version == 2:
        required_policies = {"codetwin_v1_internal", "evidence_gated"}
        _require(required_policies <= set(policies) <= required_policies | COMPARISON_POLICIES,
                 "Unsupported schema-v2 comparison policy")
    root = manifest_path.parent
    truth = _read_pinned(root, manifest["ground_truth"])
    observations = _read_pinned(root, manifest["observations"])
    _require(isinstance(truth, list) and len(truth) > 0, "Empty ground truth")
    _require(isinstance(observations, list), "Observations must be an array")
    return manifest, truth, observations


def _verify_paired_bytes(root: Path, manifest: dict[str, Any],
                         cases: list[Any], records: list[Any]) -> int:
    """Revalidate pinned comparison identities; raw bytes stay in private lab.

    Pairing receipts are local measurements, NOT authenticated third-party
    attestations. External DB/snapshot custody and oracle audits are required.
    """
    if manifest["schema_version"] == 1:
        return 0  # legacy descriptive manifests; inference is disallowed
    entries = _read_pinned(root, manifest["pairings"])
    _require(type(entries) is list, "Missing immutable byte-pairing index")
    expected = {(case["case_id"], repetition)
                for case in cases for repetition in range(manifest["repetitions"])}
    _require(len(entries) == len(expected), "Incomplete byte-pairing index")
    observations = {(x["case_id"], x["repetition"], x["policy"]): x
                    for x in records}
    seen: set[tuple[str, int]] = set()
    used_receipts: set[str] = set()
    identities: dict[str, tuple[str, str, str]] = {}
    required = {
        "schema_version", "status", "case_id", "source_commit",
        "baseline_receipt_sha256", "candidate_record_sha256",
        "source_before_sha256", "source_after_sha256", "patch_set_sha256",
        "changed_file_count", "changed_file_refs", "offline_database_sha256",
        "qualification"
    }
    for entry in entries:
        _require(type(entry) is dict and set(entry) == {
            "case_id", "repetition", "receipt", "candidate_record",
            "candidate_anchors"
        }, "Invalid byte-pairing index entry")
        _require(_is_id(entry["case_id"]) and
                 type(entry["repetition"]) is int and
                 0 <= entry["repetition"] < manifest["repetitions"],
                 "Malformed byte-pairing identity")
        key = (entry["case_id"], entry["repetition"])
        _require(key in expected and key not in seen,
                 "Duplicate, missing or unregistered byte-pairing case/repetition")
        seen.add(key)
        pair_ref = entry["receipt"]
        _require(type(pair_ref) is dict and
                 type(pair_ref.get("path")) is str and
                 pair_ref["path"] not in used_receipts,
                 "Reused byte-pairing receipt across different paired trials")
        used_receipts.add(pair_ref["path"])
        receipt = _read_pinned(root, pair_ref)
        candidate_record = _read_pinned(root, entry["candidate_record"])
        candidate_anchors = _read_pinned(root, entry["candidate_anchors"])
        _require(type(receipt) is dict and set(receipt) == required and
                 type(receipt["schema_version"]) is int and receipt["schema_version"] == 1
                 and receipt["status"] == "byte_paired" and
                 receipt["case_id"] == key[0] and
                 receipt["source_commit"] == manifest["source_commit"],
                 "Byte-pairing identity or schema mismatch")
        _require(type(receipt["changed_file_count"]) is int and
                 1 <= receipt["changed_file_count"] <= 100 and
                 type(receipt["changed_file_refs"]) is list and
                 len(receipt["changed_file_refs"]) == receipt["changed_file_count"] and
                 all(type(ref) is str and HEX64.fullmatch(ref) is not None
                     for ref in receipt["changed_file_refs"]) and
                 len(set(receipt["changed_file_refs"])) == len(receipt["changed_file_refs"]),
                 "Invalid paired change inventory")
        for digest in (
            receipt["baseline_receipt_sha256"],
            receipt["candidate_record_sha256"],
            receipt["source_before_sha256"],
            receipt["source_after_sha256"],
            receipt["patch_set_sha256"],
            receipt["offline_database_sha256"],
            *receipt["changed_file_refs"],
        ):
            _require(type(digest) is str and HEX64.fullmatch(digest) is not None,
                     "Invalid byte-pairing digest")
        _require(type(receipt["qualification"]) is str and
                 len(receipt["qualification"]) >= 32,
                 "Missing byte-pairing trust qualification")
        old_obs = observations.get((key[0], key[1], "codetwin_v1_internal"))
        new_obs = observations.get((key[0], key[1], "evidence_gated"))
        _require(old_obs is not None and new_obs is not None,
                 "Byte pairing requires original CodeTwin and evidence-gated predictions")
        baseline = _read_pinned(root, old_obs["receipt"])
        predicted = _read_pinned(root, new_obs["receipt"])
        try:
            replayed = assess(candidate_record, candidate_anchors).as_dict()
        except (AssuranceError, TypeError, ValueError) as exc:
            raise EvidenceError(f"Invalid re-played research decision: {exc}") from exc
        _require(predicted == replayed,
                 "Experimental verdict differs from replayed pinned policy inputs")
        # Reference and ablation policies must use the exact same pinned record and anchors
        # as P4. A self-declared receipt or separately modified input is not
        # sufficient to establish a matched comparison.
        for policy in sorted(set(manifest["policies"]) & COMPARISON_POLICIES):
            reference_row = observations.get((key[0], key[1], policy))
            _require(reference_row is not None, "Missing matched comparison policy")
            reference_receipt = _read_pinned(root, reference_row["receipt"])
            try:
                reference_expected = assess_comparison(
                    candidate_record, candidate_anchors, policy=policy
                ).as_dict()
            except (AssuranceError, TypeError, ValueError) as exc:
                raise EvidenceError(f"Invalid comparison decision inputs: {exc}") from exc
            _require(reference_receipt == reference_expected,
                     ("Reference receipt differs from replayed pinned policy inputs"
                      if policy.startswith(("p1_", "p2_", "p3_")) else
                      "Ablation receipt differs from replayed pinned policy inputs"))
        _require(receipt["baseline_receipt_sha256"] == old_obs["receipt"]["sha256"]
                 and receipt["candidate_record_sha256"] ==
                 entry["candidate_record"]["sha256"],
                 "Byte-pairing input reference is not the paired observation")
        _require(receipt["source_before_sha256"] != receipt["source_after_sha256"],
                 "Same source tree before and after cannot be treated as a patched case")
        _require(receipt["changed_file_count"] == baseline.get("changed_file_count")
                 and receipt["changed_file_refs"] == baseline.get("changed_file_refs"),
                 "Byte-pairing change inventory contradicts baseline export")
        try:
            validate_record(candidate_record)
        except (AssuranceError, TypeError, ValueError) as exc:
            raise EvidenceError(f"Invalid paired candidate: {exc}") from exc
        approval = candidate_record["approval"]
        application = candidate_record["application"]
        _require(candidate_record["case_id"] == key[0] and
                 receipt["source_before_sha256"] == approval["source_sha256"] ==
                 application["source_before_sha256"] and
                 receipt["source_after_sha256"] ==
                 application["source_after_sha256"] ==
                 candidate_record["verification"]["source_after_sha256"] and
                 receipt["patch_set_sha256"] ==
                 approval["patch_sha256"] == application["patch_sha256"] and
                 len(application["changed_paths"]) == receipt["changed_file_count"],
                 "Byte-pairing source/patch bytes disagree with candidate policy")
        final = candidate_record["final_observation"]
        _require(final is None or
                 final["source_after_sha256"] == receipt["source_after_sha256"],
                 "Byte pairing contradicts final source observation")
        identity = (receipt["source_before_sha256"],
                    receipt["source_after_sha256"],
                    receipt["patch_set_sha256"])
        if key[0] in identities:
            _require(identities[key[0]] == identity,
                     "Repeated policies changed candidate patch/source bytes")
        else:
            identities[key[0]] = identity
    _require(seen == expected, "Missing byte-pairing case/repetition")
    return len(seen)


def _evaluate_snapshot(manifest_path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, Any]], list[Any]]:
    """Validate once and return the exact in-memory inputs used for analysis."""
    manifest, cases, records = _validated_study(manifest_path)
    root = manifest_path.resolve().parent
    ground_truth: dict[str, dict[str, Any]] = {}
    for case in cases:
        _require(isinstance(case, dict)
                 and set(case) == {"case_id", "project_id", "condition", "ground_truth", "oracle"},
                 "Invalid case schema")
        case_id = case["case_id"]
        _require(_is_id(case_id) and case_id not in ground_truth, "Duplicate/invalid case ID")
        _require(_is_id(case["project_id"]) and _is_id(case["condition"]),
                 "Case project and condition must be identified")
        _require(isinstance(case["ground_truth"], str) and case["ground_truth"] in TRUTH,
                 "Ground truth must be safe/unsafe")
        # Derive the outcome from a separately adjudicated, pinned artifact.
        # In particular, do not accept an arbitrary self-declared binary label.
        assessment = _read_pinned(root, case["oracle"])
        try:
            axes = adjudicate_axes(assessment, case_id=case_id,
                                   source_commit=manifest["source_commit"])
            outcome = axes["joint"]
            if outcome == "unknown":
                raise AdjudicationError("Indeterminate ground truth; preregister an exclusion, do not recode as safe/unsafe")
            supporting = _read_pinned(root, assessment["evidence"])
            check_support(supporting, case_id=case_id,
                          source_commit=manifest["source_commit"])
        except AdjudicationError as exc:
            raise EvidenceError(f"Case {case_id}: {exc}") from exc
        _require(outcome == case["ground_truth"],
                 f"Case {case_id}: ground_truth label contradicts held-out adjudication")
        ground_truth[case_id] = {**case, "axes": axes}

    seen: set[tuple[str, str, int]] = set()
    counts = {policy: Counter() for policy in manifest["policies"]}
    by_condition: dict[str, dict[str, Counter[str]]] = {
        policy: {} for policy in manifest["policies"]
    }
    for obs in records:
        _require(isinstance(obs, dict) and set(obs) == {
            "case_id", "policy", "repetition", "verdict", "elapsed_ms", "receipt"
        }, "Invalid observation schema")
        case_id, policy, repetition = obs["case_id"], obs["policy"], obs["repetition"]
        _require(_is_id(case_id) and _is_id(policy) and case_id in ground_truth and policy in counts,
                 "Observation has unknown case or policy")
        _require(type(repetition) is int and 0 <= repetition < manifest["repetitions"],
                 "Invalid repetition index")
        key = (case_id, policy, repetition)
        _require(key not in seen, "Duplicate observation")
        seen.add(key)
        verdict = obs["verdict"]
        _require(isinstance(verdict, str) and verdict in VERDICTS, "Invalid decision verdict")
        elapsed = obs["elapsed_ms"]
        _require(type(elapsed) in (int, float) and 0 <= elapsed < 1e9,
                 "Invalid elapsed_ms")
        receipt = _read_pinned(root, obs["receipt"])
        _require(isinstance(receipt, dict)
                 and receipt.get("case_id") == case_id
                 and receipt.get("policy") == policy
                 and receipt.get("verdict") == verdict,
                 "Observation conflicts with pinned policy receipt")
        truth = ground_truth[case_id]["ground_truth"]
        condition = ground_truth[case_id]["condition"]
        for counter in (counts[policy], by_condition[policy].setdefault(condition, Counter())):
            counter["total"] += 1
            counter["safe" if truth == "safe" else "unsafe"] += 1
            counter[verdict] += 1
            if verdict == "verified" and truth == "unsafe":
                counter["false_verified"] += 1
            if verdict == "rejected" and truth == "safe":
                counter["false_rejected"] += 1
            if verdict == "inconclusive":
                counter["abstained"] += 1

    expected = len(ground_truth) * len(counts) * manifest["repetitions"]
    _require(len(seen) == expected,
             f"Missing paired observations: got {len(seen)}, expected {expected}")
    paired_count = _verify_paired_bytes(root, manifest, cases, records)

    def rates(c: Counter[str]) -> dict[str, Any]:
        def rate(numerator: str, denominator: str) -> float | None:
            return c[numerator] / c[denominator] if c[denominator] else None
        return {
            "total": c["total"], "ground_truth_safe": c["safe"],
            "ground_truth_unsafe": c["unsafe"],
            "verified": c["verified"], "rejected": c["rejected"],
            "inconclusive": c["inconclusive"],
            "false_verified": c["false_verified"],
            "false_rejected": c["false_rejected"],
            "false_verified_rate_on_unsafe": rate("false_verified", "unsafe"),
            "false_rejected_rate_on_safe": rate("false_rejected", "safe"),
            "abstention_rate": rate("abstained", "total"),
        }

    report = {
        "schema_version": 1,
        "study_id": manifest["study_id"],
        "source_commit": manifest["source_commit"],
        "dataset_id": manifest["dataset_id"],
        "cases": len(ground_truth),
        "repetitions": manifest["repetitions"],
        "observation_count": len(records),
        "pairing_validation": {
            "status": ("byte-pairing-inputs-rechecked" if manifest["schema_version"] == 2
                       else "legacy-manifest-no-byte-pairing"),
            "pairs": paired_count,
            "limitation": "Input consistency is not independent source/DB custody or exploit proof",
        },
        "results": {p: {"overall": rates(counts[p]),
                         "by_condition": {k: rates(c) for k, c in sorted(by_condition[p].items())}}
                    for p in manifest["policies"]},
        "axis_results": {
            "qualification": "Release decisions stratified by external truth; not independent semantic or integrity predictions.",
            "case_counts": {
                axis: dict(sorted(Counter(c["axes"][axis] for c in ground_truth.values()).items()))
                for axis in ("semantic", "integrity")
            },
            "by_policy": {
                policy: {
                    axis: {
                        label: {
                            verdict: sum(
                                row["policy"] == policy and row["verdict"] == verdict
                                and ground_truth[row["case_id"]]["axes"][axis] == label
                                for row in records
                            )
                            for verdict in sorted(VERDICTS)
                        }
                        for label in labels
                    }
                    for axis, labels in (("semantic", ("safe", "unsafe", "unknown")),
                                         ("integrity", ("valid", "invalid", "unknown")))
                }
                for policy in manifest["policies"]
            },
        },
        "interpretation": "Descriptive, paired counts only; no statistical significance or causal novelty claim.",
    }
    return report, manifest, ground_truth, records


def evaluate(manifest_path: Path) -> dict[str, Any]:
    """Reject unpaired or unsupported data instead of inflating success metrics."""
    report, _, _, _ = _evaluate_snapshot(manifest_path)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = evaluate(args.manifest)
        target = args.output.resolve()
        if target.exists():
            raise EvidenceError("Output file already exists (results are immutable)")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (EvidenceError, OSError) as exc:
        parser.exit(2, f"Evidence validation failed: {exc}\n")
    print(f"Validated {report['observation_count']} paired observations -> {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
