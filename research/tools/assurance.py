#!/usr/bin/env python3
"""Offline, fail-closed research prototype for evidence-dependent patch verdicts.

This is NOT wired into the production CodeTwin-ML repair workflow. Digest
anchors have to be obtained through an independent, trusted channel. Hashes
alone are not signatures, exploit proofs, or proof of trustworthy oracles.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

HEX = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9_.:-]{1,100}\Z")
CONTROL_NAMES = frozenset({"approval_anchor", "oracle_anchor", "witness_anchor",
                          "authorization_binding", "scope", "freshness",
                          "oracle_binding", "final_observation"})


class AssuranceError(ValueError):
    """Invalid or ambiguous input, not a completed experiment observation."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise AssuranceError(message)


def _object(value: Any, fields: set[str], name: str) -> dict[str, Any]:
    _require(type(value) is dict and set(value) == fields,
             f"{name}: expected fields {sorted(fields)}")
    return value


def _digest(value: Any, name: str) -> str:
    _require(isinstance(value, str) and HEX.fullmatch(value) is not None,
             f"{name}: expected lowercase SHA-256")
    return value


def _integer(value: Any, name: str) -> int:
    _require(type(value) is int and 0 <= value <= 32503680000,
             f"{name}: expected nonnegative Unix timestamp through year 3000")
    return value


def _path(value: Any) -> str:
    _require(isinstance(value, str) and 0 < len(value) <= 256,
             "Changed path must be a nonempty relative path")
    _require(not value.startswith("/") and "\\" not in value and ":" not in value
             and "//" not in value and all(segment not in ("", ".", "..")
             for segment in value.split("/")), "Unsafe/noncanonical repository path")
    return value


def _paths(values: Any, name: str) -> list[str]:
    _require(isinstance(values, list) and 0 < len(values) <= 100,
             f"{name} must contain 1..100 paths")
    paths = [_path(v) for v in values]
    _require(len(set(paths)) == len(paths), f"{name} has repeated paths")
    return paths


def _identity(value: Any, name: str) -> str:
    _require(isinstance(value, str) and NAME.fullmatch(value) is not None,
             f"Invalid {name}")
    return value


def canonical_sha256(value: dict[str, Any]) -> str:
    """Stable JSON digest for a trusted external anchor, not an attestation."""
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                    separators=(",", ":"), ensure_ascii=True,
                                    allow_nan=False).encode("ascii")).hexdigest()


def _load(path: Path) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            _require(key not in result, f"Duplicate JSON field: {key}")
            result[key] = value
        return result
    try:
        value = json.loads(path.read_text(encoding="utf-8"),
                           object_pairs_hook=no_duplicates,
                           parse_constant=lambda token: (_ for _ in ()).throw(
                               AssuranceError(f"Non-finite numeric value: {token}")))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AssuranceError(f"Unable to read strict JSON {path}: {exc}") from exc
    _require(isinstance(value, dict), f"{path}: JSON object required")
    return value


def validate_record(record: Any) -> dict[str, Any]:
    root = _object(record, {"schema_version", "case_id", "approval", "application",
                            "verification", "final_observation"}, "record")
    _require(type(root["schema_version"]) is int and root["schema_version"] == 1,
             "Unsupported record schema")
    _identity(root["case_id"], "case_id")
    approval = _object(root["approval"], {"source_sha256", "patch_sha256",
                                         "allowed_paths", "issued_at", "expires_at"}, "approval")
    _digest(approval["source_sha256"], "approval.source_sha256")
    _digest(approval["patch_sha256"], "approval.patch_sha256")
    _paths(approval["allowed_paths"], "approval.allowed_paths")
    _integer(approval["issued_at"], "approval.issued_at")
    _integer(approval["expires_at"], "approval.expires_at")
    application = _object(root["application"], {"source_before_sha256", "patch_sha256",
                                               "source_after_sha256", "changed_paths",
                                               "applied_at"}, "application")
    for field in ("source_before_sha256", "patch_sha256", "source_after_sha256"):
        _digest(application[field], "application." + field)
    _paths(application["changed_paths"], "application.changed_paths")
    _integer(application["applied_at"], "application.applied_at")
    verification = _object(root["verification"], {"source_after_sha256", "exploit", "functional"},
                           "verification")
    _digest(verification["source_after_sha256"], "verification.source_after_sha256")
    for key in ("exploit", "functional"):
        # Missing/unavailable oracle observations are represented as null, never inferred.
        oracle = verification[key]
        if oracle is None:
            continue
        _object(oracle, {"source_after_sha256", "result", "finished_at", "executor_id"},
                "verification." + key)
        _digest(oracle["source_after_sha256"], key + ".source_after_sha256")
        _require(oracle["result"] in ("passed", "failed", "unavailable")
                 and type(oracle["result"]) is str, f"Invalid {key} result")
        _integer(oracle["finished_at"], key + ".finished_at")
        _identity(oracle["executor_id"], key + ".executor_id")
    witness = root["final_observation"]
    if witness is not None:
        _object(witness, {"source_after_sha256", "observed_at"}, "final_observation")
        _digest(witness["source_after_sha256"], "final_observation.source_after_sha256")
        _integer(witness["observed_at"], "final_observation.observed_at")
    return root


def validate_anchors(anchors: Any) -> dict[str, Any]:
    result = _object(anchors, {"case_id", "approval_sha256", "oracle_sha256",
                               "witness_sha256"}, "external anchors")
    _identity(result["case_id"], "anchor case ID")
    for key in ("approval_sha256", "oracle_sha256", "witness_sha256"):
        if result[key] is not None:
            _digest(result[key], "external anchors." + key)
    return result


@dataclass(frozen=True)
class Decision:
    case_id: str
    policy: str
    verdict: str
    reasons: tuple[str, ...]
    gates: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, "case_id": self.case_id, "policy": self.policy,
                "verdict": self.verdict, "reasons": list(self.reasons),
                "gates": list(self.gates),
                "qualification": "Research prototype: anchor custody and oracle correctness are external assumptions."}


def assess(record: dict[str, Any], anchors: dict[str, Any] | None,
           *, policy: str = "evidence_gated",
           disabled_controls: frozenset[str] = frozenset()) -> Decision:
    """Same repair attempt, different verification policies; no actions executed."""
    record = validate_record(record)
    _require(policy in ("evidence_gated", "tests_only"), "Unknown policy")
    _require(disabled_controls.issubset(CONTROL_NAMES), "Unknown ablation control")
    _require(policy == "evidence_gated" or not disabled_controls,
             "Ablations are meaningful only on evidence_gated")
    if anchors is not None:
        anchors = validate_anchors(anchors)
        _require(anchors["case_id"] == record["case_id"], "Wrong case's trust anchors")
    approval = record["approval"]
    applied = record["application"]
    verification = record["verification"]
    witness = record["final_observation"]
    reasons: list[str] = []
    gates: list[str] = []
    unknown: list[str] = []
    bad: list[str] = []

    def check(control: str, passed: bool, reason: str) -> None:
        if control in disabled_controls:
            gates.append("disabled:" + control)
        elif not passed:
            bad.append(reason)
        else:
            gates.append("passed:" + control)

    if policy == "evidence_gated":
        for key, field, value in (
            ("approval_anchor", "approval_sha256", approval),
            ("oracle_anchor", "oracle_sha256", verification),
            ("witness_anchor", "witness_sha256", witness),
        ):
            if key in disabled_controls:
                gates.append("disabled:" + key)
            elif anchors is None or anchors[field] is None or value is None:
                unknown.append("unanchored:" + key)
            else:
                check(key, anchors[field] == canonical_sha256(value), "digest_mismatch:" + key)

        check("authorization_binding",
              applied["source_before_sha256"] == approval["source_sha256"]
              and applied["patch_sha256"] == approval["patch_sha256"]
              and applied["source_after_sha256"] != applied["source_before_sha256"],
              "approval_application_mismatch")
        check("scope", set(applied["changed_paths"]).issubset(set(approval["allowed_paths"])),
              "out_of_scope_change")
        check("freshness", approval["issued_at"] <= applied["applied_at"] <= approval["expires_at"],
              "stale_or_premature_approval")
        check("oracle_binding", verification["source_after_sha256"] == applied["source_after_sha256"]
              and all(oracle is None or
                      (oracle["source_after_sha256"] == applied["source_after_sha256"] and
                       oracle["finished_at"] >= applied["applied_at"])
                      for oracle in (verification["exploit"], verification["functional"])),
              "oracle_revision_or_order_mismatch")
        if "final_observation" in disabled_controls:
            gates.append("disabled:final_observation")
        elif witness is None:
            unknown.append("missing_final_observation")
        else:
            finished = [v["finished_at"] for v in (verification["exploit"],
                                                      verification["functional"]) if v is not None]
            check("final_observation", witness["source_after_sha256"] == applied["source_after_sha256"]
                  and witness["observed_at"] >= max([applied["applied_at"], *finished]),
                  "post_verification_revision_mismatch")

    for key in ("exploit", "functional"):
        oracle = verification[key]
        if oracle is None or oracle["result"] == "unavailable":
            unknown.append("missing_or_unavailable:" + key)
        elif oracle["result"] == "failed":
            bad.append("failed:" + key)
        else:
            gates.append("passed:" + key)
    if bad:
        verdict = "rejected"
        reasons = sorted(set(bad))
    elif unknown:
        verdict = "inconclusive"
        reasons = sorted(set(unknown))
    else:
        verdict = "verified"
        reasons = ["all_enabled_gates_passed"]
    return Decision(record["case_id"], policy, verdict, tuple(reasons), tuple(gates))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--anchors", type=Path, help="Externally held independent digest anchors")
    parser.add_argument("--policy", choices=("evidence_gated", "tests_only"),
                        default="evidence_gated")
    parser.add_argument("--disable", action="append", default=[], choices=sorted(CONTROL_NAMES),
                        help="EXPERIMENTAL ablations only; never use for production decisions")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        record = _load(args.record)
        anchors = _load(args.anchors) if args.anchors else None
        result = assess(record, anchors, policy=args.policy,
                        disabled_controls=frozenset(args.disable))
        target = args.output.resolve()
        _require(not target.exists(), "Refuse to overwrite existing experiment receipt")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result.as_dict(), indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
    except (AssuranceError, OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Assurance input rejected: {exc}\n")
    print(f"{result.case_id}: {result.verdict} [{result.policy}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
