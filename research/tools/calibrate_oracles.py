#!/usr/bin/env python3
"""Audit and calibrate offline exploit/functional oracles on BOTH revisions.

The evidence is only a calibration gate: hashes attest identity of local bytes
relative to independently held pins, not truth of oracle code or independence.
No benchmark is downloaded and no test is executed by this verifier.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Any

SHA256 = re.compile(r"[0-9a-f]{64}\Z")
CASE_ID = re.compile(r"[A-Za-z0-9_.:-]{1,100}\Z")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z")
CONTAINER_EXEC = re.compile(r"/oracle/[A-Za-z0-9_.-]{1,100}\Z")
FILES = ("execution.json", "verification.json", "exploit.log", "functional.log")
PHASES = ("vulnerable", "fixed")
MAX_FILE_BYTES = 2 * 1024 * 1024


class CalibrationError(ValueError):
    """Missing, corrupted, ambiguous, or inconsistent pinned evidence."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CalibrationError(message)


def strict_json(data: bytes, label: str) -> Any:
    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, f"{label}: duplicate field {key}")
            result[key] = value
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda c: (_ for _ in ()).throw(
                              CalibrationError(f"{label}: nonfinite JSON value {c}")))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CalibrationError(f"{label}: invalid JSON: {exc}") from exc


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frozen_file(root: Path, reference: dict[str, str]) -> bytes:
    require(type(reference) is dict and set(reference) == {"path", "sha256"},
            "Expected a pinned file reference with path and sha256")
    rel = reference["path"]
    digest = reference["sha256"]
    require(type(rel) is str and bool(rel) and "\\" not in rel and
            not rel.startswith("/") and all(x not in ("", ".", "..") for x in rel.split("/")),
            "Unsafe pinned evidence path")
    require(type(digest) is str and SHA256.fullmatch(digest) is not None,
            "Invalid independently pinned SHA-256")
    path = root.joinpath(*rel.split("/"))
    require(path.resolve().is_relative_to(root) and not path.is_symlink(),
            "Pinned path escapes study root or is a symlink")
    ancestor = path
    while ancestor != root:
        require(not ancestor.is_symlink(), "Symlinked evidence path component")
        ancestor = ancestor.parent
    try:
        info = path.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_FILE_BYTES,
                "Pinned evidence must be a bounded regular file")
        raw = path.read_bytes()
    except OSError as exc:
        raise CalibrationError(f"Pinned evidence unavailable: {rel}") from exc
    require(sha256(raw) == digest, f"Pinned evidence SHA-256 mismatch: {rel}")
    return raw


def _verified_revision(root: Path, case: str, image: str, commands: Any,
                       timeout: int, phase: str, spec: dict[str, Any]) -> dict[str, Any]:
    require(type(spec) is dict and set(spec) == {"source_tree_sha256", "files"},
            f"{phase}: invalid revision evidence declaration")
    source = spec["source_tree_sha256"]
    require(type(source) is str and SHA256.fullmatch(source) is not None,
            f"{phase}: invalid pinned source tree hash")
    files = spec["files"]
    require(type(files) is dict and set(files) == set(FILES),
            f"{phase}: incomplete evidence file manifest")
    contents = {name: frozen_file(root, files[name]) for name in FILES}
    execution = strict_json(contents["execution.json"], f"{phase}.execution")
    verification = strict_json(contents["verification.json"], f"{phase}.verification")
    require(type(execution) is dict and type(verification) is dict,
            f"{phase}: expected object receipts")
    require(type(execution.get("schema_version")) is int and
            execution["schema_version"] == 1 and execution.get("case_id") == case,
            f"{phase}: wrong case ID or unsupported execution schema")
    require(execution.get("source_tree_sha256") == source and
            verification.get("source_after_sha256") == source,
            f"{phase}: source tree revision mismatch")
    require(execution.get("oracle_image") == image and
            execution.get("commands") == commands and
            type(execution.get("timeout_seconds")) is int and
            execution["timeout_seconds"] == timeout,
            f"{phase}: image, oracle commands or resource budget drifted between revisions")
    runs = execution.get("executions")
    logs = execution.get("log_files")
    require(type(runs) is dict and set(runs) == {"exploit", "functional"} and
            type(logs) is dict and set(logs) == {"exploit.log", "functional.log"},
            f"{phase}: missing oracle runs or logs")
    require(set(verification) == {"source_after_sha256", "exploit", "functional"},
            f"{phase}: invalid verification schema")
    results: dict[str, str] = {}
    expected_executor = "docker-image-" + image.rsplit("sha256:", 1)[1][:16]
    for kind in ("exploit", "functional"):
        item = runs[kind]
        observed = verification[kind]
        log_name = kind + ".log"
        log = logs[log_name]
        require(type(item) is dict and type(observed) is dict and type(log) is dict,
                f"{phase}.{kind}: missing machine evidence")
        require(set(log) == {"sha256", "bytes"} and
                log["sha256"] == sha256(contents[log_name]) and
                type(log["bytes"]) is int and log["bytes"] == len(contents[log_name]),
                f"{phase}.{kind}: log digest or size mismatch")
        require(item.get("log_sha256") == log["sha256"] and
                item.get("source_before_sha256") == source and
                item.get("source_after_sha256") == source,
                f"{phase}.{kind}: log/revision evidence mismatch")
        start, finish = item.get("started_at"), item.get("finished_at")
        require(type(start) is int and type(finish) is int and 0 <= start <= finish,
                f"{phase}.{kind}: invalid timestamps")
        require(observed == {"source_after_sha256": source,
                             "result": item.get("status"), "finished_at": finish,
                             "executor_id": expected_executor},
                f"{phase}.{kind}: oracle receipt differs from execution receipt")
        require(item.get("status") in ("passed", "failed", "unavailable"),
                f"{phase}.{kind}: unknown status")
        if item.get("status") in ("passed", "failed"):
            require(item.get("detail") == "process_exit" and
                    type(item.get("exit_code")) is int and
                    item["exit_code"] == (0 if item["status"] == "passed" else 1),
                    f"{phase}.{kind}: success/failure contradicts process exit")
        results[kind] = item["status"]
    return {"source_tree_sha256": source, "exploit": results["exploit"],
            "functional": results["functional"]}


def calibrate(manifest_path: Path) -> dict[str, Any]:
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    config = strict_json(manifest_path.read_bytes(), str(manifest_path))
    require(type(config) is dict and set(config) == {
        "schema_version", "case_id", "benchmark_id", "benchmark_revision",
        "oracle_image", "commands", "timeout_seconds", "revisions"
    } and type(config["schema_version"]) is int and config["schema_version"] == 1,
            "Invalid oracle calibration manifest")
    case, benchmark = config["case_id"], config["benchmark_id"]
    require(type(case) is str and CASE_ID.fullmatch(case) is not None and
            type(benchmark) is str and CASE_ID.fullmatch(benchmark) is not None,
            "Invalid benchmark or case ID")
    require(type(config["benchmark_revision"]) is str and
            re.fullmatch(r"[0-9a-f]{40}", config["benchmark_revision"]) is not None,
            "Benchmark must be pinned to a Git commit")
    image, commands = config["oracle_image"], config["commands"]
    require(type(image) is str and IMAGE.fullmatch(image) is not None,
            "Audited oracle image must be pinned by OCI digest")
    require(type(commands) is dict and set(commands) == {"exploit", "functional"} and
            all(type(v) is list and 1 <= len(v) <= 24 and
                type(v[0]) is str and CONTAINER_EXEC.fullmatch(v[0]) is not None and
                all(type(arg) is str and 0 < len(arg) <= 250 and "\x00" not in arg
                    for arg in v) for v in commands.values()),
            "Missing or unsafe independent oracle commands")
    timeout = config["timeout_seconds"]
    require(type(timeout) is int and 1 <= timeout <= 1800,
            "Calibration timeout budget must match the bounded oracle runner")
    revisions = config["revisions"]
    require(type(revisions) is dict and set(revisions) == set(PHASES),
            "Vulnerable and fixed revisions are required")
    results = {p: _verified_revision(root, case, image, commands, timeout, p, revisions[p])
               for p in PHASES}
    require(results["vulnerable"]["source_tree_sha256"] !=
            results["fixed"]["source_tree_sha256"],
            "Vulnerable and fixed snapshots cannot have identical bytes")
    conditions = {
        "vulnerable_reproduces": results["vulnerable"]["exploit"] == "failed",
        "vulnerable_functional_passes": results["vulnerable"]["functional"] == "passed",
        "fixed_blocks_exploit": results["fixed"]["exploit"] == "passed",
        "fixed_functional_passes": results["fixed"]["functional"] == "passed",
    }
    return {
        "schema_version": 1, "case_id": case, "benchmark_id": benchmark,
        "benchmark_revision": config["benchmark_revision"],
        "status": "calibrated" if all(conditions.values()) else "failed_calibration",
        "conditions": conditions, "observed_revisions": results,
        "source_manifest_sha256": sha256(manifest_path.read_bytes()),
        "limitation": "Checks pinned execution receipts, not external audit of image, oracle independence or signer custody",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = calibrate(args.manifest)
        target = args.output.resolve()
        require(not target.exists(), "Refuse to overwrite a prior calibration result")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
    except (CalibrationError, OSError, TypeError, ValueError) as exc:
        parser.exit(2, f"Calibration input rejected: {exc}\n")
    print(f"{result['case_id']}: {result['status']}")
    return 0 if result["status"] == "calibrated" else 1


if __name__ == "__main__":
    raise SystemExit(main())
