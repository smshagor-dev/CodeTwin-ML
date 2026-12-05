#!/usr/bin/env python3
"""Deterministic offline Vul4Py pilot selection, never a benchmark result.

A 'candidate' is not an oracle calibrated case. Independent executable-oracle,
source/license, authorship, and source-tree custody audits remain mandatory.
No network, Docker, model inference, source cloning or vulnerability test is run.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import stat
from typing import Any
import xml.etree.ElementTree as ET

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\Z")
REPO = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?\Z")
CSV_FIELDS = ("vuln_id", "repo_url", "fix_commit")
SCAN_FIELDS = ("cve_id", "status", "verdict_src", "func_vuln_rc", "func_fixed_rc",
               "exploit_vuln_rc", "exploit_fixed_rc", "fv_pfes", "ff_pfes",
               "ev_pfes", "ef_pfes")
MAX_INPUT = 2 * 1024 * 1024


class AdmissionError(ValueError):
    """Missing, invalid, non-reproducible or ambiguous preflight evidence."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise AdmissionError(reason)


def frozen_bytes(path: Path) -> bytes:
    require(path.is_file() and not path.is_symlink(), "Input must be a regular non-symlink file")
    st = path.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= MAX_INPUT,
            "Input is hardlinked, non-regular or too large")
    raw = path.read_bytes()
    again = path.stat()
    require(len(raw) <= MAX_INPUT and
            (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
            (again.st_dev, again.st_ino, again.st_size, again.st_mtime_ns, again.st_ctime_ns),
            "Input modified during reading")
    return raw


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def strict_object(raw: bytes, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        doc: dict[str, Any] = {}
        for key, value in items:
            require(key not in doc, f"{label}: duplicate JSON field")
            doc[key] = value
        return doc
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=lambda value: (_ for _ in ()).throw(
                               AdmissionError(f"{label}: nonfinite JSON")))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AdmissionError(f"{label}: bad JSON: {exc}") from exc
    require(type(value) is dict, f"{label}: JSON object required")
    return value


def rows(raw: bytes, fields: tuple[str, ...], label: str,
         delimiter: str) -> list[dict[str, str]]:
    try:
        source = io.StringIO(raw.decode("utf-8-sig"), newline="")
        reader = csv.DictReader(source, delimiter=delimiter, strict=True)
        require(reader.fieldnames == list(fields), f"{label}: unexpected columns")
        values = list(reader)
    except (UnicodeError, csv.Error) as exc:
        raise AdmissionError(f"{label}: malformed table: {exc}") from exc
    require(values and len(values) <= 5000, f"{label}: missing/oversized table")
    require(all(set(item) == set(fields) and all(type(value) is str and value != ""
                                                  for value in item.values())
                for item in values), f"{label}: incomplete row")
    return values


def project_id(url: str) -> str:
    return url.removesuffix(".git").lower()


def _structured_scan_evidence(scan: dict[str, str]) -> tuple[dict[str, Any] | None, str | None]:
    """Screen upstream scan summaries, never trust a headline OK on its own.

    The published Vul4Py scan uses 4 JUnit PFES summaries (passed/failed/
    errored/skipped) and subprocess return codes. This is *only* a plausibility
    check: externally held raw JUnit XML, code and logs still require auditing.
    """
    names = ("fv", "ff", "ev", "ef")
    counts: dict[str, dict[str, int]] = {}
    codes: dict[str, int] = {}
    for prefix, column in zip(names, SCAN_FIELDS[3:7]):
        raw = scan[column]
        if re.fullmatch(r"-?(0|[1-9][0-9]{0,4})", raw) is None:
            return None, "scan_oracle_summary_malformed"
        code = int(raw)
        if code not in (0, 1):
            return None, "scan_oracle_execution_nonstandard"
        codes[prefix] = code
    for prefix in names:
        raw = scan[prefix + "_pfes"]
        matches = re.fullmatch(r"(0|[1-9][0-9]{0,6})/(0|[1-9][0-9]{0,6})/"
                               r"(0|[1-9][0-9]{0,6})/(0|[1-9][0-9]{0,6})", raw)
        if matches is None:
            return None, "scan_oracle_summary_malformed"
        passed, failed, errored, skipped = map(int, matches.groups())
        if passed + failed + errored == 0:
            return None, "scan_oracle_no_executed_tests"
        counts[prefix] = {"passed": passed, "failed": failed,
                          "errored": errored, "skipped": skipped}
    clean = (all(counts[p]["failed"] == counts[p]["errored"] == 0
                 and counts[p]["passed"] >= 1 for p in ("fv", "ff", "ef"))
             # An import/setup error is not evidence of vulnerability reproduction.
             and counts["ev"]["failed"] >= 1
             and counts["ev"]["errored"] == 0)
    if not clean or codes != {"fv": 0, "ff": 0, "ev": 1, "ef": 0}:
        return None, "scan_oracle_summary_inconsistent"
    return {"exit_codes": codes, "junit_counts": counts}, None


JUNIT_FILES = {
    "fv": "functional_vulnerable.junit.xml",
    "ff": "functional_fixed.junit.xml",
    "ev": "exploit_vulnerable.junit.xml",
    "ef": "exploit_fixed.junit.xml",
}


def _raw_junit_evidence(folder: Path, summary: dict[str, Any],
                        new_test_files: list[str]) -> tuple[dict[str, str] | None, str | None]:
    """Compare actual pytest XML to the scanner summary, without executing it.

    This ensures source logs exist and catches stale/mislabelled scan reports.
    It is not proof of independent oracle quality or trustworthy log custody.
    """
    directory = folder / "logs"
    if not directory.is_dir() or directory.is_symlink():
        return None, "junit_logs_missing"
    output: dict[str, str] = {}
    for name, basename in JUNIT_FILES.items():
        path = directory / basename
        if not path.is_file() or path.is_symlink():
            return None, "junit_logs_missing"
        raw = frozen_bytes(path)
        if len(raw) > 1024 * 1024 or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
            return None, "junit_unsafe_or_oversized"
        try:
            doc = ET.fromstring(raw)
        except ET.ParseError:
            return None, "junit_malformed"
        if doc.tag == "testsuite":
            suites = [doc]
        elif doc.tag == "testsuites":
            suites = list(doc)
        else:
            return None, "junit_malformed"
        if not suites or any(node.tag != "testsuite" for node in suites):
            return None, "junit_malformed"
        found = {"passed": 0, "failed": 0, "errored": 0, "skipped": 0}
        exploit_case_matches = False
        for suite in suites:
            testcase_nodes = [node for node in suite if node.tag == "testcase"]
            numbers = []
            for key in ("tests", "failures", "errors", "skipped"):
                text = suite.get(key, "")
                if re.fullmatch(r"(0|[1-9][0-9]{0,6})", text) is None:
                    return None, "junit_malformed"
                numbers.append(int(text))
            total, failures, errors, skipped = numbers
            if total != len(testcase_nodes) or total < failures + errors + skipped:
                return None, "junit_malformed"
            observed = {"passed": 0, "failed": 0, "errored": 0, "skipped": 0}
            for testcase in testcase_nodes:
                node_names = [child.tag for child in testcase]
                if "failure" in node_names:
                    status = "failed"
                elif "error" in node_names:
                    status = "errored"
                elif "skipped" in node_names:
                    status = "skipped"
                else:
                    status = "passed"
                observed[status] += 1
                if name == "ev" and status == "failed":
                    case_path = testcase.get("file", "").replace("\\", "/")
                    case_class = testcase.get("classname", "")
                    # Match canonical path components or dotted module tokens;
                    # naive substring checks accept unrelated test files.
                    if any((case_path == file or case_path.endswith("/" + file)) or
                           Path(file).stem in case_class.split(".")
                           for file in new_test_files):
                        exploit_case_matches = True
            if (observed["failed"], observed["errored"], observed["skipped"]) != (
                failures, errors, skipped
            ):
                return None, "junit_malformed"
            for key in found:
                found[key] += observed[key]
        if found != summary["junit_counts"][name]:
            return None, "junit_scan_summary_mismatch"
        if name == "ev" and not exploit_case_matches:
            return None, "junit_exploit_not_linked_to_new_tests"
        output[name] = sha(raw)
    return output, None


def preflight(dataset: Path, scan: Path, workspace: Path, benchmark_sha: str,
              *, pilot_size: int = 20, seed: int = 20261123) -> dict[str, Any]:
    require(type(benchmark_sha) is str and SHA40.fullmatch(benchmark_sha) is not None,
            "Vul4Py benchmark revision must be a full, lowercase Git commit")
    require(type(pilot_size) is int and 1 <= pilot_size <= 100,
            "Pilot size must be 1..100")
    require(type(seed) is int and 0 <= seed < 2**32, "Seed must be a uint32")
    workspace = workspace.absolute()
    require(workspace.is_dir() and not workspace.is_symlink(),
            "Local benchmark workspace is missing or symlinked")
    require(not any(x.is_symlink() for x in workspace.parents),
            "Workspace parent must not be symlinked")
    csv_raw, scan_raw = frozen_bytes(dataset), frozen_bytes(scan)
    catalog = rows(csv_raw, CSV_FIELDS, "Vul4Py catalog", ",")
    scans = rows(scan_raw, SCAN_FIELDS, "Vul4Py scan", "\t")
    known: dict[str, dict[str, str]] = {}
    scan_map: dict[str, dict[str, str]] = {}
    for item in catalog:
        ident, url, commit = item["vuln_id"], item["repo_url"], item["fix_commit"]
        require(ID.fullmatch(ident) is not None and REPO.fullmatch(url) is not None
                and SHA40.fullmatch(commit) is not None and ident not in known,
                "Catalog has invalid, duplicate or unpinned vulnerability")
        known[ident] = item
    for item in scans:
        case = item["cve_id"]
        require(case in known and case not in scan_map,
                "Scan has an unlisted or duplicated case")
        scan_map[case] = item
    candidates: list[dict[str, Any]] = []
    exclusions: list[dict[str, str]] = []
    for case, record in sorted(known.items()):
        result = scan_map.get(case)
        if result is None:
            exclusions.append({"case_id": case, "reason": "not_scanned"})
            continue
        if result["status"] != "OK":
            exclusions.append({"case_id": case, "reason": "scan_" + result["status"].lower()})
            continue
        # The scan harness can fall back to exit-code semantics. Require four
        # independently reviewable JUnit structures before the first pilot.
        if result["verdict_src"] != "struct+struct+struct+struct":
            exclusions.append({"case_id": case, "reason": "oracle_structural_review_required"})
            continue
        summary, summary_error = _structured_scan_evidence(result)
        if summary_error is not None:
            exclusions.append({"case_id": case, "reason": summary_error})
            continue
        folder = workspace / case
        meta_path = folder / "meta.json"
        if not folder.is_dir() or folder.is_symlink() or not meta_path.is_file():
            exclusions.append({"case_id": case, "reason": "metadata_missing"})
            continue
        require(not meta_path.is_symlink(), "Symlinked Vul4Py case metadata")
        raw = frozen_bytes(meta_path)
        meta = strict_object(raw, case)
        require(meta.get("cve_id") == case and meta.get("repo_url") == record["repo_url"]
                and meta.get("fix_commit") == record["fix_commit"] and
                meta.get("fixed_ref") == record["fix_commit"] and
                type(meta.get("vulnerable_ref")) is str and
                SHA40.fullmatch(meta["vulnerable_ref"]) is not None and
                meta["vulnerable_ref"] != meta["fixed_ref"],
                f"{case}: source metadata mismatch")
        versions = meta.get("versions")
        require(type(versions) is dict and
                versions.get("vulnerable") == {"git_ref": meta["vulnerable_ref"]} and
                versions.get("fixed") == {"git_ref": meta["fixed_ref"]},
                f"{case}: contradictory source revisions")
        test_files = meta.get("new_test_files")
        if type(test_files) is not list or not test_files or not all(
            type(p) is str and 0 < len(p) < 300 and not p.startswith("/")
            and "\\" not in p and all(seg not in ("", ".", "..") for seg in p.split("/"))
            for p in test_files
        ):
            exclusions.append({"case_id": case, "reason": "no_auditable_exploit_tests"})
            continue
        junit_pins, junit_error = _raw_junit_evidence(folder, summary, test_files)
        if junit_error is not None:
            exclusions.append({"case_id": case, "reason": junit_error})
            continue
        candidates.append({
            "case_id": case, "project": project_id(record["repo_url"]),
            "fix_commit": record["fix_commit"],
            "vulnerable_commit": meta["vulnerable_ref"],
            "case_metadata_sha256": sha(raw),
            "oracle_verdict_source": result["verdict_src"],
            "scan_evidence_summary": summary,
            "raw_junit_sha256": junit_pins,
        })
    # Deterministic, preregistrable allocation, preserving project diversity.
    def priority(row: dict[str, Any]) -> str:
        return sha(f"{seed}|{row['case_id']}".encode("ascii"))
    ranked = sorted(candidates, key=lambda item: (priority(item), item["case_id"]))
    chosen: list[dict[str, Any]] = []
    used_projects: set[str] = set()
    for item in ranked:
        if item["project"] not in used_projects and len(chosen) < pilot_size:
            chosen.append(item)
            used_projects.add(item["project"])
    for item in ranked:
        if len(chosen) >= pilot_size:
            break
        if item not in chosen:
            chosen.append(item)
    return {
        "schema_version": 1, "benchmark_id": "vul4py", "benchmark_revision": benchmark_sha,
        "status": "candidate_inventory_only", "dataset_sha256": sha(csv_raw),
        "scan_report_sha256": sha(scan_raw), "seed": seed, "requested_pilot_size": pilot_size,
        "catalog_cases": len(catalog), "scan_rows": len(scans),
        "structurally_eligible_cases": len(candidates),
        "selected_cases": chosen, "excluded_cases": exclusions,
        "selected_independent_projects": len({item["project"] for item in chosen}),
        "pilot_shortfall": max(0, pilot_size - len(chosen)),
        "selection_complete": len(chosen) == pilot_size,
        "limitations": [
            "No executable exploit or functional oracle was run by this preflight.",
            "Scan OK and JUnit-derived status are not independently audited ground truth.",
            "JUnit summary and exit-code plausibility do not authenticate raw test evidence.",
            "Raw JUnit XML hashes detect local drift but cannot authenticate independent custody.",
            "License, project/commit provenance, oracle container and source custody remain pending.",
            "Selection is conditional on successful scan and may introduce reproducibility bias.",
            "A selected candidate is not yet an eligible measured experiment or publication result.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-csv", type=Path, required=True)
    parser.add_argument("--scan-report", type=Path, required=True)
    parser.add_argument("--workspace-root", type=Path, required=True)
    parser.add_argument("--benchmark-revision", required=True)
    parser.add_argument("--pilot-size", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261123)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        destination = args.output.absolute()
        require(not destination.is_relative_to(args.workspace_root.absolute()),
                "Output must remain outside mutable upstream benchmark workspaces")
        require(not destination.exists(), "Refusing to overwrite existing inventory")
        result = preflight(args.dataset_csv, args.scan_report, args.workspace_root,
                           args.benchmark_revision, pilot_size=args.pilot_size,
                           seed=args.seed)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    except (AdmissionError, OSError, TypeError, ValueError) as exc:
        parser.exit(2, f"Vul4Py pilot preflight refused: {exc}\n")
    print(f"{len(result['selected_cases'])} candidate cases across "
          f"{result['selected_independent_projects']} projects; no benchmark executed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
