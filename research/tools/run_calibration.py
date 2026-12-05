#!/usr/bin/env python3
"""Run the same independently specified oracles on vulnerable and fixed copies.

Outputs are LOCAL self-pinned evidence. The research team must independently
anchor/audit manifest bytes and image/oracle custody before using research claims.
No production CodeTwin database or target is accessed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
from typing import Any, Callable

from research.tools.calibrate_oracles import calibrate, require, sha256, FILES


class PairError(ValueError):
    """Unsafe or non-comparable paired oracle specifications."""


def run_pair(vulnerable_spec: Path, fixed_spec: Path, output_root: Path,
             benchmark_id: str, benchmark_revision: str,
             *, load_spec_fn: Callable[..., dict] | None = None,
             collect_fn: Callable[..., tuple[Path, dict]] | None = None,
             ) -> tuple[Path, dict[str, Any]]:
    if load_spec_fn is None or collect_fn is None:
        from research.tools.oracle_runner import load_spec, collect
        load_spec_fn = load_spec if load_spec_fn is None else load_spec_fn
        collect_fn = collect if collect_fn is None else collect_fn
    require(type(benchmark_id) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", benchmark_id) is not None,
            "Invalid benchmark ID")
    require(type(benchmark_revision) is str and re.fullmatch(r"[0-9a-f]{40}", benchmark_revision) is not None,
            "Benchmark source must be pinned by full Git SHA")
    vulnerable, fixed = load_spec_fn(vulnerable_spec), load_spec_fn(fixed_spec)
    for key in ("case_id", "oracle_image", "commands", "timeout_seconds"):
        require(vulnerable[key] == fixed[key],
                f"Vulnerable/fixed oracle specs differ on {key}")
    vulnerable_root = Path(vulnerable["workspace"]).resolve()
    fixed_root = Path(fixed["workspace"]).resolve()
    require(not vulnerable_root.is_relative_to(fixed_root) and
            not fixed_root.is_relative_to(vulnerable_root),
            "Vulnerable and fixed workspaces must be disjoint")
    require(vulnerable["expected_tree_sha256"] != fixed["expected_tree_sha256"],
            "Vulnerable and fixed source trees must differ")
    output_root = output_root.resolve()
    for spec in (vulnerable, fixed):
        source = Path(spec["workspace"]).resolve()
        require(not output_root.is_relative_to(source) and
                not source.is_relative_to(output_root),
                "Output and benchmark snapshots must be disjoint")
    output_root.mkdir(parents=True, exist_ok=True)
    root = output_root / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                          + "-" + secrets.token_hex(6))
    root.mkdir()  # refuse pre-existing runs rather than overwriting
    revisions: dict[str, Any] = {}
    for phase, spec in (("vulnerable", vulnerable), ("fixed", fixed)):
        phase_root = root / phase
        run_dir, _ = collect_fn(spec, phase_root)
        run_dir = run_dir.resolve()
        require(run_dir.is_relative_to(phase_root) and run_dir.is_dir(),
                "Oracle runner returned a path outside the assigned phase")
        files = {}
        for file_name in FILES:
            path = run_dir / file_name
            require(path.is_file() and not path.is_symlink(),
                    f"Missing oracle evidence {phase}/{file_name}")
            files[file_name] = {"path": path.relative_to(root).as_posix(),
                                "sha256": sha256(path.read_bytes())}
        revisions[phase] = {"source_tree_sha256": spec["expected_tree_sha256"],
                            "files": files}
    manifest = {
        "schema_version": 1, "case_id": vulnerable["case_id"],
        "benchmark_id": benchmark_id, "benchmark_revision": benchmark_revision,
        "oracle_image": vulnerable["oracle_image"], "commands": vulnerable["commands"],
        "timeout_seconds": vulnerable["timeout_seconds"], "revisions": revisions,
    }
    path = root / "calibration-input.json"
    with path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    report = calibrate(path)
    result = root / "calibration-result.json"
    with result.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return root, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vulnerable-spec", type=Path, required=True)
    parser.add_argument("--fixed-spec", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--benchmark-id", required=True)
    parser.add_argument("--benchmark-revision", required=True)
    args = parser.parse_args()
    try:
        directory, report = run_pair(args.vulnerable_spec, args.fixed_spec,
                                     args.output_dir, args.benchmark_id,
                                     args.benchmark_revision)
    except (PairError, ValueError, OSError, KeyError) as exc:
        parser.exit(2, f"Paired calibration refused: {exc}\n")
    print(f"{directory}: {report['status']} (LOCAL evidence; independent audit pending)")
    return 0 if report["status"] == "calibrated" else 1


if __name__ == "__main__":
    raise SystemExit(main())
