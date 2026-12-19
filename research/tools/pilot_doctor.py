#!/usr/bin/env python3
"""Read-only offline hardware/runtime preflight for a Vul4Py calibration pilot.

This does NOT execute vulnerability code, download dependencies, verify license,
certify oracle provenance or claim scientific results. Git and Docker inspection
must run on an operator-controlled isolated machine, never an untrusted host.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable

SHA40 = re.compile(r"[0-9a-f]{40}\Z")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z")
MAX_CHECK_SECONDS = 6


class PilotDoctorError(ValueError):
    """Invalid operator input, not a verdict on benchmark eligibility."""


def require(value: bool, message: str) -> None:
    if not value:
        raise PilotDoctorError(message)


def _probe(argv: list[str], timeout: int = MAX_CHECK_SECONDS) -> bool:
    """No shell, no user-supplied commands, no downloads, no raw output disclosure."""
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _locate(command: str) -> str | None:
    """Resolve tools, with an explicit test-only switch for deterministic fixtures."""
    if command == "docker" and os.environ.get("CODETWIN_DISABLE_DOCKER") == "1":
        return None
    return shutil.which(command)


def _probe_output(argv: list[str], timeout: int = MAX_CHECK_SECONDS) -> str | None:
    """Capture only bounded read-only Git identity/status text, no shell or network."""
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or len(result.stdout) > 65536:
        return None
    try:
        return result.stdout.decode("utf-8").strip()
    except UnicodeError:
        return None


def _check(name: str, status: bool, blockers: list[str], code: str) -> dict[str, Any]:
    if not status:
        blockers.append(code)
    return {"check": name, "status": "pass" if status else "blocked", "code": code}


def examine(benchmark_checkout: Path, workspace: Path, image: str,
            *, expected_commit: str, output_parent: Path,
            min_free_gib: int = 8,
            command: Callable[[list[str]], bool] = _probe,
            read_git: Callable[[list[str]], str | None] = _probe_output,
                         locate: Callable[[str], str | None] = _locate) -> dict[str, Any]:
    """Check local tooling and immutable input presence. No exploit is executed."""
    require(type(expected_commit) is str and SHA40.fullmatch(expected_commit) is not None,
            "Expected benchmark commit must be exactly 40 lowercase hex characters")
    require(type(image) is str and IMAGE.fullmatch(image) is not None,
            "Oracle image must be pinned to a complete OCI sha256 digest")
    require(type(min_free_gib) is int and 1 <= min_free_gib <= 1024,
            "min_free_gib must be an integer 1..1024")
    checkout = benchmark_checkout.absolute()
    workspace = workspace.absolute()
    output_parent = output_parent.absolute()
    require(not output_parent.is_relative_to(checkout) and
            not output_parent.is_relative_to(workspace),
            "Output directory must not be inside the checkout or mutable benchmark workspace")
    blockers: list[str] = []
    checks: list[dict[str, Any]] = []
    checks.append(_check("supported_python", sys.version_info >= (3, 11),
                         blockers, "python_3_11_required"))
    has_git = locate("git") is not None
    checks.append(_check("git_cli", has_git, blockers, "git_missing"))
    repository = checkout.is_dir() and not checkout.is_symlink() and (
        (checkout / ".git").exists()
    )
    checks.append(_check("benchmark_git_checkout", repository, blockers,
                         "benchmark_checkout_missing"))
    head = read_git(["git", "-C", str(checkout), "rev-parse", "HEAD"]) if repository and has_git else None
    status = read_git(["git", "-C", str(checkout), "status", "--porcelain", "--untracked-files=normal"]) if repository and has_git else None
    commit_valid = head == expected_commit and status == ""
    # A matching local Git SHA does NOT validate the external upstream custody.
    checks.append(_check("benchmark_head_equals_pin_and_worktree_clean",
                         commit_valid, blockers, "benchmark_pin_or_cleanliness_unverified"))
    has_workspace = workspace.is_dir() and not workspace.is_symlink()
    checks.append(_check("vul4py_workspace", has_workspace and
                         (workspace / "scan_report.tsv").is_file(),
                         blockers, "vul4py_scan_missing"))
    has_docker = locate("docker") is not None
    checks.append(_check("docker_cli", has_docker, blockers, "docker_cli_missing"))
    daemon = has_docker and command(["docker", "info", "--format", "{{.ServerVersion}}"])
    checks.append(_check("docker_daemon", daemon, blockers, "docker_daemon_unavailable"))
    image_present = daemon and command(["docker", "image", "inspect", "--format",
                                        "{{.Id}}", image])
    if has_docker:
        checks.append(_check("pinned_oracle_image_locally_present", image_present,
                             blockers, "pinned_oracle_image_missing"))
    probe_dir = output_parent
    while not probe_dir.exists() and probe_dir != probe_dir.parent:
        probe_dir = probe_dir.parent
    try:
        disk = shutil.disk_usage(probe_dir)
        enough_disk = disk.free >= min_free_gib * 1024**3
    except OSError:
        enough_disk = False
    checks.append(_check("free_disk_space", enough_disk, blockers,
                         "insufficient_free_disk"))
    return {
        "schema_version": 1,
        "kind": "offline_benchmark_runtime_preflight",
        "status": "environment_checks_passed" if not blockers else "blocked",
        "checks": checks,
        "blockers": blockers,
        "required_free_disk_gib": min_free_gib,
        "benchmark_commit_requested": expected_commit,
        "oracle_image_requested": image,
        "limitations": [
            "No benchmark case, exploit, functional test, or Docker container was executed.",
            "Locally matching Git HEAD is not proof the benchmark pin was independently attested.",
            "OCI local image presence does not prove independent oracle provenance or safety.",
            "Experiment requires reviewed licenses, immutable source custody and calibrated oracle evidence.",
            "This is environment readiness only, not research results or publication evidence.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-checkout", type=Path, required=True)
    parser.add_argument("--workspace-root", type=Path, required=True)
    parser.add_argument("--benchmark-revision", required=True)
    parser.add_argument("--oracle-image", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--min-free-gib", type=int, default=8)
    args = parser.parse_args()
    target = args.output.absolute()
    try:
        require(not target.exists(), "Refusing to overwrite prior doctor receipt")
        result = examine(args.benchmark_checkout, args.workspace_root, args.oracle_image,
                         expected_commit=args.benchmark_revision,
                         output_parent=target.parent,
                         min_free_gib=args.min_free_gib)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    except (PilotDoctorError, OSError) as exc:
        parser.exit(2, f"Pilot doctor refused: {exc}\n")
    print(f"{result['status']}: {len(result['blockers'])} blockers; "
          "no vulnerability benchmark executed")
    return 0 if not result["blockers"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
