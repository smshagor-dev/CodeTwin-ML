#!/usr/bin/env python3
"""Run the existing opt-in CodeTwin loopback benchmark with immutable provenance.

Localhost-only synthetic regression controls, NOT population security accuracy.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def collect(output: Path, repetitions: int, timeout: int) -> tuple[Path, bool]:
    if not 1 <= repetitions <= 10:
        raise ValueError("The benchmark supports 1..10 repetitions")
    if timeout < 30:
        raise ValueError("Timeout must be at least 30 seconds")
    source_commit = _git("rev-parse", "HEAD")
    if _git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("Tracked working tree is dirty: commit changes before measuring")
    output.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    run_dir = output / run_id
    run_dir.mkdir()  # fail on collision, never overwrite experiment runs
    report = run_dir / "loopback-report.json"
    stdout = run_dir / "stdout.log"
    stderr = run_dir / "stderr.log"
    cmd = ["cargo", "test", "-p", "web-security-testing", "--test", "local_lab",
           "security_readiness_benchmark", "--", "--ignored", "--nocapture"]
    env = os.environ.copy()
    env["CODETWIN_BENCH_REPETITIONS"] = str(repetitions)
    env["CODETWIN_BENCH_REPORT"] = str(report.resolve())
    timed_out = False
    exit_code: int | None = None
    with stdout.open("wb") as out, stderr.open("wb") as err:
        try:
            result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=out, stderr=err,
                                    timeout=timeout, check=False)
            exit_code = result.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
        except OSError as exc:
            err.write(f"Launch error: {exc}\n".encode("utf-8", errors="replace"))

    source_unchanged = (_git("rev-parse", "HEAD") == source_commit
                        and not _git("status", "--porcelain", "--untracked-files=no"))
    report_valid = False
    if exit_code == 0 and source_unchanged and report.is_file():
        try:
            result_json = json.loads(report.read_text(encoding="utf-8"))
            report_valid = (result_json.get("suite") == "explicit-object-policy-loopback"
                            and result_json.get("repetitions") == repetitions
                            and result_json.get("cases") == 7
                            and len(result_json.get("samples", [])) == 7 * repetitions)
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError):
            pass
    files = {name: {"sha256": _hash(run_dir / name),
                    "size_bytes": (run_dir / name).stat().st_size}
             for name in ("stdout.log", "stderr.log", "loopback-report.json")
             if (run_dir / name).is_file()}
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "source_commit": source_commit,
        "source_unchanged": source_unchanged,
        "branch": _git("branch", "--show-current"),
        "suite": "explicit-object-policy-loopback",
        "classification": "synthetic regression controls; not representative vulnerability detection accuracy",
        "command": cmd,
        "repetitions": repetitions,
        "timeout_seconds": timeout,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "result": "completed" if report_valid else "not_validated",
        "environment": {
            "os": platform.platform(), "python": platform.python_version(),
            "architecture": platform.machine(), "processor": platform.processor(),
        },
        "files": files,
    }
    (run_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return run_dir, report_valid


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    try:
        location, validated = collect(args.output_dir, args.repetitions, args.timeout)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"Cannot collect baseline: {exc}\n")
    print(f"Evidence saved to {location}; completed={validated}")
    return 0 if validated else 1


if __name__ == "__main__":
    sys.exit(main())
