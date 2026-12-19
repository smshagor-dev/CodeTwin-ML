#!/usr/bin/env python3
"""Run independent oracle commands in restricted, offline Docker containers.

This experimental tool is NOT a full sandbox: use only trusted, licensed
benchmarks in a disposable host VM. Docker daemon/image/host trust is external.
It does not generate independent approvals or trust anchors.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
from typing import Any

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[A-Za-z0-9_.:-]{1,100}\Z")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}\Z")
CONTAINER_EXEC = re.compile(r"/oracle/[a-zA-Z0-9_.-]{1,100}\Z")
MAX_FILES = 10000
MAX_TREE_BYTES = 256 * 1024 * 1024
MAX_LOG_BYTES = 1024 * 1024


class OracleError(ValueError):
    """Invalid configuration, unpinned sources or unsafe local workspace."""


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise OracleError(message)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        _check(name not in result, f"Duplicate JSON field: {name}")
        result[name] = value
    return result


def load_spec(path: Path) -> dict[str, Any]:
    try:
        spec = json.loads(path.read_text(encoding="utf-8"),
                          object_pairs_hook=_no_duplicates,
                          parse_constant=lambda c: (_ for _ in ()).throw(
                              OracleError(f"Nonfinite JSON number: {c}")))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OracleError(f"Cannot read oracle specification: {exc}") from exc
    _check(type(spec) is dict and set(spec) == {
        "schema_version", "case_id", "workspace", "expected_tree_sha256",
        "oracle_image", "commands", "timeout_seconds"
    }, "Oracle spec has missing/unknown fields")
    _check(type(spec["schema_version"]) is int and spec["schema_version"] == 1,
           "Unsupported oracle spec version")
    _check(type(spec["case_id"]) is str and ID.fullmatch(spec["case_id"]) is not None,
           "Invalid case ID")
    _check(type(spec["expected_tree_sha256"]) is str and HEX64.fullmatch(
        spec["expected_tree_sha256"]) is not None, "Invalid source tree SHA-256")
    _check(type(spec["oracle_image"]) is str and IMAGE.fullmatch(
        spec["oracle_image"]) is not None, "Oracle image must be pinned by SHA-256 digest")
    _check(type(spec["timeout_seconds"]) is int and 1 <= spec["timeout_seconds"] <= 1800,
           "Timeout must be an integer between 1 and 1800 seconds")
    cmds = spec["commands"]
    _check(type(cmds) is dict and set(cmds) == {"exploit", "functional"},
           "Both exploit and functional oracle commands required")
    for name, tokens in cmds.items():
        _check(type(tokens) is list and 1 <= len(tokens) <= 24,
               f"{name} requires 1..24 argv items")
        _check(type(tokens[0]) is str and CONTAINER_EXEC.fullmatch(tokens[0]) is not None,
               f"{name} executable must be a pinned image /oracle/* program")
        _check(all(type(t) is str and 0 < len(t) <= 250 and "\x00" not in t
                   for t in tokens), f"{name}: invalid argv token")
    workspace_text = spec["workspace"]
    _check(type(workspace_text) is str and bool(workspace_text), "Missing workspace")
    _check(not any(c in workspace_text for c in ",\n\r\x00"),
           "Workspace contains unsafe Docker mount delimiter")
    workspace = Path(workspace_text).expanduser()
    _check(workspace.is_absolute() and workspace.is_dir(),
           "Workspace must be an existing absolute directory")
    _check(not any(part.is_symlink() for part in (workspace, *workspace.parents)),
           "Workspace or ancestor is a symlink")
    spec["workspace"] = str(workspace.resolve(strict=True))
    return spec


def tree_sha256(root: Path) -> str:
    """Digest an immutable local project snapshot; reject symlinks/special files.

    Deliberately excludes only root .git metadata. Each relative path and file
    digest is included; file identity changes during hashing fail closed.
    """
    _check(root.is_absolute() and root.is_dir() and not root.is_symlink(),
           "Invalid source snapshot root")
    digest = hashlib.sha256()
    digest.update(b"CodeTwin-ML/research-tree/v1\0")
    file_count = 0
    total_bytes = 0

    def traversal_error(exc: OSError) -> None:
        raise OracleError(f"Cannot traverse source snapshot: {type(exc).__name__}")

    for parent, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=traversal_error
    ):
        directories[:] = sorted(d for d in directories if not (
            Path(parent) == root and d == ".git"))
        for dirname in directories:
            path = Path(parent) / dirname
            mode = path.lstat().st_mode
            _check(stat.S_ISDIR(mode) and not stat.S_ISLNK(mode),
                   "Symlink/special directory in source snapshot")
            digest.update(b"D\0" + path.relative_to(root).as_posix().encode("utf-8") + b"\0")
        for filename in sorted(filenames):
            path = Path(parent) / filename
            relative = path.relative_to(root).as_posix()
            before = path.lstat()
            _check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                   f"Symlink/special/hardlinked file in source: {relative}")
            file_count += 1
            total_bytes += before.st_size
            _check(file_count <= MAX_FILES and total_bytes <= MAX_TREE_BYTES,
                   "Source snapshot exceeds bounded file/byte quota")
            file_hash = hashlib.sha256()
            with path.open("rb") as handle:
                opened = os.fstat(handle.fileno())
                _check((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) ==
                       (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                       f"Source differs from pinned snapshot on open: {relative}")
                for chunk in iter(lambda: handle.read(64 * 1024), b""):
                    file_hash.update(chunk)
                after_read = os.fstat(handle.fileno())
            after_path = path.lstat()
            # ctime is creation-time metadata on Windows and may be refreshed
            # by the filesystem/AV while a read is in progress.  Content,
            # inode, size, and mtime remain the mutation binding primitives.
            identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
            _check(identity(before) == identity(after_read) == identity(after_path),
                   f"Source mutated while hashing: {relative}")
            digest.update(b"F\0")
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            digest.update(str(before.st_size).encode("ascii"))
            digest.update(b"\0")
            digest.update(file_hash.digest())
    _check(file_count > 0, "Empty source snapshot")
    return digest.hexdigest()


def docker_command(spec: dict[str, Any], oracle: str, container_name: str) -> list[str]:
    executable, *args = spec["commands"][oracle]
    workspace = spec["workspace"].replace("\\", "/")
    return [
        "docker", "run", "--rm", "--pull=never", "--name", container_name,
        "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=64",
        "--memory=512m", "--memory-swap=512m", "--cpus=1.0",
        "--user=65534:65534", "--tmpfs=/tmp:rw,nosuid,nodev,size=64m",
        "--mount", f"type=bind,src={workspace},dst=/workspace,readonly",
        "--workdir=/workspace", "--entrypoint", executable,
        spec["oracle_image"], *args,
    ]


def _execute(argv: list[str], log_path: Path, seconds: int, container_name: str) -> dict[str, Any]:
    """Stream bounded logs; on timeout or overflow kill client and container."""
    if shutil.which("docker") is None:
        log_path.write_text("Docker executable unavailable; no oracle executed.\n")
        return {"status": "unavailable", "exit_code": None, "detail": "docker_unavailable"}
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
    except OSError as exc:
        log_path.write_text(f"Docker launch error: {type(exc).__name__}\n")
        return {"status": "unavailable", "exit_code": None, "detail": "docker_launch_error"}
    overflow = threading.Event()

    def drain() -> None:
        assert process.stdout is not None
        written = 0
        with log_path.open("wb") as output, process.stdout:
            while True:
                chunk = process.stdout.read(8192)
                if not chunk:
                    break
                if written + len(chunk) > MAX_LOG_BYTES:
                    output.write(chunk[: max(0, MAX_LOG_BYTES - written)])
                    overflow.set()
                    process.kill()
                    break
                output.write(chunk)
                written += len(chunk)

    consumer = threading.Thread(target=drain, daemon=True)
    consumer.start()
    timed_out = False
    try:
        return_code = process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        return_code = process.wait(timeout=5)
    consumer.join(timeout=5)
    if timed_out or overflow.is_set():
        try:
            subprocess.run(["docker", "rm", "--force", container_name],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return {"status": "unavailable", "exit_code": return_code,
                "detail": "timeout" if timed_out else "log_limit_exceeded"}
    # Oracle contract: exit 0 = security/regression check passed; 1 =
    # observed violation. All other codes are indeterminate tooling failures.
    # Docker reserves 125..127 for its own execution failures.
    return {"status": "passed" if return_code == 0 else
            "failed" if return_code == 1 else "unavailable",
            "exit_code": return_code,
            "detail": "process_exit" if return_code in (0, 1)
            else "container_runtime_error" if return_code in (125, 126, 127)
            else "oracle_execution_error"}


def collect(spec: dict[str, Any], output_root: Path) -> tuple[Path, dict[str, Any]]:
    """Capture per-oracle receipts without claiming externally verified ground truth."""
    workspace = Path(spec["workspace"])
    _check(not output_root.resolve().is_relative_to(workspace),
           "Output must be outside the input snapshot")
    before = tree_sha256(workspace)
    _check(before == spec["expected_tree_sha256"],
           "Workspace snapshot differs from independently pinned expected digest")
    output_root.mkdir(parents=True, exist_ok=True)
    run_dir = output_root / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                             + "-" + secrets.token_hex(6))
    run_dir.mkdir()
    observed: dict[str, Any] = {}
    receipts: dict[str, Any] = {}
    changed = False
    for oracle in ("exploit", "functional"):
        log_path = run_dir / f"{oracle}.log"
        start = int(time.time())
        if changed:
            execution = {"status": "unavailable", "exit_code": None,
                         "detail": "prior_oracle_mutated_snapshot"}
            log_path.write_text("Not executed: prior source mutation.\n")
        else:
            name = "codetwin-oracle-" + secrets.token_hex(8)
            execution = _execute(docker_command(spec, oracle, name), log_path,
                                 spec["timeout_seconds"], name)
        finished = int(time.time())
        after = tree_sha256(workspace)
        if after != before:
            changed = True
            execution = {**execution, "status": "unavailable",
                         "detail": "source_snapshot_mutated"}
        observed[oracle] = {"source_after_sha256": before,
                            "result": execution["status"], "finished_at": finished,
                            "executor_id": "docker-image-" + spec["oracle_image"].split("sha256:")[1][:16]}
        receipts[oracle] = {**execution, "started_at": start, "finished_at": finished,
                            "source_before_sha256": before,
                            "source_after_sha256": after,
                            "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest()}
    verification = {"source_after_sha256": before, **observed}
    files = {name: {"sha256": hashlib.sha256((run_dir / name).read_bytes()).hexdigest(),
                    "bytes": (run_dir / name).stat().st_size}
             for name in ("exploit.log", "functional.log")}
    metadata = {"schema_version": 1, "case_id": spec["case_id"],
                "source_tree_sha256": before, "oracle_image": spec["oracle_image"],
                "commands": spec["commands"], "timeout_seconds": spec["timeout_seconds"],
                "executions": receipts, "log_files": files,
                "limitation": "Container isolation and external oracle trust not independently attested"}
    (run_dir / "verification.json").write_text(json.dumps(verification, sort_keys=True,
                                                          indent=2) + "\n", encoding="utf-8")
    (run_dir / "execution.json").write_text(json.dumps(metadata, sort_keys=True,
                                                       indent=2) + "\n", encoding="utf-8")
    return run_dir, verification


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        spec = load_spec(args.spec)
        directory, result = collect(spec, args.output_dir)
    except (OracleError, OSError) as exc:
        parser.exit(2, f"Oracle collection refused: {exc}\n")
    print(json.dumps({"directory": str(directory),
                      "oracle_results": {name: result[name]["result"]
                                         for name in ("exploit", "functional")}},
                     sort_keys=True))
    return 0 if all(result[name]["result"] == "passed"
                    for name in ("exploit", "functional")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
