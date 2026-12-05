#!/usr/bin/env python3
"""Fail-closed pairing of original CodeTwin repair bytes with a research policy.

Reads only an authorized offline SQLite backup and two disposable, frozen project
snapshots. A matching local receipt is NOT an independently audited attestation,
a security-oracle result or a proof of repair correctness.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

from research.tools.assurance import validate_record, AssuranceError
from research.tools.evaluate import _parse_json, EvidenceError
from research.tools.export_baseline import export_receipt, _opaque, _read_key, BaselineError
from research.tools.oracle_runner import tree_sha256, MAX_FILES, MAX_TREE_BYTES, OracleError


class PairingError(ValueError):
    """The compared policies cannot be shown to use identical repair bytes."""


def require(ok: bool, message: str) -> None:
    if not ok:
        raise PairingError(message)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _file_digest(path: Path) -> str:
    """Hash a possibly large offline database without loading it all into RAM."""
    first = path.stat()
    require(stat.S_ISREG(first.st_mode), "Offline database must be a regular file")
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        ident = lambda item: (item.st_dev, item.st_ino, item.st_size,
                              item.st_mtime_ns, item.st_ctime_ns)
        require(ident(first) == ident(opened), "Offline database changed on open")
        for block in iter(lambda: stream.read(65536), b""):
            hasher.update(block)
        after = os.fstat(stream.fileno())
    require(ident(first) == ident(after) == ident(path.stat()),
            "Offline database changed while hashing")
    return hasher.hexdigest()


def _json_file(path: Path) -> tuple[dict[str, Any], str]:
    require(path.is_file() and not path.is_symlink(), "Missing/unsafe JSON evidence file")
    raw = path.read_bytes()
    require(len(raw) <= 2 * 1024 * 1024, "Evidence file exceeds 2 MiB")
    data = _parse_json(raw, str(path))
    require(type(data) is dict, "Expected object in evidence file")
    return data, _sha(raw)


def _snapshot(root: Path) -> tuple[str, dict[str, str], set[str]]:
    """Bind every source file and directory; reject symlinks/hardlinks and races."""
    require(root.is_absolute() and root.is_dir() and
            not any(p.is_symlink() for p in (root, *root.parents)),
            "Source snapshot must be an absolute, unsymlinked directory")
    initial = tree_sha256(root)
    hashes: dict[str, str] = {}
    directories: set[str] = set()
    total_bytes = 0

    def failed_walk(error: OSError) -> None:
        raise PairingError(f"Cannot inspect frozen snapshot: {type(error).__name__}")

    for parent, dirs, files in os.walk(root, topdown=True, followlinks=False,
                                      onerror=failed_walk):
        dirs[:] = sorted(d for d in dirs if not (Path(parent) == root and d == ".git"))
        for name in dirs:
            item = Path(parent) / name
            mode = item.lstat().st_mode
            require(stat.S_ISDIR(mode) and not stat.S_ISLNK(mode),
                    "Unsafe snapshot directory")
            directories.add(item.relative_to(root).as_posix())
        for name in sorted(files):
            item = Path(parent) / name
            relative = item.relative_to(root).as_posix()
            before = item.lstat()
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "Source snapshot contains symlink/hardlink/special file")
            total_bytes += before.st_size
            require(len(hashes) < MAX_FILES and total_bytes <= MAX_TREE_BYTES,
                    "Snapshot exceeds research quota")
            digest = hashlib.sha256()
            with item.open("rb") as stream:
                start = os.fstat(stream.fileno())
                identity = lambda x: (
                    x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns
                )
                require(identity(before) == identity(start),
                        "Source changed while opening snapshot file")
                for piece in iter(lambda: stream.read(65536), b""):
                    digest.update(piece)
                end = os.fstat(stream.fileno())
            require(identity(before) == identity(end) ==
                    identity(item.lstat()), "Source changed during pairing")
            hashes[relative] = digest.hexdigest()
    require(initial == tree_sha256(root), "Source snapshot changed during pairing")
    return initial, hashes, directories


def _patch_digest(changes: list[dict[str, str]]) -> str:
    """Digest the exact full-file replacement set, not a unified diff string."""
    body = json.dumps(changes, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")
    return _sha(b"CodeTwin-ML/research-patch-set/v1\0" + body)


def verify_pair(db: Path, repair_id: str, key: bytes, baseline_file: Path,
                record_file: Path, before: Path, after: Path) -> dict[str, Any]:
    """Refuse a case unless original DB and candidate refer to the SAME bytes."""
    for path in (db, baseline_file, record_file):
        require(path.is_file() and not path.is_symlink(), "Expected regular offline evidence")
    require(db.resolve() not in (baseline_file.resolve(), record_file.resolve()),
            "Evidence paths must be distinct")
    require(len(key) >= 32, "Missing protected pseudonymization key")
    require(not Path(str(db) + "-wal").exists() and
            not Path(str(db) + "-shm").exists(),
            "Offline SQLite backup must not have active WAL/SHM companions")
    before, after = before.absolute(), after.absolute()
    require(before != after and not before.is_relative_to(after) and
            not after.is_relative_to(before), "Frozen snapshots must be disjoint")
    for source in (before, after):
        for evidence in (db, baseline_file, record_file):
            require(not evidence.resolve().is_relative_to(source.resolve()),
                    "Offline evidence files must remain outside frozen source snapshots")
    baseline, baseline_pin = _json_file(baseline_file)
    record, record_pin = _json_file(record_file)
    validate_record(record)
    require(baseline.get("case_id") == record["case_id"],
            "Baseline and research record refer to different cases")
    require(type(baseline.get("source_commit")) is str,
            "Missing exact original CodeTwin source revision")
    db_digest = _file_digest(db)
    actual_baseline = export_receipt(db, repair_id, key, baseline["source_commit"])
    require(baseline == actual_baseline,
            "Baseline receipt differs from original offline CodeTwin export")
    old_tree, old_files, old_dirs = _snapshot(before)
    new_tree, new_files, new_dirs = _snapshot(after)
    require(old_tree != new_tree and old_dirs == new_dirs,
            "Paired snapshots must have different content and identical directory scope")
    changed = set(old_files) | set(new_files)
    changed = {path for path in changed if old_files.get(path) != new_files.get(path)}
    require(changed and all(path in old_files and path in new_files for path in changed),
            "Study supports only full-file replacement, no add/delete operations")
    uri = db.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        changes = conn.execute(
            "SELECT relative_path, base_content_hash, proposed_content_hash, "
            "proposed_content, proposed_byte_size "
            "FROM repair_changes WHERE repair_id=? ORDER BY relative_path",
            (repair_id,),
        ).fetchall()
        require(0 < len(changes) <= 100, "Missing or excessive CodeTwin changes")
        patch_set: list[dict[str, str]] = []
        seen: set[str] = set()
        for path, base_hash, proposed_hash, proposed_text, byte_size in changes:
            require(type(path) is str and path in changed and path not in seen,
                    "Proposed change path absent, duplicated or not modified")
            seen.add(path)
            require(type(proposed_text) is str and type(byte_size) is int,
                    "Original proposed replacement bytes are missing")
            raw = proposed_text.encode("utf-8")
            require(len(raw) == byte_size and len(raw) <= 2 * 1024 * 1024,
                    "Original proposed bytes are truncated or oversized")
            require(type(base_hash) is str and old_files[path] == base_hash,
                    "Frozen base file differs from original CodeTwin change")
            require(type(proposed_hash) is str and _sha(raw) == proposed_hash and
                    new_files[path] == proposed_hash,
                    "Frozen patched file differs from original proposed bytes")
            patch_set.append({"path": path, "base": base_hash,
                              "proposed": proposed_hash})
        conn.rollback()
    require(seen == changed,
            "Unapproved source modifications or omitted changed paths")
    patch = _patch_digest(patch_set)
    approval, application = record["approval"], record["application"]
    require(approval["source_sha256"] == old_tree and
            application["source_before_sha256"] == old_tree,
            "Research source-before digest differs from actual frozen tree")
    require(application["source_after_sha256"] == new_tree and
            record["verification"]["source_after_sha256"] == new_tree,
            "Research patched-source digest differs from frozen tree")
    require(approval["patch_sha256"] == patch and
            application["patch_sha256"] == patch,
            "Research patch-set digest differs from CodeTwin proposed bytes")
    require(set(application["changed_paths"]) == changed and
            changed.issubset(set(approval["allowed_paths"])),
            "Research changed-file scope differs from original CodeTwin repair")
    witness = record["final_observation"]
    require(witness is None or witness["source_after_sha256"] == new_tree,
            "Final source observation contradicts frozen patched tree")
    refs = sorted(_opaque(key, "path", path) for path in changed)
    require(refs == baseline["changed_file_refs"] and
            len(changed) == baseline["changed_file_count"],
            "Baseline pseudonymous change inventory contradicts paired bytes")
    require(db_digest == _file_digest(db) and
            old_tree == tree_sha256(before) and new_tree == tree_sha256(after),
            "Offline evidence or source trees changed during verification")
    return {
        "schema_version": 1, "status": "byte_paired",
        "case_id": baseline["case_id"], "source_commit": baseline["source_commit"],
        "baseline_receipt_sha256": baseline_pin,
        "candidate_record_sha256": record_pin,
        "source_before_sha256": old_tree,
        "source_after_sha256": new_tree,
        "patch_set_sha256": patch,
        "changed_file_count": len(changed),
        "changed_file_refs": refs,
        "offline_database_sha256": db_digest,
        "qualification": (
            "Local byte-identity check only; external snapshot custody, "
            "database provenance and independent vulnerability oracles remain unverified"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--repair-id", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = args.output.resolve()
        for snapshot in (args.before, args.after):
            require(not output.is_relative_to(snapshot.resolve()),
                    "Pairing evidence must not be written into frozen source trees")
        receipt = verify_pair(args.database, args.repair_id, _read_key(args.key_file),
                              args.baseline, args.record, args.before, args.after)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    except (PairingError, EvidenceError, AssuranceError, BaselineError,
            OracleError, sqlite3.Error, OSError, TypeError, ValueError) as exc:
        parser.exit(2, f"Exact patch pairing refused: {exc}\n")
    print(f"{receipt['case_id']}: byte-paired (external evidence audit pending)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
