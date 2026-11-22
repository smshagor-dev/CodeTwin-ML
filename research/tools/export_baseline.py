#!/usr/bin/env python3
"""Read-only, redacted export of actual CodeTwin-ML v1 repair verification receipts.

This adapter does NOT call CodeTwin's verifier or run an independent exploit.
Its 'verified' label is ONLY the original workflow's internal claim.
Use an offline SQLite backup, not a live production database.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

MAX_CHANGES = 100
MAX_RUNS = 100
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
VALID_STATUSES = frozenset({"verified", "mismatch", "incomplete", "applied_finding_open"})
ITEM_STATES = frozenset({"matched", "mismatch", "missing"})


class BaselineError(ValueError):
    """Missing, inconsistent or unsafe baseline evidence."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise BaselineError(message)


def _read_key(path: Path) -> bytes:
    _require(path.is_file() and not path.is_symlink(), "Key must be a regular non-symlink file")
    key = path.read_bytes()
    _require(len(key) >= 32, "Pseudonymization key must contain at least 32 random bytes")
    return key


def _opaque(key: bytes, kind: str, value: str) -> str:
    return hmac.new(key, (kind + "\0" + value).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def _count(conn: sqlite3.Connection, table: str, where: str, value: str) -> int:
    # Identifiers supplied by code, not external input.
    return int(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}=?", (value,)).fetchone()[0])


def _rows(conn: sqlite3.Connection, sql: str, parameters: tuple[Any, ...]) -> list[sqlite3.Row]:
    return list(conn.execute(sql, parameters))


def _item_state(rows: list[sqlite3.Row], run: sqlite3.Row, allowed_changes: dict[str, str],
                finding_linked: bool) -> list[dict[str, Any]]:
    _require(len(rows) == len(allowed_changes), "Verification item count does not match repair changes")
    found: set[str] = set()
    summary: list[dict[str, Any]] = []
    counts = {"matched": 0, "mismatch": 0, "missing": 0}
    for item in rows:
        change = item["change_id"]
        state = item["state"]
        _require(type(change) is str and change in allowed_changes and change not in found,
                 "Unrecognized or duplicate verification change")
        found.add(change)
        _require(type(state) is str and state in ITEM_STATES, "Unrecognized verification item state")
        expected, observed = item["expected_hash"], item["observed_hash"]
        _require(type(expected) is str and bool(expected), "Missing expected change digest")
        _require(expected == allowed_changes[change],
                 "Verification expected hash differs from original proposed repair change")
        _require(
            (state == "matched" and observed == expected)
            or (state == "mismatch" and type(observed) is str and bool(observed) and observed != expected)
            or (state == "missing" and observed is None),
            "Verification item hash contradicts recorded state",
        )
        counts[state] += 1
        summary.append({"state": state, "expected_hash_present": True,
                        "observed_hash_present": observed is not None})
    for field, key in (("matched_changes", "matched"), ("mismatched_changes", "mismatch"),
                       ("missing_changes", "missing")):
        _require(type(run[field]) is int and run[field] == counts[key],
                 f"{field} does not agree with verification items")
    status = run["status"]
    _require(type(status) is str and status in VALID_STATUSES,
             "Unknown CodeTwin verification status")
    calculated = ("incomplete" if counts["missing"] else "mismatch" if counts["mismatch"]
                  else "applied_finding_open" if finding_linked and run["finding_status"] != "resolved"
                  else "verified")
    # A verified change without a linked finding is allowed by existing core workflow.
    # For a linked finding the source also requires finding_status == 'resolved'.
    _require(status == calculated, "Verification status conflicts with recorded file/finding state")
    return summary


def export_receipt(db_file: Path, repair_id: str, key: bytes, source_commit: str) -> dict[str, Any]:
    _require(bool(HEX40.fullmatch(source_commit)), "Source commit must be a full lowercase Git SHA")
    _require(type(repair_id) is str and 0 < len(repair_id) <= 200,
             "Repair ID required")
    _require(db_file.is_file() and not db_file.is_symlink(),
             "Database must be an existing regular non-symlink file")
    # read-only URI. No immutable=1: SQLite must not silently ignore WAL content.
    uri = db_file.resolve().as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=3)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            plan = conn.execute(
                "SELECT id, project_id, finding_id, status FROM repair_plans WHERE id=?",
                (repair_id,),
            ).fetchone()
            _require(plan is not None, "Repair plan not found")
            _require(type(plan["project_id"]) is str and bool(plan["project_id"])
                     and type(plan["id"]) is str and bool(plan["id"]), "Invalid repair plan identity")
            _require(type(plan["status"]) is str and plan["status"] in
                     {"draft", "approved", "applied", "verified", "rejected"},
                     "Unexpected repair plan status")
            total_changes = _count(conn, "repair_changes", "repair_id", repair_id)
            _require(0 < total_changes <= MAX_CHANGES,
                     "Repair changes absent or exceed bounded export limit")
            changes = _rows(conn,
                "SELECT id, relative_path, base_content_hash, proposed_content_hash "
                "FROM repair_changes WHERE repair_id=? ORDER BY id LIMIT ?",
                (repair_id, MAX_CHANGES + 1))
            _require(len(changes) == total_changes, "Repair changes truncated")
            ids = {c["id"]: c["proposed_content_hash"] for c in changes}
            _require(len(ids) == len(changes), "Duplicate repair change ID")
            _require(all(type(c["id"]) is str and bool(c["id"]) for c in changes),
                     "Invalid repair change identifier")
            for change in changes:
                _require(
                    type(change["relative_path"]) is str and bool(change["relative_path"])
                    and type(change["base_content_hash"]) is str and bool(change["base_content_hash"])
                    and type(change["proposed_content_hash"]) is str and bool(change["proposed_content_hash"]),
                    "Incomplete repair change metadata",
                )
            run_count = _count(conn, "repair_verification_runs", "repair_id", repair_id)
            _require(run_count <= MAX_RUNS, "Verification history exceeds bounded export limit")
            runs = _rows(conn,
                "SELECT id, repair_id, project_id, status, finding_status, matched_changes, "
                "mismatched_changes, missing_changes, created_at "
                "FROM repair_verification_runs WHERE repair_id=? "
                "ORDER BY created_at DESC, id DESC LIMIT ?", (repair_id, MAX_RUNS + 1))
            _require(len(runs) == run_count, "Verification runs truncated")
            history = []
            for run in runs:
                _require(run["project_id"] == plan["project_id"],
                         "Verification run project conflicts with original repair project")
                _require(_count(conn, "repair_verification_items", "run_id", run["id"]) <= MAX_CHANGES,
                         "Too many verification items")
                items = _rows(conn,
                    "SELECT change_id, state, expected_hash, observed_hash "
                    "FROM repair_verification_items WHERE run_id=? ORDER BY change_id LIMIT ?",
                    (run["id"], MAX_CHANGES + 1))
                _require(type(run["id"]) is str and bool(run["id"]),
                         "Invalid verification run identifier")
                item_summary = _item_state(items, run, ids, plan["finding_id"] is not None)
                history.append({
                    "run_ref": _opaque(key, "run", run["id"]),
                    "status": run["status"], "finding_status": (
                        "not_linked" if plan["finding_id"] is None else
                        "resolved" if run["finding_status"] == "resolved" else "not_resolved"
                    ),
                    "matched_changes": run["matched_changes"],
                    "mismatched_changes": run["mismatched_changes"],
                    "missing_changes": run["missing_changes"],
                    "items": item_summary,
                })
            conn.rollback()
    except (sqlite3.Error, OSError) as exc:
        raise BaselineError(f"Cannot read local baseline snapshot: {type(exc).__name__}") from exc

    latest = history[0] if history else None
    internal_status = latest["status"] if latest else "not_run"
    # The baseline's 'verified' assertion is NOT proof of exploit elimination.
    verdict = "verified" if internal_status == "verified" else (
        "rejected" if internal_status == "mismatch" else "inconclusive")
    case_id = _opaque(key, "repair", repair_id)
    return {
        "schema_version": 1,
        "case_id": case_id,
        "policy": "codetwin_v1_internal",
        "verdict": verdict,
        "source_commit": source_commit,
        "project_ref": _opaque(key, "project", plan["project_id"]),
        "finding_linked": plan["finding_id"] is not None,
        "plan_status": plan["status"],
        "changed_file_count": len(changes),
        "changed_file_refs": sorted(_opaque(key, "path", c["relative_path"]) for c in changes),
        "verification_runs": history,
        "latest_internal_status": internal_status,
        "claim_scope": "Original CodeTwin file-hash/finding-state verification only; NOT an independent exploit or functional oracle",
        "source": "Read-only SQLite snapshot of codetwin-core/src/repair_workflow.rs tables",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True,
                        help="Offline SQLite backup; never use the live production database")
    parser.add_argument("--repair-id", required=True)
    parser.add_argument("--key-file", type=Path, required=True,
                        help="Out-of-repository secret containing at least 32 random bytes")
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        key = _read_key(args.key_file)
        report = export_receipt(args.database, args.repair_id, key, args.source_commit)
        dest = args.output.resolve()
        _require(not dest.exists(), "Cannot overwrite a prior research receipt")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                        encoding="utf-8")
    except (BaselineError, OSError) as exc:
        parser.exit(2, f"Baseline export refused: {exc}\n")
    print("Baseline export created (identifiers pseudonymized); no security oracle executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
