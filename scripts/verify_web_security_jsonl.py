#!/usr/bin/env python3
"""Validate a CodeTwin full JSONL export in bounded memory.

Checks schema, framing, per-type totals, final completion sentinel and
redaction of recognized URL/location fields (including JSON string metadata).
This is a structural validation, NOT a complete secret detector or claim that
all website routes were scanned.

Usage:
    python scripts/verify_web_security_jsonl.py path/to/report.jsonl
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

TYPES = ("endpoint", "finding", "evidence", "source_link")
COUNT_KEYS = {
    "endpoint": "endpoints",
    "finding": "findings",
    "evidence": "evidence",
    "source_link": "source_links",
}
LOCATION_KEYS = {
    "url", "target_url", "endpoint_url", "redirect_to", "route_template",
    "source_path_template", "path_template", "uri", "href", "location",
    "request_url", "discovery_url",
}
MAX_META_LINE_BYTES = 16 * 1024 * 1024  # each individual row, not global file size


MAX_NESTING = 64


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _load_json(raw: str | bytes) -> object:
    try:
        return json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds parser budget") from error


def check_locations(value: object, path: str = "row", depth: int = 0) -> None:
    """Verify known URL-bearing fields, including embedded legacy JSON."""
    if depth > MAX_NESTING:
        raise ValueError("JSON nesting exceeds validation budget")
    if isinstance(value, dict):
        for key, child in value.items():
            next_path = f"{path}.{key}"
            if key.lower() in LOCATION_KEYS and isinstance(child, str):
                if "?" in child or "#" in child:
                    raise ValueError(f"query/fragment value in {next_path}")
                if "://" in child or child.startswith("//"):
                    parsed = urlsplit(child)
                    if parsed.username or parsed.password:
                        raise ValueError(f"URL user-info in {next_path}")
            check_locations(child, next_path, depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            check_locations(child, f"{path}[{index}]", depth + 1)
    elif isinstance(value, str):
        trimmed = value.strip()
        if trimmed.startswith("{") or trimmed.startswith("["):
            try:
                embedded = _load_json(trimmed)
            except json.JSONDecodeError:
                return
            check_locations(embedded, path + ".embedded_json", depth + 1)


def validate(path: Path) -> dict[str, object]:
    counts = {key: 0 for key in COUNT_KEYS.values()}
    manifest = None
    complete = None
    last_type = None
    row_number = 0
    with path.open("rb", buffering=64 * 1024) as handle:
        while raw := handle.readline(MAX_META_LINE_BYTES + 1):
            row_number += 1
            if len(raw) > MAX_META_LINE_BYTES:
                raise ValueError(f"JSONL row {row_number} exceeds individual record budget")
            if not raw.endswith(b"\n"):
                raise ValueError(f"JSONL row {row_number} missing newline delimiter")
            try:
                row = _load_json(raw)
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ValueError(f"invalid JSON at line {row_number}: {error}") from error
            if not isinstance(row, dict):
                raise ValueError(f"JSONL row {row_number} must be an object")
            kind = row.get("type")
            if not isinstance(kind, str):
                raise ValueError("report record type must be a string")
            if manifest is None:
                if kind != "manifest" or row.get("schema") != "codetwin-security-jsonl-v1":
                    raise ValueError("first record must be the versioned manifest")
                if not isinstance(row.get("scan"), dict):
                    raise ValueError("manifest scan must be an object")
                manifest = row
                check_locations(row)
                last_type = kind
                continue
            if complete is not None:
                raise ValueError(f"records follow completion marker at line {row_number}")
            if kind == "complete":
                check_locations(row)
                complete = row
                last_type = kind
                continue
            if kind not in TYPES:
                raise ValueError(f"unknown report record type at line {row_number}: {kind!r}")
            if not isinstance(row.get("record"), dict):
                raise ValueError(f"missing record object at line {row_number}")
            check_locations(row["record"])
            counts[COUNT_KEYS[kind]] += 1
            last_type = kind
    if manifest is None or complete is None or last_type != "complete":
        raise ValueError("incomplete report: no final completion marker")
    if complete.get("schema") != "codetwin-security-jsonl-v1":
        raise ValueError("completion schema mismatch")
    for where, summary in (
        ("manifest.expected_rows", manifest.get("expected_rows")),
        ("complete.written_rows", complete.get("written_rows")),
    ):
        if not isinstance(summary, dict):
            raise ValueError(f"missing numeric {where}")
        for key, actual in counts.items():
            val = summary.get(key)
            if type(val) is not int or val < 0 or val != actual:
                raise ValueError(f"{where}.{key} disagrees with {actual} lines")
    if complete.get("all_stored_detail_rows_exported") is not True:
        raise ValueError("report does not claim complete stored-detail export")
    return {
        "schema": manifest["schema"],
        "scan_id": manifest.get("scan", {}).get("id"),
        "counts": counts,
        "records_including_manifest_and_completion": row_number,
        "website_coverage_complete": complete.get("website_coverage_complete"),
        "verification": "PASS: JSONL framing, totals, completion marker and known URL fields",
        "limitations": "Does not verify undiscovered routes or arbitrary free-text secrets",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        result = validate(args.report)
    except (ValueError, OSError) as error:
        parser.exit(1, f"FAIL: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
