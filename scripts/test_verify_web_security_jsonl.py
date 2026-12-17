"""Local-only tests for streaming JSONL export verification."""
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from scripts.verify_web_security_jsonl import validate


def manifest(endpoints=1, findings=0, evidence=0, source_links=0):
    return {
        "type": "manifest", "schema": "codetwin-security-jsonl-v1",
        "scan": {"id": "synthetic-scan", "target_url": "https://example.test/home"},
        "expected_rows": {
            "endpoints": endpoints, "findings": findings,
            "evidence": evidence, "source_links": source_links,
        },
    }


def complete(endpoints=1, findings=0, evidence=0, source_links=0):
    return {
        "type": "complete", "schema": "codetwin-security-jsonl-v1",
        "written_rows": {
            "endpoints": endpoints, "findings": findings,
            "evidence": evidence, "source_links": source_links,
        },
        "all_stored_detail_rows_exported": True,
        "website_coverage_complete": False,
    }


class JsonlValidationTests(unittest.TestCase):
    def check(self, rows, should_pass, final_newline=True):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.jsonl"
            payload = b"\n".join(
                json.dumps(row, separators=(",", ":")).encode("utf-8")
                for row in rows
            )
            if final_newline:
                payload += b"\n"
            path.write_bytes(payload)
            if should_pass:
                return validate(path)
            with self.assertRaises(ValueError):
                validate(path)
            return None

    def test_valid_complete_report(self):
        result = self.check([
            manifest(),
            {"type": "endpoint", "record": {
                "url": "https://example.test/private",
                "status_code": 200,
                "request_metadata_json": '{"url":"https://example.test/api"}',
            }},
            complete(),
        ], True)
        self.assertEqual(result["counts"]["endpoints"], 1)
        self.assertFalse(result["website_coverage_complete"])

    def test_missing_completion_rejected(self):
        self.check([manifest(), {"type": "endpoint", "record": {"url": "/ok"}}], False)

    def test_truncated_final_line_rejected(self):
        self.check([manifest(), complete()], False, final_newline=False)

    def test_actual_counts_cannot_disagree(self):
        self.check([manifest(endpoints=2), {
            "type": "endpoint", "record": {"url": "https://example.test/a"},
        }, complete(endpoints=2)], False)

    def test_nested_query_secret_rejected(self):
        self.check([manifest(), {
            "type": "endpoint", "record": {
                "request_metadata_json": '{"url":"https://example.test/a?q=SECRET"}',
            },
        }, complete()], False)

    def test_credentialed_url_rejected(self):
        self.check([manifest(), {
            "type": "endpoint", "record": {"url": "https://alice:secret@example.test"},
        }, complete()], False)

    def test_extra_record_after_completion_rejected(self):
        self.check([manifest(endpoints=0), complete(endpoints=0), {
            "type": "endpoint", "record": {"url": "/late"},
        }], False)

    def test_scheme_relative_userinfo_rejected(self):
        self.check([manifest(), {"type": "endpoint", "record": {
            "url": "//alice:secret@example.test"}}, complete()], False)

    def test_duplicate_keys_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.jsonl"
            path.write_bytes(b'{"type":"manifest","type":"manifest"}\n')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                validate(path)

    def test_oversized_row_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.jsonl"
            path.write_bytes(b"x" * 1024 + b"\n")
            with patch("scripts.verify_web_security_jsonl.MAX_META_LINE_BYTES", 128):
                with self.assertRaisesRegex(ValueError, "record budget"):
                    validate(path)

    def test_deep_nesting_rejected(self):
        nested = 0
        for _ in range(70):
            nested = [nested]
        self.check([manifest(), {"type": "endpoint", "record": {
            "metadata": nested}}, complete()], False)

    def test_completion_location_checked(self):
        final = complete(endpoints=0)
        final["url"] = "https://example.test/?secret=x"
        self.check([manifest(endpoints=0), final], False)

    def test_nonfinite_json_rejected(self):
        self.check([manifest(), {"type": "endpoint", "record": {
            "value": float("nan")}}, complete()], False)

    def test_invalid_scan_shape_rejected(self):
        first = manifest(endpoints=0)
        first["scan"] = []
        self.check([first, complete(endpoints=0)], False)


if __name__ == "__main__":
    unittest.main()
