"""Run the repository's fixed loopback security fixture tests and write evidence.

No target URLs or credentials are accepted. This executes the in-repository
unit/loopback tests, not OWASP WSTG against an application.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import subprocess
import unittest

SUITES = {
    "api": "test_api_contract_fixtures.FixtureTests",
    "upload": "test_file_upload_fixtures.UploadFixtureTests",
    "websocket": "test_websocket_origin_fixtures.WebSocketFixtureTests",
    "oauth": "test_oauth_pkce_fixtures.OAuthFixtureTests",
    "observer": "test_loopback_fixture_proxy.LoopbackProxyTests",
    "ledger": "test_wstg_coverage.CoverageTests",
}
REQUIRED_CONTROLS = {
    "api": ("test_rejects_unapproved_remote_and_unsupported_schema",
            "test_redirect_is_inconclusive_and_stops_before_negative_cases",
            "test_real_loopback_validation_and_baseline_control"),
    "upload": ("test_exact_approval_and_loopback_policy", "test_real_multipart_controls"),
    "websocket": ("test_digest_and_scope", "test_real_handshake_positive_and_negative_controls"),
    "oauth": ("test_digest_and_state_control", "test_real_loopback_authorization_redirect_and_pkce_controls"),
    "observer": ("test_digest_and_scope", "test_exact_target_only_no_connect_or_external_forwarding"),
    "ledger": ("test_index_has_no_implicit_production_passes",
               "test_partial_or_malformed_receipt_never_counts_as_controls_reported",
               "test_inconsistent_status_count_and_baseline_claims_are_invalid",
               "test_oauth_exact_request_accounting"),
}


class EvidenceResult(unittest.TestResult):
    """Retain test identifiers and outcomes, not error bodies or tracebacks."""

    def __init__(self) -> None:
        super().__init__()
        self.outcomes: dict[str, str] = {}

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcomes[test.id()] = "passed"

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.outcomes[test.id()] = "failed"

    def addError(self, test, err):
        super().addError(test, err)
        self.outcomes[test.id()] = "error"

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.outcomes[test.id()] = "skipped"

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.outcomes[test.id()] = "expected_failure"

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.outcomes[test.id()] = "unexpected_success"

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.outcomes[test.id()] = "failed"


def checkout_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    sha = result.stdout.strip()
    return sha if result.returncode == 0 and re.fullmatch(r"[a-f0-9]{40}", sha) else None


def evaluate(expected_commit: str | None = None) -> dict:
    root = Path(__file__).resolve().parents[1]
    commit = checkout_commit(root.parent)
    if expected_commit is not None and expected_commit != commit:
        raise ValueError("Expected commit does not match the actual checkout.")
    rows = []
    sys.path.insert(0, str(root / "tests"))
    try:
        for family, name in SUITES.items():
            loader = unittest.TestLoader()
            result = EvidenceResult()
            loader.loadTestsFromName(name).run(result)
            expected = {name + "." + method for method in REQUIRED_CONTROLS[family]}
            passed = (not loader.errors and result.testsRun > 0
                      and expected <= result.outcomes.keys()
                      and all(outcome == "passed" for outcome in result.outcomes.values())
                      and len(result.outcomes) == result.testsRun and result.wasSuccessful())
            rows.append({"family": family, "status": "passed" if passed else "failed",
                         "tests_run": result.testsRun,
                         "tests": [{"id": test, "status": outcome}
                                   for test, outcome in sorted(result.outcomes.items())],
                         "missing_required_controls": sorted(expected - result.outcomes.keys())})
    finally:
        sys.path.pop(0)
    return {
        "schema_version": 1, "source_commit": commit,
        "scope": "repository_fixed_fixture_tests_only",
        "status": "passed" if all(row["status"] == "passed" for row in rows) else "failed",
        "tests_run": sum(row["tests_run"] for row in rows),
        "families": rows,
        "production_verified": 0,
        "limitations": "Repository loopback and unit test evidence; not production findings, WSTG compliance, or measured real-world detection accuracy.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", help="Require the actual checkout to match this SHA.")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = evaluate(args.commit)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"Fixture acceptance: {report['status']}; {report['tests_run']} tests")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
