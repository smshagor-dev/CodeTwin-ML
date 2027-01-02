"""Conservative OWASP WSTG v4.2 test-ID coverage ledger.

Source: https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
The index tracks the 11 published test families, excluding introductory
sections and nested explanatory subsections. No receipt proves WSTG compliance.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

FAMILIES = {
    "INFO": 10, "CONF": 11, "IDNT": 5, "ATHN": 10, "ATHZ": 4,
    "SESS": 9, "INPV": 19, "ERRH": 2, "CRYP": 4, "BUSL": 9, "CLNT": 13,
}
TEST_IDS = tuple(f"WSTG-v42-{family}-{number:02d}"
                 for family, count in FAMILIES.items() for number in range(1, count + 1))
MAX_REPORT = 262_144
# Explicitly partial mechanisms. A mapping is not an execution claim.
MECHANISMS = {
    "INFO-06": ["scoped_route_inventory"], "INFO-07": ["guided_route_map"],
    "INFO-10": ["source_route_evidence"],
    "CONF-06": ["bounded_http_method_observation"],
    "CONF-07": ["passive_https_headers"],
    "IDNT-01": ["synthetic_role_policy"],
    "ATHN-01": ["verified_https_workbench"],
    "ATHN-04": ["synthetic_jwt_fixture", "local_oauth_pkce_fixture"],
    "ATHZ-01": ["bounded_traversal_indicators"],
    "ATHZ-02": ["owner_object_policy"], "ATHZ-03": ["synthetic_role_policy"],
    "ATHZ-04": ["owner_object_policy"],
    "SESS-02": ["passive_cookie_observations"],
    "SESS-05": ["bounded_csrf_indicators"],
    "INPV-01": ["bounded_reflection_check"], "INPV-05": ["bounded_sql_indicators"],
    "INPV-17": ["bounded_host_header_observations"],
    "ERRH-01": ["passive_error_observations"],
    "CRYP-01": ["tls_1_2_1_3_negotiation"],
    "BUSL-01": ["local_api_schema_fixture"],
    "BUSL-08": ["local_upload_policy_fixture"],
    "CLNT-07": ["bounded_cors_observations"],
    "CLNT-09": ["passive_frame_policy_headers"],
    "CLNT-10": ["local_websocket_origin_fixture"],
}
FIXTURE_MAP = {
    "api": ("BUSL-01", "baseline_accepted", {"rejected"}),
    "upload": ("BUSL-08", "baseline_accepted", {"rejected"}),
    "websocket": ("CLNT-10", "baseline_handshake_verified", {"negative_origin_denied"}),
    "oauth": ("ATHN-04", "baseline_token_observed", {"redirect_denied", "incorrect_verifier_denied"}),
}
FIXED_CASES = {
    "upload": ["baseline", "declared_type", "extension_policy", "size_limit"],
    "websocket": ["allowed_origin", "untrusted_origin"],
    "oauth": ["valid_code_pkce", "unregistered_redirect", "incorrect_pkce_verifier"],
}


# Restrict receipt claims to the harness-specific status/verdict combinations.
# These checks validate internal consistency only, never authenticity.
API_CASE = re.compile(r"[A-Za-z0-9_]{1,40}:(required|type|enum|minLength|maxLength|minimum|maximum)")


def _status_valid(status: Any) -> bool:
    return status is None or type(status) is int and 100 <= status <= 599


def _case_valid(kind: str, index: int, case: dict[str, Any]) -> bool:
    if "status" not in case or not _status_valid(case["status"]):
        return False
    status, verdict = case["status"], case["verdict"]
    successful = status is not None and 200 <= status < 300
    server_error = status is not None and 500 <= status <= 599
    if kind in ("api", "upload"):
        if verdict == "inconclusive":
            return True
        if index == 0:
            return verdict == "baseline_accepted" and successful
        if verdict == "rejected":
            return status in ((400, 422) if kind == "api" else (400, 413, 415, 422))
        if verdict == "review_server_error":
            return server_error
        expected = "review_input_accepted" if kind == "api" else "review_policy_not_enforced"
        return verdict == expected and successful
    if kind == "websocket":
        verified = case.get("handshake_verified")
        if type(verified) is not bool or verified and status != 101:
            return False
        if verdict == "inconclusive":
            return not verified
        if index == 0:
            return verdict == "baseline_handshake_verified" and verified
        return (verdict == "review_untrusted_origin_accepted" and verified
                or verdict == "negative_origin_denied" and not verified and status in (400, 401, 403))
    if kind == "oauth":
        if index == 0:
            return (verdict == "baseline_token_observed" and status == 200
                    or verdict in ("inconclusive_authorization", "inconclusive_token"))
        if index == 1:
            return (verdict == "redirect_denied" and status in (400, 403)
                    or verdict == "review_unregistered_redirect" and status in (301, 302, 303, 307, 308)
                    or verdict == "inconclusive")
        return (verdict == "incorrect_verifier_denied" and status == 400
                or verdict == "review_incorrect_verifier_accepted" and status == 200
                or verdict in ("inconclusive", "inconclusive_authorization"))
    return False


def summarize(kind: str, report: Any) -> str:
    """Receipt shape and consistency checking, not independent test verification."""
    if kind not in FIXTURE_MAP or not isinstance(report, dict):
        return "fixture_receipt_invalid"
    _, baseline, expected_negatives = FIXTURE_MAP[kind]
    digest = report.get("plan_digest")
    results = report.get("results")
    planned = report.get("planned_requests")
    attempted = report.get("requests_attempted")
    if (not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest)
            or not isinstance(results, list) or not results or len(results) > 48
            or type(planned) is not int or type(attempted) is not int
            or not 1 <= attempted <= planned <= 48
            or any(not isinstance(case, dict) for case in results)):
        return "fixture_receipt_invalid"
    ids = [case.get("id") for case in results]
    verdicts = [case.get("verdict") for case in results]
    if (any(not isinstance(item, str) for item in ids + verdicts)
            or len(set(ids)) != len(ids)):
        return "fixture_receipt_invalid"
    if kind in FIXED_CASES:
        if ids != FIXED_CASES[kind][:len(ids)] or planned != (5 if kind == "oauth" else len(FIXED_CASES[kind])):
            return "fixture_receipt_invalid"
    elif (ids[0] != "baseline"
          or any(case_id != "additionalProperties" and not API_CASE.fullmatch(case_id) for case_id in ids[1:])
          or type(report.get("omitted_cases")) is not int or report["omitted_cases"] < 0):
        return "fixture_receipt_invalid"
    if not all(_case_valid(kind, i, case) for i, case in enumerate(results)):
        return "fixture_receipt_invalid"
    if kind == "oauth":
        # Authorization may stop before exchange; every other completed
        # report has exactly one GET/POST pair at the baseline and final control.
        if len(results) == 1:
            expected_attempts = 1 if verdicts[0] == "inconclusive_authorization" else 2
        elif len(results) == 3:
            expected_attempts = 4 if verdicts[2] == "inconclusive_authorization" else 5
        else:
            return "fixture_receipt_invalid"
        if attempted != expected_attempts:
            return "fixture_receipt_invalid"
    elif len(results) != attempted:
        return "fixture_receipt_invalid"
    if verdicts[0] != baseline and len(results) > 1:
        return "fixture_receipt_invalid"
    if any(verdict.startswith("review_") for verdict in verdicts):
        return "fixture_review_needed"
    if (verdicts[0] != baseline or kind == "api" and report["omitted_cases"] != 0
            or attempted != planned or len(results) < 2):
        return "fixture_inconclusive"
    if kind in FIXED_CASES and ids != FIXED_CASES[kind]:
        return "fixture_inconclusive"
    if kind == "oauth":
        if verdicts[1:] != ["redirect_denied", "incorrect_verifier_denied"]:
            return "fixture_inconclusive"
    elif any(verdict not in expected_negatives for verdict in verdicts[1:]):
        return "fixture_inconclusive"
    return "fixture_controls_reported"


def ledger(reports: dict[str, Any]) -> dict[str, Any]:
    supplied = {FIXTURE_MAP[kind][0]: summarize(kind, report)
                for kind, report in reports.items() if kind in FIXTURE_MAP}
    entries = []
    for identifier in TEST_IDS:
        key = identifier.removeprefix("WSTG-v42-")
        mechanisms = MECHANISMS.get(key, [])
        entries.append({"test_id": identifier, "related_mechanisms": mechanisms,
                        "coverage": "partial_mechanism" if mechanisms else "not_assessed",
                        "fixture_receipt": supplied.get(key, "not_supplied"),
                        "production_verdict": "not_established"})
    return {"standard": "OWASP WSTG v4.2", "test_ids": len(entries),
            "partial_mechanisms": sum(bool(item["related_mechanisms"]) for item in entries),
            "production_verified": 0, "entries": entries,
            "limitations": "Receipt source is operator-supplied; fixture results are not independent WSTG execution or compliance."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for kind in FIXTURE_MAP:
        parser.add_argument(f"--{kind}-report", type=Path)
    args = parser.parse_args()
    reports = {}
    for kind in FIXTURE_MAP:
        path = getattr(args, f"{kind}_report")
        if path:
            with path.open("rb") as stream:
                raw = stream.read(MAX_REPORT + 1)
            if len(raw) > MAX_REPORT:
                raise ValueError("Report exceeds size limit.")
            reports[kind] = json.loads(raw)
    print(json.dumps(ledger(reports), indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
