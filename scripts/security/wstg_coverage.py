"""Conservative OWASP WSTG v4.2 test-ID coverage ledger.

Source: https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
The index tracks the 11 published test families, excluding introductory
sections and nested explanatory subsections. No receipt proves WSTG compliance.
"""
from __future__ import annotations

import argparse
import json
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


def summarize(kind: str, report: Any) -> str:
    """Receipt shape checking, not authenticity or independent test verification."""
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
        if ids != FIXED_CASES[kind][:len(ids)]:
            return "fixture_receipt_invalid"
    elif ids[0] != "baseline":
        return "fixture_receipt_invalid"
    if any(verdict.startswith("review_") for verdict in verdicts):
        return "fixture_review_needed"
    if (verdicts[0] != baseline or kind == "api" and report.get("omitted_cases") != 0
            or attempted != planned or len(results) < 2):
        return "fixture_inconclusive"
    if kind in FIXED_CASES and ids != FIXED_CASES[kind]:
        return "fixture_inconclusive"
    if kind == "oauth":
        if planned != 5 or verdicts[1:] != ["redirect_denied", "incorrect_verifier_denied"]:
            return "fixture_inconclusive"
    elif len(results) != attempted or any(verdict not in expected_negatives for verdict in verdicts[1:]):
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
