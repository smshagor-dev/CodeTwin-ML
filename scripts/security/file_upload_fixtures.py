"""Local validation-only multipart file policy checks with exact plan approval.

Uses generated plain text bytes only. No local files, traversals, executable
content, credentials, remote hosts, redirects, or persisted uploads are needed.
The owner must provide a validation-only synthetic fixture route.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
from typing import Any

from api_contract_fixtures import encoded, endpoint, require, MAX_RESPONSE

BOUNDARY = "CodeTwinFixtureBoundary-2027"
MAX_LIMIT = 8192
MAX_CONTRACT = 4096


def build_plan(contract: Any) -> dict[str, Any]:
    require(isinstance(contract, dict)
            and set(contract) == {"target", "max_file_bytes", "validation_only_confirmed"},
            "Supply the fixture target, file size policy and validation-only confirmation.")
    require(contract["validation_only_confirmed"] is True,
            "Confirm this route only validates disposable synthetic files without persistence.")
    limit = contract["max_file_bytes"]
    require(type(limit) is int and 16 <= limit <= MAX_LIMIT, "File size limit must be 16–8192 bytes.")
    host, port, path = endpoint(contract["target"])
    cases = [
        {"id": "baseline", "filename": "fixture.txt", "media_type": "text/plain",
         "size": 8, "expected": "accept"},
        {"id": "declared_type", "filename": "fixture.txt", "media_type": "application/octet-stream",
         "size": 8, "expected": "reject"},
        {"id": "extension_policy", "filename": "fixture.bin", "media_type": "text/plain",
         "size": 8, "expected": "reject"},
        {"id": "size_limit", "filename": "fixture.txt", "media_type": "text/plain",
         "size": limit + 1, "expected": "reject"},
    ]
    plan = {"version": 1, "host": host, "port": port, "path": path, "method": "POST",
            "policy": "text/plain .txt only; bounded size", "max_file_bytes": limit,
            "request_limit": len(cases), "cases": cases}
    plan["digest"] = hashlib.sha256(encoded(plan)).hexdigest()
    return plan


def multipart(case: dict[str, Any]) -> bytes:
    # Input comes from a rebuilt plan containing fixed names and media types.
    head = (f"--{BOUNDARY}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{case["filename"]}"\r\n'
            f'Content-Type: {case["media_type"]}\r\n\r\n').encode("ascii")
    return head + b"A" * case["size"] + f"\r\n--{BOUNDARY}--\r\n".encode("ascii")


def execute(contract: Any, approved_digest: str) -> dict[str, Any]:
    plan = build_plan(contract)
    require(approved_digest == plan["digest"], "Plan changed or exact digest was not approved.")
    observations = []
    for case in plan["cases"]:
        connection = http.client.HTTPConnection(plan["host"], plan["port"], timeout=2)
        try:
            connection.request(
                "POST", plan["path"], body=multipart(case),
                headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}",
                         "Accept": "application/json"},
            )
            response = connection.getresponse()
            status = response.status
            complete = len(response.read(MAX_RESPONSE + 1)) <= MAX_RESPONSE
            if not complete or 300 <= status < 400:
                verdict = "inconclusive"
            elif case["expected"] == "accept":
                verdict = "baseline_accepted" if 200 <= status < 300 else "inconclusive"
            elif status in (400, 413, 415, 422):
                verdict = "rejected"
            elif 200 <= status < 300:
                verdict = "review_policy_not_enforced"
            elif status >= 500:
                verdict = "review_server_error"
            else:
                verdict = "inconclusive"
            observations.append({"id": case["id"], "status": status, "verdict": verdict})
        except (OSError, http.client.HTTPException):
            observations.append({"id": case["id"], "status": None, "verdict": "inconclusive"})
        finally:
            connection.close()
        if case["id"] == "baseline" and observations[-1]["verdict"] != "baseline_accepted":
            break
    return {"plan_digest": plan["digest"], "results": observations,
            "requests_attempted": len(observations), "planned_requests": plan["request_limit"],
            "limitations": "Declared validation-only fixture policy; no storage or retrieval behavior tested."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", type=Path)
    parser.add_argument("--approve-digest")
    args = parser.parse_args()
    with args.contract.open("rb") as stream:
        raw = stream.read(MAX_CONTRACT + 1)
    require(len(raw) <= MAX_CONTRACT, "Contract exceeds size limit.")
    contract = json.loads(raw)
    result = execute(contract, args.approve_digest) if args.approve_digest else build_plan(contract)
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
