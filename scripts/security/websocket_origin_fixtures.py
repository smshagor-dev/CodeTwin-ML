"""Approval-bound local WebSocket origin-policy handshake controls.

Only dedicated loopback test endpoints. No arbitrary messages, credentials,
remote hosts, redirects, frame replay or proxying. Every socket is closed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlsplit

from api_contract_fixtures import encoded, endpoint, require

MAX_CONTRACT = 4096
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
NEGATIVE_ORIGIN = "https://untrusted.fixture.invalid"


def build_plan(contract: Any) -> dict[str, Any]:
    require(isinstance(contract, dict)
            and set(contract) == {"target", "allowed_origin", "synthetic_data_confirmed"},
            "Supply the fixture URL, allowed origin and synthetic-data confirmation.")
    require(contract["synthetic_data_confirmed"] is True, "Confirm isolated synthetic fixture data.")
    host, port, path = endpoint(contract["target"])
    origin = contract["allowed_origin"]
    require(isinstance(origin, str) and len(origin) <= 200
            and all(ch.isascii() and (ch.isalnum() or ch in ":/.-[]") for ch in origin),
            "Supply a bounded HTTP(S) origin.")
    parsed = urlsplit(origin)
    require(parsed.port is None or 1 <= parsed.port <= 65535, "Invalid origin port.")
    require(parsed.scheme in ("http", "https") and parsed.hostname is not None
            and parsed.username is None and parsed.password is None
            and not parsed.path and not parsed.query and not parsed.fragment
            and origin != NEGATIVE_ORIGIN,
            "Allowed origin must be an exact HTTP(S) origin distinct from the fixed negative origin.")
    plan = {"version": 1, "host": host, "port": port, "path": path, "method": "GET",
            "request_limit": 2, "cases": [
                {"id": "allowed_origin", "origin": origin, "expected": "handshake"},
                {"id": "untrusted_origin", "origin": NEGATIVE_ORIGIN, "expected": "deny"},
            ]}
    plan["digest"] = hashlib.sha256(encoded(plan)).hexdigest()
    return plan


def handshake(plan: dict[str, Any], origin: str) -> tuple[int | None, bool]:
    connection = http.client.HTTPConnection(plan["host"], plan["port"], timeout=2)
    try:
        # A fresh RFC 6455 handshake nonce, not a credential.
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
        connection.request("GET", plan["path"], headers={
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": key,
            "Origin": origin,
        })
        response = connection.getresponse()
        status = response.status
        connection_tokens = (response.getheader("Connection") or "").lower().split(",")
        verified = (status == 101 and "upgrade" in {token.strip() for token in connection_tokens}
                    and (response.getheader("Upgrade") or "").lower().strip() == "websocket"
                    and response.getheader("Sec-WebSocket-Accept") == expected_accept)
        response.close()
        return status, verified
    except (OSError, http.client.HTTPException):
        return None, False
    finally:
        connection.close()


def execute(contract: Any, approved_digest: str) -> dict[str, Any]:
    plan = build_plan(contract)
    require(approved_digest == plan["digest"], "Plan changed or exact digest was not approved.")
    observations = []
    for case in plan["cases"]:
        status, verified = handshake(plan, case["origin"])
        if case["expected"] == "handshake":
            verdict = "baseline_handshake_verified" if verified else "inconclusive"
        elif verified:
            verdict = "review_untrusted_origin_accepted"
        elif status in (400, 401, 403):
            verdict = "negative_origin_denied"
        else:
            verdict = "inconclusive"
        observations.append({"id": case["id"], "status": status,
                             "handshake_verified": verified, "verdict": verdict})
        if case["id"] == "allowed_origin" and not verified:
            break
    return {"plan_digest": plan["digest"], "results": observations,
            "requests_attempted": len(observations), "planned_requests": plan["request_limit"],
            "limitations": "Origin handshake behavior only; no authenticated session or per-message authorization examined."}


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
