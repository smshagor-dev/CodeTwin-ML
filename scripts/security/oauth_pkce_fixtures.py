"""Local synthetic OAuth authorization-code/PKCE behavior controls.

Only dedicated loopback endpoints; no real login, credentials, redirects
followed, third-party providers, token use, or token/code logging.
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
from urllib.parse import parse_qs, urlencode, urlsplit

from api_contract_fixtures import encoded, endpoint, require, MAX_RESPONSE

CLIENT = "codetwin-fixture-client"
NEGATIVE_REDIRECT = "https://untrusted.fixture.invalid/callback"
MAX_CONTRACT = 4096


def build_plan(contract: Any) -> dict[str, Any]:
    require(isinstance(contract, dict)
            and set(contract) == {"authorization_url", "token_url", "redirect_uri", "synthetic_data_confirmed"},
            "Supply authorization/token/callback fixture URLs and synthetic-data confirmation.")
    require(contract["synthetic_data_confirmed"] is True, "Confirm isolated synthetic fixture data.")
    host, port, auth = endpoint(contract["authorization_url"])
    token_host, token_port, token = endpoint(contract["token_url"])
    callback_host, callback_port, callback = endpoint(contract["redirect_uri"])
    require((host, port) == (token_host, token_port) == (callback_host, callback_port)
            and len({auth, token, callback}) == 3, "All three fixture routes must be distinct and on one exact loopback origin.")
    plan = {"version": 1, "host": host, "port": port, "authorization_path": auth,
            "token_path": token, "redirect_uri": contract["redirect_uri"], "client_id": CLIENT,
            "request_limit": 5, "cases": ["valid_code_pkce", "unregistered_redirect", "incorrect_pkce_verifier"]}
    plan["digest"] = hashlib.sha256(encoded(plan)).hexdigest()
    return plan


def challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()


def request(plan: dict[str, Any], method: str, path: str,
            body: str | None = None) -> tuple[int | None, str | None, bytes | None]:
    connection = http.client.HTTPConnection(plan["host"], plan["port"], timeout=2)
    try:
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        location = response.getheader("Location")
        if len(data) > MAX_RESPONSE or (location is not None and len(location) > 2048):
            return response.status, None, None
        return response.status, location, data
    except (OSError, http.client.HTTPException):
        return None, None, None
    finally:
        connection.close()


def authorization(plan: dict[str, Any], redirect: str, verifier: str, state: str):
    params = {"response_type": "code", "client_id": CLIENT, "redirect_uri": redirect,
              "state": state, "code_challenge": challenge(verifier), "code_challenge_method": "S256"}
    return request(plan, "GET", plan["authorization_path"] + "?" + urlencode(params))


def parse_code(status: int | None, location: str | None, callback: str, state: str) -> str | None:
    if status not in (302, 303) or not location:
        return None
    try:
        parsed, expected = urlsplit(location), urlsplit(callback)
        if (parsed.scheme, parsed.netloc, parsed.path, parsed.fragment) != (
                expected.scheme, expected.netloc, expected.path, ""):
            return None
        values = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=8)
    except ValueError:
        return None
    if values.get("state") != [state] or len(values.get("code", [])) != 1 or "error" in values:
        return None
    code = values["code"][0]
    if not 1 <= len(code) <= 512 or not all(ch.isascii() and (ch.isalnum() or ch in "._~-") for ch in code):
        return None
    return code


def exchange(plan: dict[str, Any], code: str, verifier: str):
    return request(plan, "POST", plan["token_path"], urlencode({
        "grant_type": "authorization_code", "client_id": CLIENT, "redirect_uri": plan["redirect_uri"],
        "code": code, "code_verifier": verifier,
    }))


def token_observed(status: int | None, data: bytes | None) -> bool:
    if status != 200 or data is None:
        return False
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError):
        return False
    return (isinstance(value, dict) and isinstance(value.get("access_token"), str)
            and 0 < len(value["access_token"]) <= 8192
            and isinstance(value.get("token_type"), str)
            and value["token_type"].lower() == "bearer")


def token_rejected(status: int | None, data: bytes | None) -> bool:
    if status != 400 or data is None:
        return False
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError):
        return False
    return isinstance(value, dict) and value.get("error") in ("invalid_grant", "invalid_request") and "access_token" not in value


def execute(contract: Any, approved_digest: str) -> dict[str, Any]:
    plan = build_plan(contract)
    require(approved_digest == plan["digest"], "Plan changed or exact digest was not approved.")
    observations = []
    attempts = 0

    def report():
        return {"plan_digest": plan["digest"], "results": observations,
                "requests_attempted": attempts, "planned_requests": plan["request_limit"],
                "limitations": "Synthetic authorization-code fixture observations; no real login, OIDC ID-token or nonce validation."}

    verifier, state = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    status, location, _ = authorization(plan, plan["redirect_uri"], verifier, state)
    attempts += 1
    code = parse_code(status, location, plan["redirect_uri"], state)
    if code is None:
        observations.append({"id": "valid_code_pkce", "status": status, "verdict": "inconclusive_authorization"})
        return report()
    status, _, data = exchange(plan, code, verifier)
    attempts += 1
    valid = token_observed(status, data)
    observations.append({"id": "valid_code_pkce", "status": status,
                         "verdict": "baseline_token_observed" if valid else "inconclusive_token"})
    if not valid:
        return report()

    status, location, _ = authorization(plan, NEGATIVE_REDIRECT,
                                         secrets.token_urlsafe(32), secrets.token_urlsafe(24))
    attempts += 1
    try:
        parsed = urlsplit(location or "")
        negative = urlsplit(NEGATIVE_REDIRECT)
        redirected_untrusted = (parsed.scheme, parsed.netloc, parsed.path) == (
            negative.scheme, negative.netloc, negative.path)
    except ValueError:
        redirected_untrusted = False
    verdict = ("review_unregistered_redirect" if status in (301, 302, 303, 307, 308) and redirected_untrusted
               else "redirect_denied" if status in (400, 403) and not location else "inconclusive")
    observations.append({"id": "unregistered_redirect", "status": status, "verdict": verdict})

    verifier, state = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    status, location, _ = authorization(plan, plan["redirect_uri"], verifier, state)
    attempts += 1
    code = parse_code(status, location, plan["redirect_uri"], state)
    if code is None:
        observations.append({"id": "incorrect_pkce_verifier", "status": status, "verdict": "inconclusive_authorization"})
        return report()
    wrong = secrets.token_urlsafe(32)
    while wrong == verifier:
        wrong = secrets.token_urlsafe(32)
    status, _, data = exchange(plan, code, wrong)
    attempts += 1
    verdict = ("incorrect_verifier_denied" if token_rejected(status, data)
               else "review_incorrect_verifier_accepted" if token_observed(status, data) else "inconclusive")
    observations.append({"id": "incorrect_pkce_verifier", "status": status, "verdict": verdict})
    return report()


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
