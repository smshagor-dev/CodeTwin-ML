"""Approval-bound, local-only JSON input validation fixtures.

A deliberately small JSON Schema subset. This runner does not crawl, discover
endpoints, generate exploit payloads, follow redirects, or forward credentials.
It only POSTs synthetic objects to an explicit literal-loopback fixture route.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_CONTRACT = 32_768
MAX_CASES = 48
MAX_BODY = 8_192
MAX_RESPONSE = 16_384
ROOT_KEYS = {"type", "properties", "required", "additionalProperties"}
FIELD_KEYS = {"type", "minLength", "maxLength", "minimum", "maximum", "enum"}


def encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def endpoint(raw: str) -> tuple[str, int, str]:
    require(isinstance(raw, str) and len(raw) <= 256, "Invalid fixture URL.")
    url = urlsplit(raw)
    require(url.scheme == "http" and url.username is None and url.password is None
            and not url.query and not url.fragment and url.hostname is not None,
            "Use an explicit HTTP literal-loopback fixture URL.")
    host = url.hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("A literal loopback address is required.") from exc
    require(address.is_loopback and url.port is not None and 1 <= url.port <= 65535,
            "A loopback address and port are required.")
    path = url.path
    require(path.startswith("/__codetwin_fixture__/")
            and all(part and part not in {".", ".."} for part in path.split("/")[1:])
            and all(ch.isascii() and (ch.isalnum() or ch in "/_-") for ch in path),
            "Only dedicated /__codetwin_fixture__/ routes are supported.")
    return str(address), int(url.port or 0), path


def scalar_ok(value: Any, spec: dict[str, Any]) -> bool:
    kind = spec["type"]
    if kind == "string":
        if not isinstance(value, str) or not spec.get("minLength", 0) <= len(value) <= spec.get("maxLength", 256):
            return False
    elif kind == "integer":
        if type(value) is not int or not spec.get("minimum", -1_000_000_000) <= value <= spec.get("maximum", 1_000_000_000):
            return False
    elif kind == "boolean":
        if type(value) is not bool:
            return False
    else:
        return False
    return "enum" not in spec or any(type(value) is type(item) and value == item for item in spec["enum"])


def validate_schema(schema: Any, baseline: Any) -> tuple[dict[str, Any], set[str], bool]:
    require(isinstance(schema, dict) and set(schema) <= ROOT_KEYS and schema.get("type") == "object",
            "Supported schema: flat object with explicit scalar properties.")
    properties = schema.get("properties")
    require(isinstance(properties, dict) and 1 <= len(properties) <= 12, "Declare 1–12 properties.")
    required = schema.get("required", [])
    require(isinstance(required, list) and all(isinstance(item, str) for item in required)
            and len(set(required)) == len(required) and set(required) <= set(properties),
            "Required fields must be distinct declared properties.")
    additional = schema.get("additionalProperties", True)
    require(type(additional) is bool, "additionalProperties must be boolean.")
    require(isinstance(baseline, dict) and set(baseline) == set(properties),
            "Baseline must include exactly the declared synthetic properties.")
    for name, spec in properties.items():
        require(isinstance(name, str) and 1 <= len(name) <= 40
                and all(ch.isascii() and (ch.isalnum() or ch == "_") for ch in name),
                "Property names must be bounded ASCII identifiers.")
        require(isinstance(spec, dict) and set(spec) <= FIELD_KEYS
                and spec.get("type") in ("string", "integer", "boolean"),
                "Only string, integer and boolean properties are supported.")
        kind = spec["type"]
        limits = {"minLength", "maxLength"} if kind == "string" else (
            {"minimum", "maximum"} if kind == "integer" else set())
        require(set(spec) - {"type", "enum"} <= limits, "Constraint does not apply to property type.")
        low_key, high_key = ("minLength", "maxLength") if kind == "string" else ("minimum", "maximum")
        floor, ceiling = (0, 256) if kind == "string" else (-1_000_000_000, 1_000_000_000)
        low, high = spec.get(low_key, floor), spec.get(high_key, ceiling)
        require(type(low) is int and type(high) is int and floor <= low <= high <= ceiling,
                "Invalid or unbounded scalar constraint.")
        if "enum" in spec:
            values = spec["enum"]
            require(isinstance(values, list) and 1 <= len(values) <= 16,
                    "Enum must have 1–16 scalar values.")
            plain = {key: value for key, value in spec.items() if key != "enum"}
            require(all(scalar_ok(value, plain) for value in values), "Enum violates scalar constraints.")
        require(scalar_ok(baseline[name], spec), "Baseline violates the declared schema.")
    return properties, set(required), additional


def build_plan(contract: Any) -> dict[str, Any]:
    require(isinstance(contract, dict) and set(contract) == {"target", "schema", "baseline", "synthetic_data_confirmed"},
            "Supply an exact target, schema, synthetic baseline and confirmation.")
    require(contract["synthetic_data_confirmed"] is True, "Confirm synthetic fixture data.")
    require(len(encoded(contract)) <= MAX_CONTRACT, "Contract exceeds size limit.")
    host, port, path = endpoint(contract["target"])
    properties, required, additional = validate_schema(contract["schema"], contract["baseline"])
    baseline = contract["baseline"]
    cases: list[dict[str, Any]] = [{"id": "baseline", "expected": "accept", "body": baseline}]
    seen = {encoded(baseline)}
    omitted = 0

    def add(case_id: str, body: dict[str, Any]) -> None:
        nonlocal omitted
        payload = encoded(body)
        if payload in seen:
            return
        seen.add(payload)
        if len(cases) >= MAX_CASES or len(payload) > MAX_BODY:
            omitted += 1
            return
        cases.append({"id": case_id, "expected": "reject", "body": body})

    for name, spec in sorted(properties.items()):
        if name in required:
            missing = dict(baseline)
            del missing[name]
            add(f"{name}:required", missing)
        wrong = False if spec["type"] == "string" else "fixture-wrong-type"
        add(f"{name}:type", {**baseline, name: wrong})
        if "enum" in spec:
            # Choose a benign, same-type value outside the owner-declared enum.
            candidates: list[Any]
            if spec["type"] == "string":
                candidates = [f"fixture-{index}" for index in range(17)]
            elif spec["type"] == "integer":
                start = spec.get("minimum", 0)
                candidates = [start + index for index in range(17)]
            else:
                candidates = [True, False]
            plain = {key: value for key, value in spec.items() if key != "enum"}
            candidate = next((value for value in candidates
                              if scalar_ok(value, plain) and not scalar_ok(value, spec)), None)
            if candidate is not None:
                add(f"{name}:enum", {**baseline, name: candidate})
            else:
                omitted += 1
        elif spec["type"] == "string":
            if spec.get("minLength", 0) > 0:
                add(f"{name}:minLength", {**baseline, name: "a" * (spec["minLength"] - 1)})
            if "maxLength" in spec:
                add(f"{name}:maxLength", {**baseline, name: "a" * (spec["maxLength"] + 1)})
        elif spec["type"] == "integer":
            if "minimum" in spec:
                add(f"{name}:minimum", {**baseline, name: spec["minimum"] - 1})
            if "maximum" in spec:
                add(f"{name}:maximum", {**baseline, name: spec["maximum"] + 1})
    if not additional:
        extra = "codetwin_extra"
        while extra in properties:
            extra += "_"
        add("additionalProperties", {**baseline, extra: True})
    require(len(encoded(baseline)) <= MAX_BODY, "Baseline exceeds body limit.")
    plan = {"version": 1, "host": host, "port": port, "path": path, "method": "POST",
            "request_limit": len(cases), "omitted_cases": omitted, "cases": cases}
    plan["digest"] = hashlib.sha256(encoded(plan)).hexdigest()
    return plan


def execute(contract: Any, approved_digest: str) -> dict[str, Any]:
    """Rebuild the exact plan before I/O. Approval is explicit and digest-bound."""
    plan = build_plan(contract)
    require(approved_digest == plan["digest"], "Plan changed or exact digest was not approved.")
    results = []
    for case in plan["cases"]:
        connection = http.client.HTTPConnection(plan["host"], plan["port"], timeout=2)
        try:
            connection.request("POST", plan["path"], body=encoded(case["body"]),
                               headers={"Content-Type": "application/json", "Accept": "application/json"})
            response = connection.getresponse()
            status = response.status
            complete = len(response.read(MAX_RESPONSE + 1)) <= MAX_RESPONSE
            if not complete or 300 <= status < 400:
                verdict = "inconclusive"
            elif case["expected"] == "accept":
                verdict = "baseline_accepted" if 200 <= status < 300 else "inconclusive"
            elif status in (400, 422):
                verdict = "rejected"
            elif 200 <= status < 300:
                verdict = "review_input_accepted"
            elif status >= 500:
                verdict = "review_server_error"
            else:
                verdict = "inconclusive"
            results.append({"id": case["id"], "status": status, "verdict": verdict})
        except (OSError, http.client.HTTPException):
            results.append({"id": case["id"], "status": None, "verdict": "inconclusive"})
        finally:
            connection.close()
        if case["id"] == "baseline" and results[-1]["verdict"] != "baseline_accepted":
            break
    return {"plan_digest": plan["digest"], "results": results, "requests_attempted": len(results),
            "planned_requests": plan["request_limit"], "omitted_cases": plan["omitted_cases"],
            "limitations": "Fixture observations only; accepted input or server error requires review, not an exploit verdict."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", type=Path)
    parser.add_argument("--approve-digest", help="Execute only this reviewed local fixture plan.")
    args = parser.parse_args()
    with args.contract.open("rb") as stream:
        raw = stream.read(MAX_CONTRACT + 1)
    require(len(raw) <= MAX_CONTRACT, "Contract exceeds size limit.")
    contract = json.loads(raw)
    result = execute(contract, args.approve_digest) if args.approve_digest else build_plan(contract)
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
