"""Research-only signed workflow reference, not an in-toto/SLSA implementation."""
from __future__ import annotations

import json
import re
from typing import Any

from research.tools.assurance import Decision, validate_record

ROLES = ("approval", "application", "verification", "final_observation")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX128 = re.compile(r"[0-9a-f]{128}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


def signed_message(record: dict, role: str, run_nonce: str, source_commit: str) -> bytes:
    if role not in ROLES or not HEX64.fullmatch(run_nonce) or not HEX40.fullmatch(source_commit):
        raise ValueError("Invalid signature domain")
    return b"CodeTwin/research/signed-reference/v1\0" + json.dumps({
        "case_id": record["case_id"], "role": role, "run_nonce": run_nonce,
        "source_commit": source_commit, "schema_version": 1, "claim": record[role],
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def assess_signed(record: dict[str, Any], signatures: dict, trusted_keys: dict,
                  *, run_nonce: str, source_commit: str) -> Decision:
    """Independently verify signatures and workflow semantics under pinned roles.

    The nonce, commit and four distinct trusted public keys must come from
    external custody, never the supplied record. This is stateless and does
    not itself guarantee nonce uniqueness or authenticate the real lab.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    record = validate_record(record)
    if (type(trusted_keys) is not dict or set(trusted_keys) != set(ROLES)
            or any(type(v) is not str or not HEX64.fullmatch(v) for v in trusted_keys.values())
            or len(set(trusted_keys.values())) != len(ROLES)):
        raise ValueError("Four distinct externally pinned role keys required")
    if type(signatures) is not dict or set(signatures) != set(ROLES):
        raise ValueError("Exact signature inventory required")
    if not HEX64.fullmatch(run_nonce) or not HEX40.fullmatch(source_commit):
        raise ValueError("Invalid external run identity")
    bad, unknown, gates = [], [], []
    for role in ROLES:
        signature = signatures[role]
        if signature is None or record[role] is None:
            unknown.append("missing_signed_claim:" + role)
            continue
        if type(signature) is not str or not HEX128.fullmatch(signature):
            raise ValueError("Malformed signature")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_keys[role])).verify(
                bytes.fromhex(signature), signed_message(record, role, run_nonce, source_commit))
        except InvalidSignature:
            bad.append("invalid_signature:" + role)
        else:
            gates.append("signed:" + role)

    def check(ok: bool, name: str) -> None:
        (gates if ok else bad).append(name)

    approval, app, verification = (record[k] for k in ROLES[:3])
    check(approval["source_sha256"] == app["source_before_sha256"]
          and approval["patch_sha256"] == app["patch_sha256"]
          and app["source_after_sha256"] != app["source_before_sha256"], "application_binding")
    check(set(app["changed_paths"]) <= set(approval["allowed_paths"]), "scope")
    check(approval["issued_at"] <= app["applied_at"] <= approval["expires_at"], "freshness")
    check(verification["source_after_sha256"] == app["source_after_sha256"], "verification_binding")
    finished = [app["applied_at"]]
    for name in ("exploit", "functional"):
        oracle = verification[name]
        if oracle is None or oracle["result"] == "unavailable":
            unknown.append("missing_or_unavailable:" + name)
        elif oracle["result"] == "failed":
            bad.append("failed:" + name)
        else:
            gates.append("passed:" + name)
        if oracle is not None:
            check(oracle["source_after_sha256"] == app["source_after_sha256"]
                  and oracle["finished_at"] >= app["applied_at"], name + "_binding")
            finished.append(oracle["finished_at"])
    witness = record["final_observation"]
    if witness is not None:
        check(witness["source_after_sha256"] == app["source_after_sha256"]
              and witness["observed_at"] >= max(finished), "final_binding")
    verdict = "rejected" if bad else "inconclusive" if unknown else "verified"
    return Decision(record["case_id"], "p3_plus_signed_workflow", verdict,
                    tuple(sorted(bad or unknown or ["all_enabled_gates_passed"])), tuple(gates))
