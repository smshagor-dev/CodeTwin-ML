# Consolidated Vul4Py Pilot Review Package

Status: **DRAFT — NOT APPROVED**

Windows-only amendment under review: `research/protocol/windows-only-container-amendment-2026-12-22.md`.

This package combines the Option B exploratory amendment with the registered Option A requirements. It does not contain a reviewer identity, signature, approval, or experimental result.

## Research questions

1. RQ1 asks whether the evidence-dependency procedure reduces false VERIFIED claims versus unchanged v1.0.0 and test-only validation.
2. RQ2 asks whether stale approval, altered bytes, replay, unauthorized scope, and missing/corrupted evidence are rejected without unreasonable legitimate-patch rejection.
3. RQ3 asks which of source freshness, approval binding, independent exploit/functional oracles, and receipt provenance contributes to improvement.
4. RQ4 asks whether effects generalize across independent projects and CWE classes, including latency, resources, coverage, and INCONCLUSIVE outcomes.

## Fixed inputs

- Vul4Py upstream commit: `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`.
- Prepared cases: 98.
- Registered exclusions: `CVE-2024-47164`, `CVE-2024-4941`.
- Pilot: 15–20 project-diverse cases selected before policy outcomes are inspected.
- Policy matrix: P0, P1, P2, P3, P3+, P4, plus registered one-control-at-a-time P4 ablations.
- Primary outcome: `false_verified_count / oracle_unsafe_attempts`, including abstentions in the denominator.

## Case manifest requirement

The final package must attach an immutable generated manifest containing, for every candidate case: case ID, project, CWE, license decision, vulnerable/fixed Git revisions, source-tree SHA-256 values, scan/JUnit digests, oracle source/dependency digests, image digest, and explicit inclusion/exclusion reason. This draft intentionally contains no invented case list or hashes.

## Oracle criteria

For each case, the same reviewed executable commands run against two immutable copies:

| Revision | Exploit oracle | Functional oracle |
|---|---:|---:|
| Vulnerable | exit 1 | exit 0 |
| Fixed | exit 0 | exit 0 |

Any timeout, missing tool, mutation, unexpected exit code, or inconsistent source digest is `UNAVAILABLE`, not SAFE or UNSAFE. Deterministic results may establish the primary per-case label after independent technical review. Ambiguous cases and a preregistered blinded audit sample require independent adjudication.

## Isolation approval

Preferred Option A: disposable Ubuntu LTS VM, no shared folders/clipboard, no credentials, restricted or disconnected networking, Docker inside the guest, sequential execution, CPU/RAM/PID/time limits, and immutable output custody.

Option B: Windows Docker Desktop is exploratory-only unless the reviewer explicitly accepts it. Required flags are `--network=none`, read-only root/source mounts, non-root UID 65534, `--cap-drop=ALL`, `no-new-privileges`, CPU/memory/PID/time limits, no Docker socket, and no credentials or production paths.

## Reviewer decision

The independent reviewer must record identity, date, decision, approved case IDs, oracle/image/source digests, license decisions, isolation boundary, resource limits, output location, deterministic-oracle policy, blinded audit sample, exceptions, and whether evidence is exploratory or confirmatory. The record must be held outside the experiment authoring directory and referenced by hash.

## Author authorization

The author may authorize the isolated lab operation, `JOBS=1`, bounded resources, and raw-evidence retention. The author cannot self-approve oracle independence, custody, or adjudication.

## Required evidence after approval

Preserve scan report, four JUnit files per admitted case, raw logs, exit codes, source and patch bytes, model/image/configuration digests, P0 SQLite receipts, exact-byte pairing receipts, failed/unavailable outcomes, adjudication records, and statistical outputs. Pilot and confirmatory outputs must remain separate.
