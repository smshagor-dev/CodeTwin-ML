# Independent Oracle Approval Request

Status: **REQUEST FOR REVIEW — NOT AN APPROVAL**

## Independent decision-maker

Approval must be provided by a reviewer who did not implement CodeTwin-ML, generate the candidate repairs, or select outcomes. The reviewer must be identified by name/role and retain the signed decision outside the experiment output directory. The author may authorize the lab operation, but cannot self-approve oracle semantics or adjudication.

## Requested decision

Approve or reject the case-specific oracle package, pinned image/source digests, pilot case set, and custody procedure for a 15–20 case Vul4Py pilot. State whether Docker Desktop is acceptable for exploratory pilot evidence only; it is not claimed equivalent to the registered disposable-host VM for confirmatory claims.

## Scope and pinned inputs

- Dataset: Vul4Py, upstream commit `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`.
- Prepared catalog: 98 cases; exclusions: `CVE-2024-47164`, `CVE-2024-4941`.
- Candidate set: selected by the existing admission tool, frozen before policy outcomes are inspected.
- Oracle package: exactly one reviewed exploit executable and one reviewed functional executable per admitted case, with explicit exit-code semantics.
- Proposed runner image: `codetwin/vul4py-runner@sha256:992af5efd865103b70e272c44b96385fe77442680e20a712c304485f770ef31c` (reviewer must independently verify custody).

## Required reviewer checks

1. Verify vulnerable/fixed source revisions and source-tree digests.
2. Verify per-case license eligibility and record exclusions.
3. Inspect oracle source, expected security property, functional requirement, timeout, and SAFE/UNSAFE/INDETERMINATE rules.
4. Verify oracle independence from CodeTwin-generated repairs.
5. Verify image manifest digest, dependency lock, no credentials, no Docker socket, and no mutable host-mounted tests.
6. Approve the blinded adjudication and evidence-custody process.

## Required approval record

The reviewer should return a signed or attributable record containing: reviewer identity and date; approved/rejected decision; image digest; approved case IDs; resource limits; network/filesystem policy; output location; oracle version/digests; exceptions; and whether results are exploratory or confirmatory. Store the record in a separately controlled approval location and reference its hash in the experiment manifest. A self-authored JSON file is not sufficient.

## Author authorization request

The research author must separately authorize: running the approved 15–20 cases in the isolated lab; `JOBS=1`; `--network=none`; read-only source mounts; non-root/no-capability execution; CPU/RAM/PID limits; and preservation of raw logs. Expected duration depends on the approved case set and must be estimated after the pilot freeze. Risks include malicious benchmark behavior, dependency execution, resource exhaustion, and host-daemon boundary limitations.
