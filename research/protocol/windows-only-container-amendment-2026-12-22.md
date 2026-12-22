# Proposed Windows-Only Container Execution Amendment

Status: **PROPOSED FOR INDEPENDENT REVIEW — NOT ACTIVE**

This amendment is submitted because the research author selected Windows as the exclusive host. It does not claim that Docker Desktop is equivalent to a disposable host VM, and it does not authorize vulnerable benchmark execution until independently reviewed.

## Scope preserved

The amendment preserves the registered RQ1–RQ4 wording, hypotheses, primary outcome, P0–P4/P3+ matrix, exact-byte pairing, registered ablations, project/CWE clustering, confidence intervals, missing-data rules, and publication completion gate. Only the execution boundary and deterministic-oracle adjudication procedure are proposed for change.

## Execution boundary

The approved candidate boundary is Docker Desktop Linux containers on the Windows host. Every benchmark case uses a new disposable container with:

- image pinned to `codetwin/vul4py-runner@sha256:992af5efd865103b70e272c44b96385fe77442680e20a712c304485f770ef31c`;
- `--network=none`, read-only root, non-root UID 65534;
- `--cap-drop=ALL`, `no-new-privileges`, CPU/memory/PID/time limits;
- one reviewed case mounted read-only and a separate output directory;
- no Docker socket, credentials, production paths, or broad host mounts;
- sequential execution (`JOBS=1`) and immutable per-run output directories.

Docker Desktop remains a shared-host/daemon boundary. A daemon compromise, Windows host compromise, or Docker Desktop escape is outside the container guarantee. These residual risks must be disclosed and independently accepted before any pilot; confirmatory claims require explicit reviewer acceptance of this amendment or remain unavailable.

## Admission and calibration

The upstream Vul4Py scan and all available `scan_report.tsv`/JUnit evidence remain preserved. If a scan report is unavailable, direct calibration may admit a case only when an independently reviewed exploit and functional oracle is run against immutable vulnerable/fixed source copies with the registered exit contract:

| Revision | Exploit | Functional |
|---|---:|---:|
| vulnerable | 1 | 0 |
| fixed | 0 | 0 |

Source revisions, source-tree digests, oracle source/dependency digests, image digest, license decision, raw logs, exit codes, and timeout outcomes are mandatory. Direct calibration does not waive independent oracle review or license review. Missing, inconsistent, or timed-out evidence is `UNAVAILABLE`.

## Human review and adjudication

An independent reviewer must approve the oracle package, case manifest, image digest, isolation profile, and custody process before execution. Deterministic outcomes from independently reviewed oracles may serve as per-case ground truth without manual review of every case. Human adjudication remains mandatory for ambiguous/indeterminate cases and a preregistered blinded audit sample. The author cannot provide the independent approval.

## Validity and analysis

Exploratory Windows-container pilot results are stored separately from confirmatory results. No result is pooled across boundaries without a preregistered analysis rule. P0 through P4 use identical immutable candidate patch bytes, and all abstentions, unavailable cases, failures, timeouts, and inconclusive outcomes remain in the denominator/accounting. Statistical analysis remains paired, project-clustered, CWE-stratified, and subject to the predeclared precision/sample-size plan.

## Required reviewer decision

The reviewer must explicitly accept or reject: (1) Docker Desktop as the Windows execution boundary; (2) direct calibration when upstream scan evidence is missing; (3) deterministic oracle ground truth with blinded audit sampling; (4) pilot versus confirmatory status; (5) resource/network/mount limits; and (6) the evidence custody and exclusion rules. The decision must identify the reviewer, date, image digest, approved case IDs, output location, exceptions, and signature or attributable record hash.
