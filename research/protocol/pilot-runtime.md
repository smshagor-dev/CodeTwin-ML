# Original article pilot — offline execution-readiness gate

**Status (2026-11-23):** preflight implementation and twelve synthetic tests
completed locally; full repository test suite and hosted CI are unverified.
No real benchmark case, exploit, functional oracle or independent lab run has
been completed in this phase.

## What this solves

The real Vul4Py experiment cannot begin safely merely because a source
catalog exists or synthetic evaluation fixtures pass. Before any execution of
untrusted vulnerability examples, the lab must have a pinned, clean benchmark
checkout, an isolated offline Docker daemon with independently reviewed
sha256-pinned oracle image, a local Vul4Py scan report and sufficient space
for isolated snapshots and raw evidence.

The executable \`research/tools/pilot_doctor.py\` is read-only: it does not
clone/download images, run security tests, access production CodeTwin
databases, launch Docker containers, or edit the benchmark workspace.

## Usage

On a **disposable, operator-controlled lab machine**, from a checkout of this
research branch:

~~~bash
python -m unittest discover -s research/tests -v

python -m research.tools.pilot_doctor \
  --benchmark-checkout /lab/pinned-vul4py \
  --workspace-root /lab/vul4py-workspaces \
  --benchmark-revision FULL_40_HEX_VUL4PY_COMMIT \
  --oracle-image registry.example/audited-oracles@sha256:FULL_64_HEX_MANIFEST_DIGEST \
  --min-free-gib 8 \
  --output /private/research-audit/vul4py-doctor-001.json
~~~

All paths, image digests and commit revisions are **placeholders** until the
operator supplies independently pinned, authorized assets. Do not copy the
placeholders into an experiment and treat them as evidence.

It checks:

- Python version 3.11+ and a local Git CLI.
- The benchmark root is a Git checkout, with exact HEAD equal to the requested
  full revision and no changed or untracked files (read-only Git inspection).
- A local scan_report.tsv exists (not that its content has been validated).
- Docker CLI and responsive daemon.
- A matching OCI digest reference already exists locally
  (\`docker image inspect\`, never \`docker pull\`).
- At least the requested amount of available disk space.
- The receipt output is outside both the benchmark checkout and mutable
  Vul4Py workspace, and an existing receipt cannot be overwritten.

Return codes: **0** = all tooling checks passed, **1** = at least one
diagnosed blocker, **2** = malformed inputs or an unsafe attempt to overwrite.
The JSON receipt has a \`checks\` array, explicit \`blockers\`, reproducible
operator-provided source/image pins and limitations. It intentionally does
**not** persist sensitive absolute paths, Docker output, registry tokens,
environment variables or raw test data.

Passing this doctor is not experimental validity. Git HEAD matching a pinned
string does not authenticate that the string came from a trusted upstream
source; Docker local image presence does not verify a reviewed oracle image;
a scan file existing does not mean cases passed. Independently obtain and
audit project licenses, source/patch provenance, full raw JUnit evidence, OCI
manifest custody, case-level controls and the offline executor threat model.

## Recommended follow-on gate sequence

1. Run the doctor, archive its private receipt and independently witness
   the input pins; stop on any blockers.
2. Freeze the [Vul4Py candidate inventory](vul4py-admission.md) *before*
   looking at policy outcomes. Record all exclusions and project coverage.
3. Independently review and calibrate the vulnerable/fixed exploit and
   functional commands using the [oracle protocol](benchmark-calibration.md).
4. Require [exact-byte patch pairing](byte-pairing.md) for the unchanged
   CodeTwin v1.0.0 baseline and proposed evidence-gated policy.
5. Complete held-out adjudication, paired performance/abstention/cost
   endpoints, ablations and project-cluster uncertainty before writing the
   original research article's Results.

### Verified local environment limitation (2026-11-23)

The temporary development environment in this conversation has Python 3.13
and Git but **no Docker binary** and **no complete CodeTwin repository checkout**.
The available standalone admission and doctor tests passed locally
(44 tests), plus 10 isolated evidence-reader assertions. This is a narrowly
scoped unit-test result: do NOT report it as full CodeTwin research-suite CI
or as a completed Vul4Py pilot.

GitHub Actions issue #47 remains an independent hosted-runner allocation
blocker. Draft PR #420 remains open and must not merge before complete
validation.
