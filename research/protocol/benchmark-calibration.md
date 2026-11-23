# Phase 6: Real-benchmark oracle calibration protocol

Status: runnable offline research tooling committed; **no real Vul4Py or Vul4J cases executed yet**. Never interpret synthetic tests as published research findings.

## Offline lab readiness before any case execution

Run the [read-only pilot runtime doctor](pilot-runtime.md) on an authorized, isolated lab machine. It checks exact local Git HEAD pin, clean checkout, Docker availability, local digest-pinned oracle image and disk space before experiments. It never launches a container, downloads tools or validates a real exploit. Full CI and actual benchmarks are still pending.

## Upstream case selection comes before calibration

Use the [offline Vul4Py candidate-admission tool](vul4py-admission.md) to freeze a project-diverse, reproducible pilot inventory and document all exclusions from the upstream CSV and scan report before selecting policy outcomes. A scan `OK` is **not** an independent calibrated exploit oracle; the stricter admission tool requires four JUnit-derived verdict sources, internally consistent exit codes/counts and four raw JUnit XML digests, but still reports only candidates. Raw XML provenance and oracle correctness must be independently audited. Do not attribute benchmark execution to this preflight.

## Candidate benchmarks

Primary: **Vul4Py**, paper https://arxiv.org/abs/2608.00692 and implementation https://github.com/tabudz/vul4py . Its paired oracles require the exploit reproducer to fail on the vulnerable revision and pass on the fixed revision, while functional tests pass on both. Pin the exact benchmark Git revision and source-project revisions. Run the upstream case scan before selecting study cases:

    python3 scripts/vul4py.py --workspace-root workspaces scan --jobs 1

Secondary: **Vul4J**, https://github.com/tuhh-softsec/vul4j . Upstream differentiates PoV-based cases from SpotBugs-only cases; do not treat SpotBugs findings as independently executed proof-of-exploit. Source code and dataset use separate licenses (GPL-3.0 and CC-BY-4.0, respectively). Independently audit licenses and reproduction status.

Neither upstream project has been fetched or executed by this milestone. No fixed case or pass rate is claimed.

## Calibration design

Two independent, frozen and disposable source-tree copies are required for each case: vulnerable and fixed. The same independently reviewed and digest-pinned OCI image, commands and timeout budget MUST be used on both. The reviewed OCI image must provide two executables with the following exit-code contract:

| Revision | exploit oracle | functional oracle |
| --- | --- | --- |
| vulnerable | exit 1 (exploit reproduced) | exit 0 (functionality preserved) |
| fixed | exit 0 (exploit blocked) | exit 0 (functionality preserved) |

Other exit codes, missing tools, changed source contents or timeouts are unavailable, NOT observed security failures. Execute untrusted benchmark code only inside a **disposable host VM**, with offline Docker configured in addition to the read-only, network-disabled container limits enforced by the existing runner.

Each source copy must have its independently checked source-tree digest computed with:

    python -c "from pathlib import Path; from research.tools.oracle_runner import tree_sha256; print(tree_sha256(Path('/absolute/approved/copy').resolve()))"

Create two separate JSON specs from the existing schema documented in research/protocol/oracle-execution.md. Both specs require:

- schema_version: integer 1;
- case_id: same on both revisions;
- workspace: distinct absolute directory for each immutable source copy;
- expected_tree_sha256: independently reviewed, different hash for each revision;
- oracle_image: same genuine OCI repository digest for both, not a mutable tag or locally fabricated digest;
- commands: same exploit and functional executable argument vectors for both, with executables under /oracle/;
- timeout_seconds: same bounded integer budget for both (1–1800).

Run from the root of the research branch (with a separately audited offline OCI image already loaded into Docker):

    python -m unittest discover -s research/tests -v

    python -m research.tools.run_calibration --vulnerable-spec /private/pilot/vulnerable-spec.json --fixed-spec /private/pilot/fixed-spec.json --output-dir research/outputs/oracle-calibrations --benchmark-id vul4py --benchmark-revision EXACT_40_HEX_GIT_SHA

Output: unique run directory with per-revision execution.json, verification.json, exploit.log and functional.log; a calibration-input.json with SHA-256 pins of each raw file; and calibration-result.json showing the four required conditions.

The companion verifier can revalidate an existing calibration manifest without running Docker:

    python -m research.tools.calibrate_oracles --manifest /private/run/calibration-input.json --output /private/run/second-audit.json

Both commands fail closed on tampered logs, changed image/commands/timeout, wrong revision, incorrect exit-code semantics or missing files. If vulnerable exploit fails to reproduce, fixed exploit still reproduces, or functional tests fail, the case is NOT calibrated.

## Trust and publication requirements

A locally generated SHA-256 manifest is **self-pinned**: checksums detect later changes but do not prove independence, authenticity of the OCI image, correct exploitation, or source provenance. An external trusted reviewer must separately anchor manifest hashes and audit the executable oracle code, provenance, actual source tree and original patch bytes. Keep raw exploit results, credentials and proprietary patches out of Git. The research/outputs directory is ignored.

Calibration is a **necessary pilot eligibility gate**, not a CodeTwin-ML evaluation. Once calibrated, freeze an identical patch candidate and use it for the actual unchanged CodeTwin-ML v1.0.0 baseline and experimental evidence-gated policy. The baseline requires a genuine offline SQLite receipt from research/tools/export_baseline.py. Rejected, inconclusive and unavailable outcomes must all be retained. Do not claim research superiority until independent matched experiments and project-aware statistics are available.

Environment: this development runtime does not have Docker; **no real benchmark execution took place here**. Local synthetic unit/integration tests for this phase passed 23/23. GitHub Actions runner issue #47 remains open.
