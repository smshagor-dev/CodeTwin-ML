# CodeTwin-ML original research article workspace

Branch: research/original-research-article
Status: instrumentation and protocol in progress. NO measured research conclusions yet.

CodeTwin-ML v1.0.0 is the experimental platform, not the original research contribution on its own. The proposed research question is whether evidence-dependency checks, freshness-bound authorization and independent exploit/functional oracles can reduce unsafe, falsely verified repairs relative to an unchanged baseline.

## Vul4Py pilot admission (2026-11-23)

Added a deterministic, **offline** [Vul4Py pilot preflight](protocol/vul4py-admission.md) in `research/tools/admit_vul4py.py`. It verifies the pinned upstream catalog, `scan_report.tsv` and per-case revision metadata; records every excluded case; refuses non-OK and ambiguous rc-based scans for the initial pilot; and deterministically prioritizes independent projects before repeated cases. Its output is explicitly a **candidate inventory only**, not independently audited exploit evidence. The admission tool now checks each JUnit summary against the original bounded raw JUnit XML, requires exploit failures to correspond to declared new tests, records four XML digests and explicitly reports a pilot shortfall. **32/32 admission tests passed locally** after hardening against import/setup errors masquerading as exploit reproduction and false test-filename substring matches. Another 12/12 offline pilot-doctor tests passed locally; the standalone subset totals **44/44**, plus 10 isolated evidence-reader assertions. The full repository CI suite remains unverified.

The independent upstream runner must be executed on an authorized isolated machine, with exact commit pins, license checks, approved OCI image and independent oracle audit before any case can become an original-research measurement. No real vulnerability benchmark was run in this step.

## Exact-byte study pairing (2026-11-23)

The offline research tools now include [a strict, read-only byte-identity verifier](protocol/byte-pairing.md) that binds the unchanged CodeTwin baseline to the same frozen before/after project snapshots and exact full-file replacement bytes consumed by the experimental policy. It verifies the baseline receipt against the original offline SQLite repair tables, detects changed or missing files, checks the approved source/patch digests, and records a pseudonymous pairing receipt for independent review.

A paired study config now **requires one pinned pairing receipt per case and repetition**; the assembler generates schema-v2 study manifests. The evaluator rechecks the pairing references and source/patch consistency before reporting study metrics. The inferential paired-statistics tool refuses unpaired legacy manifests. This prevents accidental analysis of same-name but different-patch repairs. It **does not** authenticate the DB/snapshot custodian, execute exploit or functional oracles, establish an independent witness, or prove patch correctness. Full-file replacements only; unrelated, added or deleted files fail closed.

The implementation includes additional **synthetic** mutation and evidence-integrity tests; these are committed but have NOT yet been executed in a full local or GitHub CI run. No real benchmark, external oracle, independent review or publication-ready result is claimed. Run instructions and strict trust assumptions: [exact-byte pairing protocol](protocol/byte-pairing.md).

## Current study-metrics improvement (2026-11-23)

`research/tools/analyze_paired.py` now reports three separately oriented paired
rate differences with **project-clustered percentile bootstrap intervals**:
(1) baseline-minus-candidate false VERIFIED rate on adjudicated UNSAFE repairs;
(2) candidate-minus-baseline acceptance rate on adjudicated SAFE repairs;
and (3) candidate-minus-baseline INCONCLUSIVE rate across all repairs.

This prevents a verifier that simply rejects or abstains on every patch from
being presented as clearly better on the primary error count alone. For any
endpoint, its interval is unavailable when fewer than two independent projects
contribute eligible observations. No SAFE cases means SAFE-acceptance change
is unavailable, not zero. Five additional **synthetic** regression tests cover
these trade-offs, their directions, and cluster eligibility. See
[paired statistical estimands](protocol/paired-evaluation.md).

**Validation status:** the committed tests still need a complete local or hosted
run. GitHub-hosted CI remains affected by runner allocation issue #47.
These code and documentation changes do **not** supply new independent
exploit-oracle runs, production measurements, dataset evidence, paper effect
sizes, p-values, or publication-ready findings.

## Phase 6: paired vulnerable/fixed oracle calibration

The calibration pipeline now includes:

- research/tools/run_calibration.py to run the SAME pinned exploit/functional oracle image, executable arguments and resource budget against independently frozen vulnerable and fixed source trees;
- research/tools/calibrate_oracles.py to validate every SHA-pinned raw execution/verification receipt and log, ensure source revisions are different and require exploit reproduction to fail before the fix but pass after it, with functional tests passing on both;
- 23 locally executed synthetic unit/integration tests for manifest integrity, oracle result semantics, image drift, budget drift, execution mismatch and output tampering.

[Phase 6: benchmark onboarding and local execution commands](protocol/benchmark-calibration.md). The initial candidate is Vul4Py, subject to license review and executable case audit; Vul4J is another candidate with PoV/SpotBugs eligibility distinctions.

**No actual vulnerable third-party benchmark, OCI image or real independent exploit oracle was executed in this milestone**: the current tool runtime has no Docker executable. The local calibration passes are synthetic harness tests, not real-world vulnerability evidence. GitHub Actions job allocation remains blocked by issue #47. Before original research article result claims, execute licensed audited cases on isolated hardware, externally anchor raw evidence, then run the unchanged CodeTwin v1 baseline against the exact same patch candidates and collect real paired statistics.

## Phase 5: paired evidence assembly and statistical analysis

A new strictly evidence-backed study pipeline is implemented:

- `research/tools/adjudication.py` derives binary ground truth from separately reviewed exploit, regression, authorization and final-source outcomes, refusing indeterminate-only labels.
- `research/tools/assemble_study.py` checks complete case × policy × repetition pairing, binds the original CodeTwin baseline verdict to its persisted verification history, recomputes the evidence-gated verdict from pinned records/anchors, rejects tampered references, and creates immutable audit manifests.
- `research/tools/evaluate.py` now **requires held-out adjudication records** rather than accepting arbitrary JSON under each case's oracle path. Older unstructured oracle fixtures are deliberately incompatible.
- `research/tools/analyze_paired.py` reports the paired difference in false-verified errors, project-cluster percentile bootstrap intervals (where eligible), safe acceptance and abstentions.

See [Phase 5 study format and commands](protocol/paired-evaluation.md). The test suite contains additional synthetic regression tests; **no new GitHub CI or real dataset run is claimed**. Baseline and experimental policies have not yet been executed on the same independently audited real repair cases.

## Phase 2: Evidence-dependent verification prototype

The offline experimental decision engine is now implemented in `research/tools/assurance.py` with 26 strictly synthetic mutation/fail-closed unit tests in `research/tests/test_assurance.py`.

The engine checks separately anchored approval records, exact source/patch binding, changed-file scope, authorization freshness, two independent-oracle result fields, revision/ordering, and final-state observations. Outputs are `verified`, `rejected`, or `inconclusive`. It does not execute CodeTwin patches or authenticate trusted external signers, and it does **not** prove that a vulnerability is fixed. See [assurance contract](protocol/assurance-contract.md) for strict JSON schemas, CLI commands, trust assumptions and planned integration.

**Research unit tests (after Phase 2):** 41/41 passed in a standalone local test workspace. GitHub-hosted CI is still blocked by runner issue #47. No real vulnerable-project benchmark or independently executed repair oracle is claimed. The naive `tests_only` reference in this prototype is NOT the actual untouched CodeTwin v1.0.0 baseline.

The pinned paired evaluator now requires observation case IDs, policy names and verdict labels to match the corresponding immutable policy receipt, preventing an observation table from silently contradicting the original receipt.

## Phase 3: independent, offline oracle execution

The standalone experimental runner `research/tools/oracle_runner.py` now supports a **digest-pinned oracle image**, two separately defined exploit/functional oracle commands, offline Docker restrictions, immutable source-tree snapshots, bounded test execution, and per-oracle receipts/log digests. Read [the execution protocol](protocol/oracle-execution.md) before using it.

Run its local synthetic unit checks using the existing research test command, then only in a disposable host VM with a separately audited container image:

~~~bash
python -m unittest discover -s research/tests -v
python research/tools/oracle_runner.py --spec /path/to/approved-spec.json --output-dir research/outputs/oracles
~~~

The runner returns `verification.json` and `execution.json`; these are not self-authenticating trust anchors. **Zero actual Docker oracles, production CodeTwin repair integrations, or real vulnerability datasets have been executed in this milestone.** The newly added runner-specific test suite passed 25/25 tests locally without Docker, but GitHub Actions still cannot allocate runners (issue #47). A reviewed and pinned oracle image and independent ground truth remain prerequisites to publishable original-research evidence.

## Phase 4: read-only actual CodeTwin v1.0.0 baseline

The experimental evidence package now includes `research/tools/export_baseline.py`, a read-only SQLite exporter mapped to the real `VerifiedRepairService` persisted tables in `crates/codetwin-core/src/repair_workflow.rs`. It captures the unchanged v1.0.0 file-hash/finding-state verdict, validates run/item consistency, and pseudonymizes case, project, run, and path identifiers using a separately held HMAC key.

This allows future **paired** studies to distinguish what CodeTwin's existing verification claims from independently established exploit/regression correctness. Internal `verified` is **not** evidence that a vulnerability was fixed. See [the controlled baseline protocol](protocol/baseline-export.md) for authorized offline SQLite backup, CLI syntax, privacy limitations and study pairing.

In the current local workspace, the exporter passed **22/22** SQLite fixture tests (and 47/47 available oracle-runner + exporter tests in total). No production database, real vulnerable-project experiment, full repository CI or external Docker oracle was executed as part of this step. The project's hosted CI runner issue remains open.

## Baseline provenance

- Freeze an exact 40-character source commit. The research branch started from e1af74c3b7c41b50e9873024e463c2658eb229d9; this does not prove any local production binary uses that commit.
- The Tauri/desktop/Cargo workspace version is 1.0.0; root package.json / package-lock.json have reported 0.1.0. Record actual binary and toolchain versions before comparing systems.
- Keep production data and installations untouched; benchmark only isolated local copies and authorized test environments.
- GitHub Actions issue #47 currently records job allocation failures before test execution. Local tests must never be described as successful GitHub CI.

## Collect existing CodeTwin benchmark evidence

Run from a clean local checkout of THIS branch, with Rust and its dependencies installed:

    python research/tools/collect_loopback.py --output-dir research/outputs/loopback --repetitions 3

The script executes the existing Rust security_readiness_benchmark using seven strictly localhost synthetic access-policy controls. Each unique output directory records report JSON (if available), stdout/stderr, SHA-256 digests, Git commit, command, platform and explicit failure status. These are regression controls, NOT real-world vulnerability accuracy or completed original-research experiments.

## Compare independently adjudicated repair attempts

The evaluator now requires structured held-out adjudication, an independently pinned supporting evidence record, and policy receipts. Use the new assembler and statistics tools rather than hand-editing claims or manually assigning unsafe/safe labels:

~~~bash
python -m unittest discover -s research/tests -v
python -m research.tools.assemble_study --config /private/pilot-001/pair-config.json
python -m research.tools.analyze_paired --manifest /private/pilot-001/pilot-001-manifest.json --output /private/pilot-001/paired-analysis.json
~~~

See [the strict pairing and evidence protocol](protocol/paired-evaluation.md) for a complete input example, statistics interpretation, privacy and trust caveats.

Generated raw files, confidential oracles, proprietary code and sensitive production receipts must not be published without explicit review. research/outputs, research/evidence/raw and research/evidence/private remain ignored by Git. A pinned SHA protects bytes against unnoticed changes, but does not prove independence, correct oracle behavior or scientific novelty.

## Remaining research work

1. Complete an accurate, cited prior-art comparison and formalize novelty constraints.
2. Select authorized datasets/projects and validate the independent exploit and regression oracles.
3. Run baseline and repeatable experiments on the *same* candidate patches.
4. Implement the proposed new evidence-dependency decision policy, without changing the frozen baseline.
5. Run adversarial mutations, ablations, paired baseline comparisons and project-cluster statistical analysis.
6. Release permitted experiment artifacts and write the original research article from measured findings (including negative results).

No real licensed vulnerability dataset experiments, independently audited same-patch comparisons, publication-grade statistical conclusions or validated paper-ready outcomes are claimed in this milestone. The evidence-gated engine exists only as a research prototype. See protocol/study-plan.md for the experimental plan.
