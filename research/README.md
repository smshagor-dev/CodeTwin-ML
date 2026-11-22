# CodeTwin-ML original research article workspace

Branch: research/original-research-article
Status: instrumentation and protocol in progress. NO measured research conclusions yet.

CodeTwin-ML v1.0.0 is the experimental platform, not the original research contribution on its own. The proposed research question is whether evidence-dependency checks, freshness-bound authorization and independent exploit/functional oracles can reduce unsafe, falsely verified repairs relative to an unchanged baseline.

## Phase 2: Evidence-dependent verification prototype

The offline experimental decision engine is now implemented in `research/tools/assurance.py` with 26 strictly synthetic mutation/fail-closed unit tests in `research/tests/test_assurance.py`.

The engine checks separately anchored approval records, exact source/patch binding, changed-file scope, authorization freshness, two independent-oracle result fields, revision/ordering, and final-state observations. Outputs are `verified`, `rejected`, or `inconclusive`. It does not execute CodeTwin patches or authenticate trusted external signers, and it does **not** prove that a vulnerability is fixed. See [assurance contract](protocol/assurance-contract.md) for strict JSON schemas, CLI commands, trust assumptions and planned integration.

**Research unit tests (after Phase 2):** 41/41 passed in a standalone local test workspace. GitHub-hosted CI is still blocked by runner issue #47. No real vulnerable-project benchmark or independently executed repair oracle is claimed. The naive `tests_only` reference in this prototype is NOT the actual untouched CodeTwin v1.0.0 baseline.

The pinned paired evaluator now requires observation case IDs, policy names and verdict labels to match the corresponding immutable policy receipt, preventing an observation table from silently contradicting the original receipt.

## Phase 3: independent, offline oracle execution

The standalone experimental runner \`research/tools/oracle_runner.py\` now supports a **digest-pinned oracle image**, two separately defined exploit/functional oracle commands, offline Docker restrictions, immutable source-tree snapshots, bounded test execution, and per-oracle receipts/log digests. Read [the execution protocol](protocol/oracle-execution.md) before using it.

Run its local synthetic unit checks using the existing research test command, then only in a disposable host VM with a separately audited container image:

~~~bash
python -m unittest discover -s research/tests -v
python research/tools/oracle_runner.py --spec /path/to/approved-spec.json --output-dir research/outputs/oracles
~~~

The runner returns \`verification.json\` and \`execution.json\`; these are not self-authenticating trust anchors. **Zero actual Docker oracles, production CodeTwin repair integrations, or real vulnerability datasets have been executed in this milestone.** The newly added runner-specific test suite passed 25/25 tests locally without Docker, but GitHub Actions still cannot allocate runners (issue #47). A reviewed and pinned oracle image and independent ground truth remain prerequisites to publishable original-research evidence.

## Phase 4: read-only actual CodeTwin v1.0.0 baseline

The experimental evidence package now includes \`research/tools/export_baseline.py\`, a read-only SQLite exporter mapped to the real \`VerifiedRepairService\` persisted tables in \`crates/codetwin-core/src/repair_workflow.rs\`. It captures the unchanged v1.0.0 file-hash/finding-state verdict, validates run/item consistency, and pseudonymizes case, project, run, and path identifiers using a separately held HMAC key.

This allows future **paired** studies to distinguish what CodeTwin's existing verification claims from independently established exploit/regression correctness. Internal \`verified\` is **not** evidence that a vulnerability was fixed. See [the controlled baseline protocol](protocol/baseline-export.md) for authorized offline SQLite backup, CLI syntax, privacy limitations and study pairing.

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

    python research/tools/evaluate.py --manifest /path/to/study/manifest.json --output research/outputs/evaluation.json
    python -m unittest discover -s research/tests -v

Required manifest.json schema:

~~~json
{
  "schema_version": 1,
  "study_id": "pilot-001",
  "source_commit": "e1af74c3b7c41b50e9873024e463c2658eb229d9",
  "dataset_id": "approved-private-lab-v1",
  "repetitions": 3,
  "policies": ["test-only", "codetwin-v1"],
  "ground_truth": {"path": "truth.json", "sha256": "<SHA256>"},
  "observations": {"path": "observations.json", "sha256": "<SHA256>"}
}
~~~

truth.json must be a nonempty array of objects with:
- case_id, project_id and condition: sanitized string identifiers;
- ground_truth: "safe" or "unsafe";
- oracle: {"path":"oracles/case1.json","sha256":"<SHA256>"} pointing to INDEPENDENT test evidence.

observations.json must contain exactly one record per case x policy x repetition with:
- case_id, policy, repetition (0-based);
- verdict: "verified", "rejected" or "inconclusive";
- elapsed_ms (nonnegative number);
- receipt: {"path":"receipts/case1-policy-0.json","sha256":"<SHA256>"} pointing to saved policy output.

The evaluator rejects duplicates, missing pairs, path escapes and SHA mismatches. It reports false-verified on oracle-unsafe cases, false-rejected on safe cases, and abstentions separately. The output contains descriptive aggregates only, NOT inferential statistics. A SHA proves input identity, not oracle truth, independence or scientific novelty.

Generated raw files, confidential oracles, proprietary code and all potentially sensitive production receipts must not be published without review. By default, research/outputs and research/evidence/raw and research/evidence/private are ignored. Share only sanitized, properly licensed artifacts.

## Remaining research work

1. Complete an accurate, cited prior-art comparison and formalize novelty constraints.
2. Select authorized datasets/projects and validate the independent exploit and regression oracles.
3. Run baseline and repeatable experiments on the *same* candidate patches.
4. Implement the proposed new evidence-dependency decision policy, without changing the frozen baseline.
5. Run adversarial mutations, ablations, paired baseline comparisons and project-cluster statistical analysis.
6. Release permitted experiment artifacts and write the original research article from measured findings (including negative results).

No independent dataset experiments, MRRA implementation, statistical confidence intervals or validated publication-quality results are claimed in this milestone. See protocol/study-plan.md for the experimental plan.
