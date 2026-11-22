# CodeTwin-ML original research article workspace

Branch: research/original-research-article
Status: instrumentation and protocol in progress. NO measured research conclusions yet.

CodeTwin-ML v1.0.0 is the experimental platform, not the original research contribution on its own. The proposed research question is whether evidence-dependency checks, freshness-bound authorization and independent exploit/functional oracles can reduce unsafe, falsely verified repairs relative to an unchanged baseline.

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
