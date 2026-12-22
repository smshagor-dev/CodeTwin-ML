# RQ1–RQ4 Evidence Matrix

Generated from the registered study plan and the current repository evidence. This is an evidence inventory, not a claim of confirmatory completion.

## Registered research questions

| RQ | Question | Required outcome | Current status |
|---|---|---|---|
| RQ1 | Compared with unchanged CodeTwin-ML v1.0.0 and test-only validation, does the evidence-dependency procedure reduce false VERIFIED claims on genuinely unsafe patches? | False-VERIFIED rate and safe acceptance from matched P0/P4 cases with independent adjudication | BLOCKED |
| RQ2 | Does it reject stale approval, altered patch bytes, replay, unauthorized scope drift, and missing/corrupted evidence without unreasonably rejecting legitimate patches? | Controlled perturbation outcomes, including false rejection and inconclusive rates | BLOCKED |
| RQ3 | Which individual control—source freshness, approval binding, independent oracles, or receipt provenance—accounts for any improvement? | Registered control-by-control ablation results | BLOCKED |
| RQ4 | Is the effect stable across independently selected projects and CWE classes, and what is the cost in latency, resources, coverage, and INCONCLUSIVE decisions? | Project/CWE-stratified results with clustered uncertainty and resource measurements | BLOCKED |

## Verified evidence currently available

- Research manifest: `research/reproducibility/experiment_manifest.json`.
- Completion record: `research/results/rq_completion.json`.
- Registered definitions and outcome rules: `research/protocol/study-plan.md`.
- Reanalysis and explicit missing-evidence record: `research/protocol/rq-evidence-reanalysis-2026-12-17.json`.
- Vul4Py acquisition: 98 prepared cases and 2 documented checkout exclusions at upstream commit `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`.
- Runner image and benign smoke test are recorded in the manifest; these are infrastructure evidence only.
- Engineering validation: 267 Python tests passed with 0 failures and 0 errors, 7 documented skips; sequential Rust workspace validation passed; frontend, Go, and optional Windows validation are recorded in the manifest.
- Local model provenance: Ollama `qwen2.5-coder:7b`, digest `dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364`.
- Targeted repair safety tests: 21 passed, 0 failed. These are software-validation tests, not benchmark ground truth.

## Missing evidence (not substituted by unit or smoke tests)

| Requirement | Evidence path today | State |
|---|---|---|
| Independent oracle approval and held-out custody | `research/lab/oracle-review-package.md` | Review package exists; approval absent |
| Authorized isolated Vul4Py execution receipts | `research/reproducibility/vul4py_acquisition_2026-12-19.json` | No confirmatory case execution |
| Genuine unchanged P0 baseline records | `research/protocol/baseline-export.md` | No exported baseline database/receipts |
| Exact-byte matched policy runs | `research/protocol/byte-pairing.md` | No valid matched runs |
| Held-out independent adjudication | `research/tools/adjudication.py` | No independent adjudication records |
| Sample-size/precision justification | `research/protocol/study-plan.md` | Inputs depend on approved eligible population |
| RQ-specific statistics, figures, and tables | `research/results/rq_completion.json` | No defensible quantitative results |

## Completion decision

No RQ has a valid sample, raw confirmatory receipts, independent adjudication, or statistical result. Therefore no RQ answer is reported and `PAPER_READY` must not be emitted. Current overall status: `RESEARCH_EVIDENCE_BLOCKED_EXTERNAL_APPROVAL` (with experimental validation also pending after approval).

## Exact external actions required to resume

1. An independent reviewer must approve the oracle definitions, image/source provenance, case manifest, and custody procedure in a signed or otherwise attributable record.
2. The research author must authorize the amended isolated execution boundary and provide the approved lab owner/approval reference.
3. Execute the registered pilot, freeze the eligible population and sample-size/precision justification before confirmatory runs.
4. Execute genuine P0 and matched P1–P4 runs, preserving raw stdout/stderr, patches, hashes, receipts, exit codes, and resource logs.
5. Obtain held-out independent adjudication, then run the registered analysis scripts and retain failures/exclusions.
