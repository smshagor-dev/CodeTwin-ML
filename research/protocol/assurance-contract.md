# Evidence-dependent repair decision contract (experimental, v0.1)

Status: executable research prototype, **not** a shipped CodeTwin-ML v1.0.0 security control. Source: `research/tools/assurance.py`. This document specifies the observable semantics and security assumptions before the first real dataset experiment.

## Separation of authorities and limitations

The decision engine never executes or fixes code. It consumes separately created approval, application, verification, final-observation and trust-anchor records.

**Do not fabricate trust:** an SHA-256 over a JSON object detects changes only when the expected digest was acquired through an independently trusted channel. Self-reported `executor_id`, timestamps and hashes are not by themselves independently verified identity, time, source tree integrity, exploitability or correctness. No cryptographic signatures are verified here; separately pinned trusted signatures and hardware-backed key custody, when applicable, need dedicated future adapters. Successful lab tests cannot be characterized as vulnerability repair outcomes.

To establish true security ground truth: run independent exploit and functional oracles on a disposable patched revision; pin exact executable/test versions, workspace tree digest, patch bytes and source revision; capture the unedited raw outputs and an external approval/evidence witness. At manuscript time, include an assessor/adjudicator distinct from the software's own decisions.

## Required record

A strict JSON object with exactly these top-level fields:

- `schema_version` (integer 1); `case_id` (sanitized identifier).
- `approval`: exact `source_sha256`, `patch_sha256`, `allowed_paths` (explicit canonical repository paths), `issued_at`, `expires_at` (Unix seconds).
- `application`: `source_before_sha256`, `patch_sha256`, `source_after_sha256`, `changed_paths`, `applied_at`.
- `verification`: `source_after_sha256`, `exploit`, `functional`. Each oracle is null if unavailable, otherwise an object with `source_after_sha256`, `result` (passed / failed / unavailable), `finished_at`, `executor_id`. A `passed` exploit oracle must mean the vulnerability's independent reproducer was blocked by the patch, not that an exploit succeeded.
- `final_observation`: null if absent, otherwise `source_after_sha256` and `observed_at`.

The source hashes in this v0.1 prototype are opaque 64-character lowercase SHA-256 labels. A future independent repository snapshot adapter must compute/verify them from actual bytes; the prototype currently checks relationships between supplied labels, not filesystem truth.

Independent anchors JSON has exactly `case_id`, `approval_sha256`, `oracle_sha256`, `witness_sha256`. Each digest is computed as SHA-256 of `json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)`. These digests must be obtained and stored *outside* the record-authoring trust domain. A missing anchor prevents a `verified` output.

## Decisions

- **verified**: enabled gates passed, all three external anchors present and consistent, both required independent oracles passed, exact approved patch/source bound, changed paths within approved scope, authorization fresh, oracle revision/time matching applied revision, final witness matching after oracle completion.
- **rejected**: an observed violation, failed oracle, mismatched digest, changed source, stale approval, unauthorized path, wrong oracle revision or final witness drift.
- **inconclusive**: required evidence, external anchors or independent oracles unavailable without a demonstrated violation; never silently count as successful remediation.

`tests_only` is a **naive counterfactual reference**, not the actual unchanged CodeTwin-ML v1.0.0. It trusts oracle-result fields only. Label the true CodeTwin baseline separately after production adapters are built. `--disable` controls are ablation instrumentation for research; never expose them as a production bypass.

## Local commands

From repo root:

```bash
python -m unittest discover -s research/tests -v
python research/tools/assurance.py --record path/to/record.json --anchors path/to/external-anchors.json --policy evidence_gated --output research/outputs/decision.json
python research/tools/assurance.py --record path/to/record.json --policy tests_only --output research/outputs/counterfactual.json
```

Output files cannot overwrite existing results. All local outputs are ignored by `research/.gitignore`. The analysis uses separate exact pinned receipts; `research/tools/evaluate.py` now refuses observations whose case/policy/verdict disagree with their pinned receipts. Independent adjudication is still required: hash consistency does not prove oracle correctness.

## Validity and next milestones

1. Build an independent source snapshot and oracle-execution adapter with bounded resource use, explicit authorization and real post-patch exploit + regression tests.
2. Integrate a read-only exporter for CodeTwin v1.0.0's actual repair receipts, rather than using a strawman `tests_only` reference.
3. Pre-register controlled mutations and create a matched, licensed project pilot with independent adjudicated ground truth.
4. Run P0 (unchanged CodeTwin), P1 (test only), P2 (dual oracles), P3 (hash approval + dual oracles), P4 (research gates) on *identical* candidate repairs, including any rejected, unavailable or timeout cases.
5. Measure per-project false verified rate, safe acceptance, abstention, latency and ablation contributions; use a project-aware statistical design. This stage has **zero** externally validated real project results.
