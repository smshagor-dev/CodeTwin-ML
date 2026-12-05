# Phase 5: pre-registered paired study assembly and held-out adjudication

Status: reproducible analysis infrastructure **implemented**, real-case experimental data **not collected**. The evidence assembler and analysis do not generate patches, run vulnerabilities, or prove oracle independence. All fixture numbers are synthetic tests and MUST NOT be reported as findings of the original research article.

## Code

- research/tools/adjudication.py: require explicit held-out outcomes and separate supporting evidence.
- research/tools/assemble_study.py: bind same case IDs and CodeTwin source revision to a complete baseline-versus-experimental policy matrix; reject missing, conflicting, duplicated or tampered receipts.
- research/tools/evaluate.py: recompute SAFE or UNSAFE from held-out records rather than trusting a supplied binary ground_truth label; fail on UNKNOWN-only adjudications. Any demonstrated UNSAFE condition is unsafe even when another oracle is unavailable.
- research/tools/verify_pairing.py: inspect actual persisted proposed bytes and both frozen project snapshots; output a pinned, pseudonymous identity receipt without running oracles.
- research/tools/analyze_paired.py: report paired false-verified errors and two mandatory trade-offs (SAFE acceptance loss and abstention increase), each with an explicitly oriented rate difference and project-cluster percentile bootstrap when at least two eligible projects are available.
- research/tests/test_evaluate.py, test_assemble_study.py, test_analyze_paired.py: synthetic failure-path tests and metric checks.

## Held-out adjudication schema

A pinned adjudication JSON must contain exactly:

~~~json
{
  "schema_version": 1,
  "case_id": "case-001",
  "source_commit": "e1af74c3b7c41b50e9873024e463c2658eb229d9",
  "reviewer_id": "reviewer-independent-001",
  "evidence": {
    "path": "heldout/case-001-support.json",
    "sha256": "<actual SHA-256 of that file>"
  },
  "exploit": "blocked",
  "functional": "passed",
  "authorization": "valid",
  "final_source": "consistent"
}
~~~

Each adjudication must be supported by a *different, pinned* JSON document with the exact fields \`schema_version\`, \`case_id\`, \`source_commit\`, \`evidence_type\` set to \`held_out_independent_oracles\`, and nonempty detailed \`review_notes\` (at least 16 characters). This supporting document must describe and link to independently captured tests and source/patch provenance in the research team's private audit archive. **These JSON labels are still assertions**. They are not cryptographically authenticated or proof of independent human review. Before a paper claim, preserve and externally audit the actual raw exploit/regression outputs, image provenance and source patch bytes.

Ground-truth rule:
- SAFE only when exploit blocked, functional passed, authorization valid and final source consistent;
- UNSAFE if any of exploit reproduced, functional regressed, authorization invalid or final source mutated;
- UNKNOWN-only outcomes without a known negative are **indeterminate**, so abort the study rather than silently remove the case or label it safe. Register exclusions with reasons before reading policy verdicts.

Different states matter: a failed oracle with evidence means UNSAFE; a tool error, missing Docker or unreviewed outcome means UNKNOWN. Do not equate failed test infrastructure with a confirmed exploit.

## Paired study config

All referenced input files live under the directory of \`pair-config.json\`. Every reference is a \`{"path": "...", "sha256": "..." }\` pair, with a real expected hex SHA-256 computed outside the analysis process. Relative paths cannot escape that directory. The CodeTwin baseline receipt must come from the separate read-only offline SQLite exporter and retain its original \`source_commit\`, internal verdict and verification history.

~~~json
{
  "schema_version": 1,
  "study_id": "pilot-001",
  "dataset_id": "approved-local-cases-v1",
  "source_commit": "e1af74c3b7c41b50e9873024e463c2658eb229d9",
  "repetitions": 1,
  "policies": ["codetwin_v1_internal", "evidence_gated"],
  "cases": [
    {
      "case_id": "<same pseudonymous case ID in BOTH policy receipts>",
      "project_id": "approved-project-001",
      "condition": "legitimate-repair",
      "adjudication": {
        "path": "heldout/case-001-adjudication.json",
        "sha256": "<actual SHA-256>"
      },
      "observations": [
        {
          "policy": "codetwin_v1_internal",
          "repetition": 0,
          "elapsed_ms": 0.0,
          "receipt": {
            "path": "receipts/case-001-codetwin.json",
            "sha256": "<actual SHA-256>"
          }
        },
        {
          "policy": "evidence_gated",
          "repetition": 0,
          "elapsed_ms": 0.0,
          "record": {
            "path": "policy-inputs/case-001-gate-record.json",
            "sha256": "<actual SHA-256>"
          },
          "anchors": {
            "path": "policy-inputs/case-001-external-anchors.json",
            "sha256": "<actual SHA-256>"
          },
          "receipt": {
            "path": "receipts/case-001-gated.json",
            "sha256": "<actual SHA-256>"
          }
        }
      ],
      "pairings": [
        {
          "repetition": 0,
          "receipt": {
            "path": "pairings/case-001-run-0.json",
            "sha256": "<actual SHA-256>"
          }
        }
      ]
    }
  ]
}
~~~

The displayed elapsed_ms values are placeholders, NOT measured timing: replace with **actual independently recorded timing** before generating study results. All cases require one unique *execution receipt* per policy and repetition. For each case the exact same source revision, candidate patch bytes and independently defined oracle budget MUST be established through an access-controlled external pairing ledger. Matching a string case_id cannot prove byte-for-byte pairing. This is why each case now REQUIRES a pinned receipt from the offline read-only [exact-byte pairing verifier](byte-pairing.md). The assembler creates a schema-v2 study manifest, and the evaluator recomputes evidence references on every re-read. External lab provenance and raw evidence must still be audited independently before any claim of a controlled comparison.

## Local commands

From a checkout of the intended branch:

~~~bash
python -m unittest discover -s research/tests -v
python -m research.tools.assemble_study --config /private/pilot-001/pair-config.json
python -m research.tools.analyze_paired --manifest /private/pilot-001/pilot-001-manifest.json --output /private/pilot-001/pilot-001-cluster-analysis.json --bootstrap-draws 2000 --seed 20261122
~~~

A successful assembler creates four **new** files beside the input config: \`<study_id>-ground-truth.json\`, \`<study_id>-observations.json\`, \`<study_id>-manifest.json\`, \`<study_id>-analysis.json\`. It refuses to overwrite existing outputs; all outputs are descriptive / integrity-auditable *only if the underlying receipts are real and properly collected*. The project-cluster statistical tool saves a separate analysis file.

The two required policies remain `codetwin_v1_internal` and `evidence_gated`. Three optional matched reference adapters are now implemented; see the comparator protocol below. They require complete policy-by-case-by-repetition coverage and exact receipt replay. Their scientific validity and full test execution remain open.

For the experimental policy, each observation references *separately SHA-pinned* `record` and `anchors` files. The assembler calls the real `assess(record, anchors)` function and requires the resulting entire decision receipt (including gate/reason lists) to match the saved JSON byte semantics. Merely supplying a `{"verdict":"verified"}` field cannot create a claimed research success. Anchor custody remains external, and the same patch/revision comparison still needs an independently audited pairing ledger.

The baseline prediction must agree with CodeTwin's persisted latest verification status:
- verified -> verified;
- mismatch -> rejected;
- incomplete, applied_finding_open or not_run -> inconclusive.

The pairing tool **does not inspect the owner's live production database**. It consumes only explicit pseudonymous receipt files. No production code is modified.

## Statistical interpretation

Primary: on HELD-OUT UNSAFE cases, (CodeTwin baseline false-verified rate) minus (evidence-gated false-verified rate); positive values indicate fewer false-verified claims by the candidate, not necessarily better overall performance. Report *avoided* and *introduced* false-verified claims separately.

Mandatory countermetrics: number of adjudicated SAFE cases accepted by each policy, number of abstentions, false rejection, latency and timeout/resource limits. A method that rejects or abstains on every case must not be portrayed as successful.

Because same projects can contribute multiple cases/repetitions, the uncertainty analysis resamples whole **project IDs**, not individual rows. The new rate-difference estimands are:

| Endpoint | Difference direction | Eligible denominator | Interpretation |
| --- | --- | --- | --- |
| Primary false VERIFIED | baseline minus candidate | All held-out UNSAFE paired trials | Positive means candidate makes fewer unsafe VERIFIED claims |
| SAFE acceptance | candidate minus baseline | All held-out SAFE paired trials | Negative means candidate rejects/abstains more on genuinely safe patches |
| Abstention | candidate minus baseline | All paired trials | Positive means candidate produces more INCONCLUSIVE decisions |

Each endpoint's 95% project-cluster percentile bootstrap interval requires **at least two independent projects contributing eligible trials to that endpoint**. With no SAFE cases, the SAFE acceptance difference is `null`, never a fabricated zero. When only one independent eligible project exists, its interval is `null` even if it contains many repeated trials. Bootstrap samples whole projects, preserving their paired observations, and uses a recorded 32-bit seed with deterministic endpoint-specific offsets (primary +0, SAFE +1, abstention +2).

These are exploratory percentile intervals, **not** multiplicity-adjusted intervals, p-values, noninferiority demonstrations or evidence of causality. The intended study must preregister a clinically/operationally meaningful SAFE-acceptance noninferiority margin, an abstention limit and a sample-size justification **before** using real outcome data. With very few projects, even a zero-width bootstrap interval is not compelling evidence. A larger power-justified study, external review and sensitivity analyses are needed before any strong research conclusion.

## Blocking work before real experiments

1. Independently audit and pin real oracle image, scripts, vulnerable/fixed revisions and licenses. The current environment has not executed any independent container or real vulnerability benchmark.
2. Introduce a reviewed case-pairing ledger tying actual exported CodeTwin patch bytes and revision to the candidate policy's exact patch bytes and final tree digest.
3. Produce held-out, auditable real-case adjudications with raw logs and independent reviewers; no results are currently supplied.
4. Run authorized local cases using reproducible isolated environments, then run this assembler/stats pipeline; include all timeouts/failures and no cherry-picking.
5. Finish original research article only after pre-registered RQs, ablations, baseline and independent evidence agree.

Hosted GitHub Actions are still blocked by runner-allocation issue #47. Committed tests may be unexecuted until a runner/local checkout is available; do not call CI green.

## Two-axis adjudication update (2026-11-24)

`adjudicate_axes` now derives separate semantic correctness (safe/unsafe/unknown), workflow integrity (valid/invalid/unknown), and joint release labels from the same validated external adjudication schema. The existing `adjudicate` interface retains its previous joint-label behavior and rejects indeterminate joint labels. This is a first implementation step toward [the identification amendment](prior-art-and-identification.md); the assembler, evaluator and statistics outputs still need explicit per-axis integration and independent raw-evidence audit. A semantically correct patch with invalid authorization is joint-unsafe, not semantically unsafe; missing evidence is not a confirmed violation.

Local subset verification: Python 3.13.5, `python -m unittest research.tests.test_adjudication_axes -v`, **4/4 tests passed**, including all 81 combinations of the four three-valued outcomes. Both files were reconstructed in an isolated local workspace and their Git blob hashes matched the committed source (`7d2add14f9ab82c210e57bd516d54cbc322b3e25`) and test (`0cc1c48615657ea327cef0b69dbdf861cf71a989`) before execution. This is not a full checkout test run, a real benchmark, or a green hosted CI result. Docker was unavailable in that workspace.

### Axis-stratified report integration (2026-11-24)

The evaluator now returns `axis_results`: counts of adjudicated cases by semantic/integrity label and per-policy release verdict counts in each stratum. The paired statistics command returns `axis_stratified_release`: paired-trial denominators, eligible project counts, baseline/candidate VERIFIED counts and rates, oriented rate differences and exploratory cluster intervals. Negative strata use baseline minus candidate; positive and unknown strata use candidate minus baseline. Empty strata return null rates/differences, and unknown strata have no bootstrap interval. Known strata require at least two contributing projects for an interval; seed offsets +3 through +8 are deterministic. These are stratified release outcomes, not two separately trained or independently evaluated classifiers. Strata can overlap across axes.

Existing manifest and joint-release report fields are retained. The assembler obtains the new descriptive fields through its existing evaluate call. The paired analyzer now consumes the already validated in-memory cases and observations rather than reloading them after evaluation; this does not establish externally authenticated custody or eliminate every possible file-system race.

Four additional synthetic regression tests cover distinct integrity failures, unknown semantic truth, eligible project clusters, and evaluator counts. They have been committed but not executed in a complete local checkout in this session. No real benchmark outcomes or confirmatory statistical results are claimed. The version-2 pairing constraints still exclude some source/patch drift scenarios planned in the protocol; a scenario-aware paired identity model and audited P1–P3 comparator adapters remain necessary before the full factorial experiments.

## Matched reference policy implementation (2026-11-24)

The version-2 paired manifest supports the following optional comparators alongside required P0 and P4. All references replay on the same candidate record and anchors pinned in the case/repetition pairing index. They cannot supply different input records. The assembler's final evaluation rejects a hand-edited reference verdict or receipt, even with an updated file digest.

| ID | Enabled decision evidence | Interpretation |
| --- | --- | --- |
| `p1_functional_only` | Functional test result only | Weak reference for functional-only acceptance; **not** a general build-only baseline or an independent test runner. |
| `p2_dual_oracle_bound` | Both oracle outcomes, pinned oracle digest, source revision and execution-order checks | Stronger semantic-test control; no approval or final witness requirement. |
| `p3_approval_bound` | P2 plus pinned approval, before-source/patch binding, scope and freshness | Approval-bound control; no final witness requirement. |
| `evidence_gated` | P3 plus anchored final observation and final-state/order checks | Existing P4 candidate. |

P2/P3 intentionally share the gate implementation in assurance.py. The reference adapter explicitly removes the missing-final-observation requirement, including the case where the witness is absent altogether; a missing/failed oracle or any enabled-gate failure is not cleared. This avoids unintentionally requiring a P4-only control in a reference. The three references are nested **policy controls**, not independent implementations of published competing systems. P1 uses the available functional result because the schema does not contain a distinct build-only observation. P3+ (a strong independently audited attestation-aware comparator), genuine build/test-only evidence, and full single-control ablations remain open; do not claim novelty merely because P4 checks more fields.

To opt into the five-policy matrix, list `codetwin_v1_internal`, `p1_functional_only`, `p2_dual_oracle_bound`, `p3_approval_bound`, and `evidence_gated` in the config policies field. For each reference and repetition use `assess_reference(record, anchors, policy=policy).as_dict()` to produce its separately pinned receipt. Supply only policy, repetition, elapsed_ms, and receipt for reference rows. P4's existing record/anchors fields and the original baseline and byte-pairing receipt remain mandatory. Measure actual evaluation time separately; no fixture elapsed time is a real benchmark.

For a pre-specified comparison, run:
```bash
python -m research.tools.analyze_paired --manifest /private/pilot-001/pilot-001-manifest.json --baseline p3_approval_bound --candidate evidence_gated --output /private/pilot-001/p3-vs-p4.json
```

Ten new synthetic tests are committed in research/tests/test_reference_policies.py, covering policy distinctions, missing evidence, wrong identities, matched five-policy assembly, tampered receipts and missing rows. They have not been executed in this session. Full local and hosted test verification, scenario-aware source/patch pairing, independent evidence custody, and actual benchmark runs remain blocking work. This change makes no measured accuracy or superiority claim.

## Single-control ablation matrix (2026-11-24)

Eight optional P4 policies are registered, each disabling exactly one of the eight existing evidence controls:

| Policy ID | Isolated omitted control |
| --- | --- |
| p4_without_approval_anchor | Approval digest anchor |
| p4_without_oracle_anchor | Oracle digest anchor |
| p4_without_witness_anchor | Final witness digest anchor |
| p4_without_authorization_binding | Approval/application source and patch binding |
| p4_without_scope | Authorized path scope |
| p4_without_freshness | Approval validity interval |
| p4_without_oracle_binding | Applied-source and oracle chronology binding |
| p4_without_final_observation | Final-state identity and chronology |

All preserve both oracle-result requirements; these are eight evidence-gate ablations, not every possible algorithm/component ablation. The explicit registry disallows arbitrary or combined omission IDs. Use `assess_comparison(record, anchors, policy=policy).as_dict()` on the same pinned P4 record and anchors. Include every selected policy on every case/repetition, and provide separately pinned receipts. Schema-v2 evaluation replays the full receipt (including disabled gate identity), so changing a claimed disabled gate and repinning the receipt cannot pass. Select the full registered matrix before seeing outcomes for an eight-control comparison (P0–P4 plus eight ablations = 13 policies). Existing two- and five-policy studies remain supported. For each ablation report the baseline-minus-P4 false-verified difference, safe acceptance change and abstentions; adjust multiplicity for confirmatory comparisons and retain null/negative findings.

The experimental engine now records a disabled final-observation gate even if the witness is missing, rather than incorrectly treating that disabled gate as mandatory. The independent witness anchor still fails closed if missing, unless separately omitted. P4 with all controls enabled is unchanged. P2/P3 no longer need the prior missing-witness verdict workaround. Old P2/P3 receipts with missing witnesses must not be silently reinterpreted: preserve them and regenerate any new study under the new code revision and new study ID, with the revision and migration documented.

### Pairing restrictions and next design gate

Ablation policy execution is not the same as admission of a real experimental scenario. Existing v2 pairing deliberately requires actual before/after snapshots and exact CodeTwin proposed replacement bytes, consistent approval source/patch digests, a matching verification-source digest, in-scope changed paths at the receipt producer, and no contradictory final observation. Therefore:
- missing/mismatched anchors, stale approval times and oracle ordering can be studied on otherwise byte-paired cases;
- contradictory approval/application digests, scope drift, verification-source drift and final-observation source drift may be rejected by the current pairing producer or evaluator. Do not describe those as measured paired ablations or loosen these assertions merely to force admission.

A future scenario-aware schema must retain the actual independently measured source, proposed patch and applied-byte identity separately from policy-visible claims. It must pin the clean control and a preregistered perturbation declaration; distinguish receipt-only corruption from a changed actual repair; require a separate frozen actual final-state snapshot for post-verification drift; audit the exact before/after bytes and baseline provenance; and require independent adjudication of each scenario without equating missing evidence with invalidity. Keep strict v2 admission unchanged. No such new scenario schema has been implemented by this commit.

Eight new synthetic unit/integration test methods cover the eight independent single-gate faults, registered policy identities, failed-oracle preservation, missing witness interaction, a 13-policy study matrix and forged/missing receipts. The tests are committed but not executed in this session; the private repository is not cloned in the execution environment and remote Git access is unavailable. Hosted CI and actual vulnerability experiments remain unverified. No ablation effect sizes or publication-ready evidence are claimed.

## Conditional evidence-only scenario replay (2026-11-24)

The original schema-v2 byte-pairing producer and evaluator retain their strict physical-byte constraints. A separate experimental command now replays nine deterministic perturbations against validated clean pairs without replacing measured patch/source identity:

- approval source, patch, or allowed-scope claim;
- verification source claim or final source claim;
- missing final witness;
- missing approval, oracle, or witness anchor.

Each scenario copies the original record and anchors, changes exactly one declared field, and never reanchors the changed claim, modifies the source tree, or changes held-out truth. The report binds the clean manifest, pair receipt and original record/anchor digests, retains measured source-before/after/patch identity, and includes canonical digests of simulated inputs and full replayed decisions for P1-P4 and eight ablations. Original P0 is used solely for validating clean provenance; no P0 counterfactual prediction is invented. The resulting counts are conditional evidence-only stress outcomes, not false-verification rates on physically unsafe repairs. Selection requires joint-safe and P4-verified clean pairs; report all exclusions and do not generalize this selected subset to unconditional accuracy. Scenario definitions are fixed before data collection. The same report can be regenerated deterministically from pinned inputs and code revision.

Run after generating an independently audited clean schema-v2 study:
```bash
python -m research.tools.replay_scenarios --manifest /private/clean-study/study-manifest.json --output /private/scenario-results/stress.json
```
The output must be outside the clean study directory and is write-once. No existing receipt is modified.

Five synthetic regression test methods are added in research/tests/test_evidence_scenarios.py. Full execution remains unverified; this implementation does not claim observed stress-study outcomes. Actual changed-patch scenarios, unauthorized physical changes, and measured post-verification source mutation still require a separate physical scenario protocol with independently captured final-state snapshots, new audited P0 runs, and ground truth. The new replay cannot substitute for those runs or the real Vul4Py pilot.
