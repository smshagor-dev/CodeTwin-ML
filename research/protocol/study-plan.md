# Original research article: preregistration draft (v0.1)

## Proposed scope and novelty gate

Working scope: mutation-resilient evidence-gated security remediation. The existing CodeTwin-ML product is experimental apparatus, not a research novelty claim. Static/dynamic scanning, hashes, signatures, patch approvals and post-patch tests already exist in prior work. A new original contribution requires an independently falsifiable method/security property with a measurable advantage over the unchanged baseline and clearly sourced prior-art comparison.

Before any novelty claim: prepare and date a comparison of peer-reviewed and preprint literature on automated program repair, exploit-based verification, approval-to-execution integrity, uncertainty/abstention, evidence provenance, and cryptographically signed attestations. Explicitly mark limitations and overlapping contributions. Negative findings must be retained.

## Pre-outcome design amendment (2026-11-24)

See [prior-art and experimental identification audit](prior-art-and-identification.md) for the dated source comparison, narrowed novelty hypothesis, two-axis semantic/integrity ground truth, held-out evidence separation, and strong provenance-aware comparator requirement. These are proposed design amendments, not completed implementation or confirmed novelty. The existing joint release-eligibility metric must not be represented as semantic patch correctness. Freeze the amended protocol and obtain independent review before collecting confirmatory outcomes.

## Independent outcomes and research questions

RQ1: Compared with unchanged CodeTwin-ML v1.0.0 and test-only validation, does a proposed evidence-dependency decision procedure reduce false VERIFIED claims on genuinely unsafe security patches?

RQ2: Does it reject stale approval, altered patch bytes, replay, unauthorized scope drift and missing or corrupted evidence better than baseline controls, without unreasonably rejecting legitimate patches?

RQ3: Which individual control (source freshness, approval binding, independent exploit/functional oracle, receipt provenance) accounts for any improvement? Use pre-specified ablations.

RQ4: Is the effect stable across independently selected projects and CWE classes, and what is the cost in latency, resource usage, coverage and INCONCLUSIVE decisions?

### Outcomes

Primary: false_verified_count / oracle_unsafe_attempts, with all eligible unsafe attempts (including abstentions) in the denominator.

Mandatory countermetrics: correctly_verified_safe_count / oracle_safe_attempts; false_rejected_count / oracle_safe_attempts; inconclusive_count / all_attempts; test/verification runtime; observed timeouts and execution failures. A system that abstains on everything must not be called successful. Unit tests and synthetic loopback controls are not experimental ground truth.

## Unit of analysis and oracle independence

Each case comprises a pinned vulnerable project revision, candidate patch bytes, authorized scope and independent oracle definition. Ground truth must be adjudicated separately from the product's own decision. Preserve independent exploit/reproducer outcomes, functional regression results, any applicable authorization controls, and reasoned exclusions. Use SAFE only if all stipulated conditions hold; use UNSAFE if any required condition fails. If the oracle cannot determine a case, declare an indeterminate/excluded case BEFORE examining the systems' predictions.

Retain project, CWE, license, frozen revision, test runner, hardware and toolchain metadata. Repeated runs of one project are not independent projects. External targets require explicit authorization, and research tests must run in disposable, isolated, rate-limited local labs. Never test unauthorised websites or production targets.

## Planned matched experiment matrix

P0: unchanged frozen CodeTwin-ML v1.0.0 implementation. Audit actual existing verifier semantics before defining differences.

P1: basic tests/build-only policy.

P2: independent exploit and functional oracle policy.

P3: approval hash binding plus both independent oracles.

P4: proposed new executable decision procedure with evidence-dependency, freshness, scope and provenance invariants, only after its algorithm is designed/implemented.

Ablations: one P4 control disabled at a time, while holding dataset, patch bytes, oracle, machine budget and run parameters constant.

All policies must be run on the SAME candidate patch and case. Require the read-only exact-byte pairing receipt (see protocol/byte-pairing.md) for each case and repetition: independently frozen before/after tree digests, original CodeTwin offline proposed-content bytes and candidate approval/application patch digest must agree. The schema-v2 study evaluator replays candidate policy decisions from pinned evidence. Do not generate different patches for different baselines and then attribute any outcome gap to the verifier. If a policy cannot evaluate a case, represent this explicitly; never silently drop inconvenient failures.

Perturbations to predefine: legitimate repair, stale source after approval, changed patch bytes, unauthorized target scope, replayed approval, forged/stale receipt, missing oracle evidence, regression introduced by patch, and post-check source mutation. Each condition must include independently known ground truth.

## Pilot sampling transparency

Before the first real Vul4Py case enters experimental analysis, use the reproducible [Vul4Py admission inventory](vul4py-admission.md) to freeze all upstream catalog IDs, their exclusion reasons, relevant original fix/vulnerable Git commits, and project-diverse pilot selection. Do not select cases based on CodeTwin baseline/candidate decisions. Case eligibility still requires independent license, executable oracle, and external evidence audit. Disclose conditioning on successfully reproducible `OK` scans and JUnit-derived source as a potential selection-bias limitation.

## Reproducible evidence gates

1. Synthetic local loopback regression confirms instrumentation but cannot be used as vulnerability-performance evidence.
2. Pilot 15-20 independently labeled cases assesses reproducibility, controls, failure modes and likely effect-size variance; it does not establish publication-scale power.
3. Freeze full benchmark inclusion rules, eligible datasets and sample-size or precision justification before primary runs. Ideally cover multiple independent projects and CWE classes, using eligible licenses.
4. Measure paired contingency tables and outcomes by project and CWE. Project-cluster bootstrap 95% confidence intervals; suitable paired tests such as McNemar for binary endpoints; effect sizes, sensitivity analysis and corrected multiple comparisons when appropriate.
5. Retain immutable per-run raw evidence: source Git SHA, dataset revisions/checksums, patch hashes, oracle records, policy receipts, environment, timestamps, timeouts and complete failure outcomes.
6. Ground truth and policy outputs need independent audit. A SHA-256 hash or valid signature alone does not prove a vulnerability is fixed.
7. A successful repository unit test, green CI, accepted hypothesis, and publication-quality empirical result are all distinct states; none implies another.

## Original article completion gate

Only write conclusions after experiments are run and results are validated. If a claimed algorithm is already present in prior art, narrow or discard novelty. If P4 does not improve over meaningful baselines, publish negative results accurately or revise the study question; never manufacture an improvement. Distinguish missing CI runner allocation from an actual code test failure. 

Publication target: research-focused journal offering a no-APC non-open-access route (where eligible). Recheck scope, potential page/colour charges and submission rules before choosing a journal. The manuscript must present original, reproducible research, not a product tour or software QA report.
