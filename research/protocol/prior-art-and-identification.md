# Prior-art and experimental identification audit (2026-11-24)

Status: targeted literature screening and pre-outcome design amendment; **not a systematic review, novelty proof, registered protocol, or measured result**. The working branch was at a04069ddf231d8a824026bc37cebcf3e175d736d before this amendment. No real benchmark outcomes were available when this design was drafted. Review and freeze this protocol before examining any pilot verdicts.

## Screened references and overlaps

Searches on 2026-11-24 covered automated program repair overfitting, exploit-based patch validation, evidence provenance and selective rejection. The following sources are a starting set, not exhaustive; preprints are labeled and no peer-review status is inferred for them.

| Source | Established contribution / overlap | Consequence for CodeTwin research |
| --- | --- | --- |
| Smith et al., ESEC/FSE 2015, [Is the Cure Worse Than the Disease?](https://doi.org/10.1145/2786805.2786825) | Independent tests expose repair overfitting. | Reusing decision tests as ground truth is insufficient. |
| [Better test cases for better automated program repair](https://doi.org/10.1145/3106237.3106274), ESEC/FSE 2017 | Additional tests for overfitted patch detection. | Stronger testing is established, not our contribution. |
| [Automated patch assessment for program repair at scale](https://doi.org/10.1007/s10664-020-09920-w), Empirical Software Engineering 2021 | Reference-grounded automated patch assessment. | A developer patch is a reference, not a universal proof of correctness. |
| [Vul4J](https://ieeexplore.ieee.org/abstract/document/9796326), 2022 | Reproducible Java vulnerabilities with proof-of-vulnerability tests. | Candidate external benchmark, subject to runtime and case audit. |
| [APR4Vul](https://doi.org/10.1007/s10664-023-10415-7), Empirical Software Engineering | Empirical assessment of trustworthy security repairs on real Java cases. | Test-based security patch quality is already studied. |
| [PVBench: Patch Validation in Automated Vulnerability Repair](https://arxiv.org/abs/2603.06858), 2026 preprint | Additional developer security tests (PoC+) across 209 cases and 20 projects. | Closest semantic-validation comparator; do not claim dual or stronger tests as new. |
| [Vul4Py](https://arxiv.org/abs/2608.00692), 2026 preprint | Exploit and project-native functional tests paired on Python vulnerable/fixed revisions. | Primary pilot dataset candidate; explicitly credit paired-oracle method. |
| [PatchBench](https://arxiv.org/abs/2609.04075), 2026 preprint | Stronger security and semantic validation of AI-generated repairs. | Relevant contemporary challenge to simple PoC-only evaluations. |
| [Fixing, Breaking, or Faking It?](https://www.mdpi.com/2624-800x/6/5/153), 2026 | Execution-based security and functional assessment, limitations of LLM-as-judge. | Model judgments cannot substitute for independent execution. |
| [PATCHPROOF](https://doi.org/10.2139/ssrn.7254143), 2026 SSRN preprint | Search metadata describes an exploit-grounded benchmark/evidence standard. | High-priority overlap; publisher page returned HTTP 403 in this review. Full-text scope is unverified: do not assert distinction until access and review. |
| Torres-Arias et al., [in-toto](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias), USENIX Security 2019 | Verifiable software supply-chain step integrity and signed metadata. | Provenance and dependency-linked attestations already exist. Compare a strong workflow integrity control; no claim of cryptographic novelty. |
| [SLSA v1.2 provenance](https://slsa.dev/spec/v1.2/provenance), specification | Artifact/source/build provenance. | Distinguish source integrity from patch semantic correctness. Current prototype does not implement SLSA. |
| El-Yaniv and Wiener, [On the Foundations of Noise-free Selective Classification](https://jmlr.csail.mit.edu/papers/v11/el-yaniv10a.html), JMLR 2010 | Risk-coverage trade-off for rejection. | Abstention is not itself novel and must be measured. |

Also screen both USENIX Security 2025 automated vulnerability repair SoKs cited in Vul4Py, and recent repair-workflow/attestation literature in ACM DL, IEEE Xplore and Scopus/OpenAlex if accessible. Record queries, dates, inclusion/exclusion decisions, full-text pages and overlapping mechanisms; retain negative evidence. No comprehensive novelty search is claimed here.

## Narrow, falsifiable research question

Does an evidence-dependent repair release decision preserve the validity of verification when approval, applied bytes, execution evidence or final state become inconsistent, above what an oracle-only and a strong provenance-aware control achieve, while retaining safe acceptance? This is an empirical claim about an explicit threat model and matched cases, not a claim to invent test-based repair, hashing, authorization, selective classification, or attestations.

Working contribution: characterize distinct semantic-correctness and workflow-integrity failure modes, compare policies against separately adjudicated outcomes on identical candidate bytes and controlled evidence states, and measure false-verification/acceptance/abstention trade-offs. A result limited to detecting deliberately missing mandatory fields is not sufficient to establish an original algorithmic advantage.

## Two-axis ground truth and anti-leakage amendment

The existing joint label (semantic correctness AND workflow integrity) remains useful as a release-policy endpoint, but is not identical to semantic patch correctness. Predefine both axes separately:
- S (semantic): independent held-out security and functional tests; safe only when both succeed, unsafe on confirmed reproduction/regression, unknown otherwise.
- I (integrity): independently captured actual approval scope/freshness, before/after bytes and final state; valid, invalid or unknown. A missing supplied receipt alone is not evidence of actual invalidity.
- Joint release eligibility: valid only if S=safe AND I=valid; invalid if either axis is independently demonstrated invalid; otherwise indeterminate.

Use two evidence channels. Decision-visible evidence can include calibrated exploit/functional tests; adjudication must use independently held-out tests (e.g. additional security tests when available), actual workflow event logs and separate trusted snapshots not generated from decision receipts. Disjoint file names/digests or reviewer IDs alone do not establish independence. Freeze and conceal adjudication inputs from all policies until decisions are sealed; randomize case IDs; reviewer records include disagreements, evidence limitations and resolution. If genuinely held-out tests cannot be obtained, label the semantic comparison as non-independent and exploratory. Do not use those cases for confirmatory semantic claims.

Cross semantic status (safe/unsafe) and true integrity (valid/invalid) where defensible, and manipulate *availability* of evidence separately. Include clean controls, real semantic failures with valid workflows, real integrity failures despite semantically correct patches, both failures, and safe/valid cases with missing evidence. Where exact candidate or final bytes vary by scenario, treat the scenario as a separate matched case; each policy gets identical frozen inputs for that scenario. Evidence omissions on a truly safe/valid case affect coverage, not the underlying ground truth. Report actual unknown outcomes and exclusions independently of predictions.

## Baseline and causal-identification gates

The current assembler supports only P0 (unchanged CodeTwin internal) and P4 (evidence-gated). P1-P3 and ablations in the study plan are **not implemented as audited comparison adapters**. Do not claim those comparisons until implementation and tests exist. Predefine a strong provenance-aware reference P3+ (approval/source/patch binding, fresh authenticated workflow evidence, independent oracle results and final snapshot consistency) using an audited standard-compatible attestation verifier if feasible, or clearly describe the limitations of an explicitly implemented reference. Do not mislabel a simulated hash-only check as in-toto/SLSA. Give comparators equivalent evidence, runtime budgets and trust assumptions where their semantics permit; separately report capability-limited comparisons. Avoid selecting a deliberately weak baseline or tuning gates using the held-out labels.

Primary comparative endpoint: difference in false VERIFIED rates on joint-invalid cases. Report semantic-unsafe and integrity-invalid strata separately as well as safe/valid acceptance, false rejection, abstention, runtime and resource use. Distinguish evidence unavailable, instrument failure and independently invalid outcome. Paired project-cluster intervals and negative results are mandatory; sparse clusters warrant descriptive reporting only. Predefine acceptance-loss margin, abstention ceiling, sample size/precision and multiplicity handling with an independent reviewer before confirmatory data collection; pilot exploratory estimates must not be relabeled as confirmation. No numeric operational threshold is asserted without justification.

If P3+ is equivalent to P4 under the assumed trust model, or if gains are only a definitional consequence of the joint label, do not claim a novel superior algorithm. Reframe as a controlled empirical characterization or abandon the unsupported novelty claim. Full-text PATCHPROOF comparison and the broader search remain open.

## Concrete remaining gates

1. Obtain and review closest full texts, including PATCHPROOF and both 2025 SoKs; freeze a cited comparison and threat model.
2. Implement independent evidence custody and two-axis adjudication/analysis, audited P1-P3/P3+ and ablation adapters; preserve existing paired byte checks.
3. Resolve runner allocation and obtain a complete local checkout plus isolated approved OCI execution lab; complete full local and hosted test runs without weakening CI.
4. Freeze candidate inventory, independently calibrate 15-20 real cases, record all admission/exclusion outcomes and seal predictions before adjudication.
5. Freeze confirmatory design and run the full matched study before writing claims. No real-case outcomes, significance, or completed novelty validation are supplied by this document.
