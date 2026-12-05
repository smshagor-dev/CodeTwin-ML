# Frozen implementation inventory and proposed research delta

**Inspection date:** 2026-11-22
**Base research commit:** e1af74c3b7c41b50e9873024e463c2658eb229d9
**Research branch:** research/original-research-article

This is an implementation inventory based on source code, not an assertion that the local production binary has been instrumented or that unexecuted tests passed.

## Existing features (not automatically original contributions)

| Source path | Existing mechanism | Research baseline implication |
| --- | --- | --- |
| crates/codetwin-core/src/security_fix.rs | Patch eligibility states, root cause candidates, bounded review, explicit approval and verification lifecycle | Existing approval and hash-safety controls are part of P0; do not attribute them as a new P4 feature. |
| crates/codetwin-core/src/security_campaign.rs | Campaign ordering, related findings, before/after status, retest and rollback tracking | Existing campaign behavior must be frozen and tested as a baseline. |
| crates/codetwin-core/src/native_evidence_signatures.rs | Detached Ed25519 review evidence, independently trusted public-key policy, and SQLite snapshot consistency | Signatures and trusted signer policy are existing controls, not new cryptographic algorithms. |
| crates/codetwin-core/src/repair_workflow.rs | Planned/applied/verified repair distinction and verification service | Reuse for controlled trials, not for an unverified claim of successful repair. |
| crates/web-security-testing/tests/local_lab.rs | Authorization-scoped loopback controls, including a measured but synthetic readiness benchmark | Suitable for instrumentation sanity checks only. |
| crates/dataset-benchmark/ | Pinned-file dataset regression evaluation and confusion metrics | Not equivalent to independent exploit-based patch ground truth. |
| docs/architecture/SOURCE_ROUTE_MAPPING.md | Static-to-live route correlation across selected frameworks | Source localization is a baseline capability; any RQ on localization must include comparable existing techniques. |

## Reproducibility and publication constraints

- Package manifests are not all semantically synchronized on version: desktop and workspace state 1.0.0, root npm manifest/lockfile may state 0.1.0. Frozen baseline must identify actual compiled source, not only the displayed product version.
- Existing README explicitly does not guarantee full interprocedural, cross-file, or universal taint proof, complete CVE coverage, production incident correlation or universal filesystem crash safety.
- GitHub Actions currently fail before a runner executes steps (issue #47). The absence of successful hosted CI is NOT an application test failure and is NOT proof of successful experiments.
- The source has a rule-based and evidence-gated repair workflow; calling these steps novel without demonstrating a precise unimplemented property would duplicate the baseline.

## Research method still to implement

A proposed P4 evidence-dependency policy should be specified as explicit inputs, deterministic transitions and verifiable invariants. Its candidate novelty is NOT 'use hashes/signatures/tests' but an independently assessed contract linking:

1. the exact approved source snapshot and bounded patch bytes;
2. the authorized target and operation scope;
3. the actual observed post-application revision;
4. independently produced exploit and functional oracle results, bound to the same revision;
5. the provenance, trust and freshness of all evidence used for the final verdict.

Cases with missing, stale, conflicting, unsupported or untrusted evidence cannot claim VERIFIED. A rejection or abstention must not be counted as repair success. Introduce P4 only in the research branch after defining how it differs from existing P0 logic, then evaluate same-case paired outcomes against P0/P1/P2/P3 plus ablations.

## Research execution next gates

- Instrument and run local synthetic loopback to test capture/reproducibility; preserve failure logs.
- Create independent benchmark oracle adapters and a matched policy runner for a small licensed pilot.
- Implement and unit test the proposed decision policy with adversarial cases.
- Evaluate full datasets, project-level statistics and confidence intervals, and publish accurate positive or negative results.

No real-world repair outcomes or quantitative improvements have yet been demonstrated from this inventory alone.
