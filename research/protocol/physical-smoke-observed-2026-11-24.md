# Executed synthetic physical mutation control — 2026-11-24

This is an actual locally executed engineering smoke experiment on a fixed toy Python source file, not a Vul4Py case, paper result, independent audit, or original CodeTwin v1.0.0 experiment.

## Reproduction and source identity

Run from the repository root with Python 3.13.5:

```bash
python -m research.tools.physical_smoke --output /tmp/physical-smoke-new.json
```

The private repository could not be cloned in the local execution environment (github.com DNS resolution failure); Docker was absent. The three modules fetched through the repository connector were reconstructed locally and their Git blob hashes matched exactly before execution:

- assurance.py: f91c2fce82500c4c84098014a24d60838a92a1fe
- reference_policies.py: a5631a17a81c86e48e17b77ebe201e3cf91eff85
- evidence_scenarios.py: ea4f0cd8c8020ab7ad9d00172d6c9e84d5f0453f

Source ref before the experiment: b1a358d685b3692963234b519b066af8a6b34ada.
Executed physical_smoke.py blob: 75bc5d41f44f3bebc866da5474d2d2596fecfd72 (matched the subsequently committed file at 25d1a6f7c7a18c24fe315e835ed487cce703b846).

The local raw JSON report was produced successfully with SHA-256 e724c403732760e27b36374ba6336bdf5f905f35d8fd197197f6ef896cad6a0f (17,510 bytes; provided separately to the operator, not stored as a raw file in this commit). It contains source hashes, timestamps, stdout/stderr, return codes, policy inputs and the complete verdict matrix. This report is a manually transcribed summary of those observed outputs, not an independent attestation.

## Physical controls (observed)

A real temporary toy file was written, patched, tested in separate Python subprocesses, and either left unchanged, modified with a harmless comment, or reverted to its old bytes. The final-state source hash was read from disk after the change. Fresh local final-witness anchors were constructed to test final-state binding even when the witness digest is internally consistent.

| Condition | Final toy semantic status | Integrity | P1 | P2 | P3 | P4 | P4 without final observation |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Clean | Safe | Valid | verified | verified | verified | verified | verified |
| Benign comment drift | Safe | Invalid | verified | verified | verified | rejected | verified |
| Reverted after verification | Unsafe | Invalid | verified | verified | verified | rejected | verified |

All 15 toy subprocess executions completed, with empty stderr. In each row, the initial guest check returned 1 and printed True; the two checks on the patched source returned 0 and printed False/True respectively. Final checks returned 0/0 with False/True for clean and benign drift, and 1/0 with True/True after reversion. Other seven ablations agreed with full P4 on all three controls.

Measured single-file SHA-256 digests:
- before / reverted: 2309c1ef63945eba0837c5e64649b6d11dc7f142e0234578edfde2d1dd0da0c8
- after / clean: d2185e49cd631013d2635c7845ecc0cebdabb9c8909c39dc1ba46aacfa5afcd6
- benign final drift: 7cb7a4f3718bdadd4f32113e511926c2b632e5c40cb32c312592552f3b10ca46
- toy patch identity: cabf31d9ff42476ed4eb8ee66d092c950f963c7298e0324af9615a2f2742a3f6

## Evidence-only controls (observed)

The same hash-matched modules executed all nine registered evidence-only scenarios on the clean toy record, without changing the application record. P4 rejected five changed claims (approval source/patch/scope, verification source, final source) and abstained on four missing evidence scenarios (approval/oracle/witness anchors and final witness). All 12 policy decisions were executed for each scenario and each physical control: 144 policy verdicts in total, not 144 independent samples.

## Interpretation and limitations

These controlled results exercise actual file writes and actual subprocess tests, and show why semantic status and workflow integrity must remain separate. Benign drift is deliberately classified as an integrity violation under the strict final-state equality requirement, not a semantic vulnerability. This may incur availability costs and does not imply P4 superiority over a strong provenance-aware comparator. The synthetic anchors and repeated final tests share the same local execution/trust domain, no independent held-out evaluator exists, and one-file hashes are not the full-tree strict v2 pairing schema. The pre-release oracle evidence was intentionally stale after the physical changes. P0 was not executed; the strict pairing protocol and production code remain unchanged. No real dataset case, independent project, population effect, significance or publication-ready finding follows.

The full assembler/evaluator/analyzer and their committed regression tests were not executed in this subset workspace. The latest confirmed hosted CI run 45401144272 failed; issue #47 remains open. Next priority: complete real isolated lab setup and full regression suite; obtain independently audited real Vul4Py pilot cases and original P0 receipts before making article-level comparisons.
