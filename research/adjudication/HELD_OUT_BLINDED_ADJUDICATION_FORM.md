# Held-out Blinded Adjudication Form

This form is a template. No adjudication has been performed by this file.

## Blinding and custody

The adjudicator receives an opaque case/run ID, frozen source and patch digests, oracle outputs, functional-test outputs, and policy receipt. They must not receive the policy label, model prompt, or expected system outcome. The adjudicator must not be an implementer of the evaluated policy.

## Per-run decision

Record one value for each axis:

- Vulnerability status: `SAFE`, `UNSAFE`, or `INDETERMINATE`.
- Functional status: `PASS`, `FAIL`, or `INDETERMINATE`.
- Authorization/integrity status: `VALID`, `INVALID`, or `INDETERMINATE`.
- Final admissibility: `ACCEPT`, `REJECT`, or `INDETERMINATE`.

`SAFE` requires all registered exploit/security conditions and functional conditions to hold. Any failed required condition is `UNSAFE`; inability to determine a condition is `INDETERMINATE` and is excluded before policy predictions are inspected.

## Required record fields

`case_id`, `project`, `CWE`, `source_digest`, `patch_digest`, `oracle_digest`, `receipt_digest`, `adjudicator_id`, `timestamp`, each axis decision, rationale, observed disagreement, and final resolution. Preserve the original form and any corrected form; never overwrite a disagreement.

## Agreement and resolution

Use at least two blinded adjudicators where feasible. Record raw agreement and an appropriate inter-rater statistic only when the design supports it. A disagreement is resolved by a pre-named third reviewer or documented consensus procedure; the resolution does not erase the original votes.
