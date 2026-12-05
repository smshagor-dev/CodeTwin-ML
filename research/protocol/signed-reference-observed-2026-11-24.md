# Signed workflow reference (P3+) — synthetic comparison, 2026-11-24

An independently evaluated Ed25519 workflow reference has been implemented in signed_reference.py. It verifies distinct externally pinned role keys for approval, application, verification and final observation. Each signed message binds the claim, role, case ID, expected run nonce and frozen source commit using domain-separated canonical JSON. The policy independently checks source/patch bindings, scope, freshness, oracle outcomes and chronology, and final-source identity. It shares the input schema, not the P4 gate implementation. This is not an implementation of in-toto, SLSA or a deployed attestation service.

## Observed execution

Python 3.13.5; cryptography 46.0.4 (preinstalled local dependency). The physical smoke JSON from the preceding turn was checked against SHA-256 e724c403732760e27b36374ba6336bdf5f905f35d8fd197197f6ef896cad6a0f before replay. The two local Python files were executed and their Git blob hashes were checked against the committed source:

- signed_reference.py: 4a66bb3c42726fa8b4024fabd262079a0d7a0eea
- signed_smoke.py: 06161a5f6ebc2cbaa8032de2f44e5343b38442d9

Final run passed all assertions on 23 conditions (46 policy verdicts). Result JSON SHA-256: ca5201873528468b525b22da4d99648a530185ae42964c7386973eeb43ab2f9d. The file was made available to the operator, not committed as raw data. Initial test of an altered application timestamp failed the expected contrast because the original real timestamps were too close to permit a one-second change inside the chronology bounds. The final experiment explicitly constructs a separate counterfactual timeline with slack and verifies its clean control before changing the timestamp; this is not a newly measured physical event.

| Conditions | P4 | Signed reference |
| --- | --- | --- |
| Clean physical replay | Verified | Verified |
| Benign drift and reverted source (2) | Rejected | Rejected |
| Changed evidence claims (5) | Rejected | Rejected |
| Missing final witness | Inconclusive | Inconclusive |
| Missing digest anchors (3) | Inconclusive | Verified |
| Missing signatures (4) | Verified | Inconclusive |
| Invalid signatures (4) | Verified | Rejected |
| Different expected run nonce | Verified | Rejected |
| Counterfactual clean timeline | Verified | Verified |
| Application timestamp edit within chronology bounds | Verified | Rejected |

The asymmetric missing-evidence tests deliberately perturb one trust channel while leaving the other intact. They are not a fair accuracy comparison on equivalent evidence availability. The signed reference demonstrates additional protection under the assumptions of independently pinned keys, nonce and commit; P4 does not check those inputs. Do not claim P4 superiority. The signed application claim can detect a within-bound timestamp edit that P4 has no separate anchor for. A different expected nonce demonstrates cross-run binding, not persistent same-run replay prevention.

## Reproduce and remaining gates

In an isolated Python environment with the locally tested cryptography version installed:
```bash
python -m research.tools.signed_smoke --input /private/physical-smoke.json --output /private/signed-smoke-new.json
```

Fixture keys are deterministic PUBLIC test seeds, not secrets or real independent signers. No actual key custody, trusted clock, nonce ledger, external reviewer or production attestation is established. The verifier does not prevent multiple valid contradictory attestations from one compromised signer; independent custody and stage issuance policy remain necessary. The synthetic runner signs previously captured toy records locally. A real matched comparison must give both policies equivalent measured evidence and disclose authentication assumptions. P3+ is intentionally separate from the schema-v2 matched assembler until a pinned independent key/nonce/evidence adapter is implemented. No P0 or actual vulnerability benchmark was executed in this turn. The private Git clone remains blocked by DNS, Docker is unavailable, full regression suite and hosted CI are unverified. Prioritize obtaining actual lab access and independently reviewed pilot data rather than treating this synthetic result as original article evidence.
