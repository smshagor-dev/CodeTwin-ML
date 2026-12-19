# Research infrastructure ready; external validation blocked

## Summary

This draft PR records the completed reproducibility and lab infrastructure for
the registered CodeTwin-ML RQ1–RQ4 study. It does not claim benchmark execution,
independent oracle approval, P0 results, policy comparisons, or publication
readiness.

## Engineering changes

- Preserved the pinned Vul4Py checkout at
  `f80f861012cb7b7cfeca7323be51d33e72eaf8f3`.
- Added migration validation for metadata schema, Git HEADs, permissions and
  symlink handling.
- Added a digest-pinned Linux/AMD64 runner image and reproducible Windows build
  scripts without copying prepared workspaces into the image context.
- Added restricted benign smoke tests and recorded image provenance.
- Added a formal Docker Desktop amendment while preserving the original
  disposable-host-VM requirement.

## Dataset and container evidence

Vul4Py preparation produced 98 successful cases and two explicit exclusions:
`CVE-2024-47164` and `CVE-2024-4941`; the registered revisions were not changed.
The runner uses Python base digest
`sha256:e71b1f7571b52420579dcbbc36b618151cb8658e6ad85a479ee247d1a784969f` and
local image digest
`sha256:992af5efd865103b70e272c44b96385fe77442680e20a712c304485f770ef31c`.
The smoke test passed with network disabled, read-only root, UID 65534,
resource limits, dropped capabilities, no-new-privileges, and no Docker socket.

## Validation actually performed

- Targeted Python regression suite: 46 passed, 0 failed, 3 justified platform
  skips.
- Complete Python suite: 267 passed, 0 failures, 0 errors, 7 justified skips.
- `cargo fmt --all -- --check`, `cargo check --workspace --all-targets --locked`,
  and `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  passed. The isolated `codetwin-core` regression test passed.
- The complete `cargo test --workspace --locked` could not complete on this
  Windows host because of memory allocation failures, Windows OS error 1453,
  and `STATUS_STACK_BUFFER_OVERRUN` under parallel execution. A sequential
  Windows run using `-j 1 -- --test-threads=1` subsequently completed with all
  executed tests passing; prerequisite-gated tests remained ignored.
- Frontend typecheck and production build passed. Go Security Engine tests
  passed.
- The full sequential Windows workspace run completed successfully. Chromium
  and P2.5 framework-lab tests remain prerequisite-gated because Chromium is
  not installed and the prepared Laravel/Next.js lab is absent.
- The opt-in Windows security-readiness benchmark completed with 7 cases × 3
  repetitions and zero mismatches (3 positive controls, 6 negative controls,
  12 inconclusive controls). This is a synthetic loopback readiness benchmark,
  not Vul4Py evidence or a population accuracy estimate.
- Newly executed Windows labs: autonomous Chromium 6/6 passed; P2.5 Laravel
  5/5 passed; P2.5 Chromium frontend 1/1 passed; P2.6 ownership 3/3 passed
  with precision/recall 1.0 and zero false positives/negatives; P2.6
  concurrency 1/1 passed with verified four-request concurrency.
- No compatible local LLM runtime or model installation was found. Live model
  repair remains unexecuted; provider-contract and mock tests are not live
  inference evidence. Ollama Portable 0.40.24 and `qwen2.5-coder:7b` are now
  installed locally, and a real OpenAI-compatible loopback chat completion
  generated a unified diff. This is an inference smoke test, not a completed
  CodeTwin repair workflow.
- Container smoke test: passed.
- JSON and diff validation: passed.
- GitHub Actions: all 14 jobs failed before executing any step because no
  runner was allocated; job inspection showed empty step lists and no logs.
  This is an infrastructure failure, not a code-test result. Checks were not
  disabled or weakened.

## Limitations and prerequisites

Before any vulnerable workload, an independent reviewer must approve the oracle
source and semantics, image provenance/digest, case licenses, source revisions,
resource limits, output custody, and the isolation boundary. The lab also needs
an authorized disposable Linux host VM (or explicit exploratory approval of the
Docker Desktop amendment), genuine CodeTwin v1.0.0 P0 repair records, exact-byte
pairing receipts, held-out independent adjudication, and a registered
sample-size/precision justification.

## Research status

RQ1, RQ2, RQ3 and RQ4 are all **BLOCKED**. No scan, admission result, oracle
receipt, P0 baseline, matched policy result, effect size, confidence interval,
or publication-readiness claim is included. The PR remains draft.
