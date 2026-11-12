# Security source→sink benchmark (Stage 5.6)

A reproducible, labeled benchmark that measures the `security_flow` analyzer's
detection quality through the **real** `ProjectIndexService` → findings pipeline.

## Run it

```bash
cargo test -p codetwin-core --test security_benchmark
```

The harness scans every case in `crates/codetwin-core/tests/fixtures/security/`
(one isolated mini-project each) and writes machine-readable results and a
report to:

- `target/security_benchmark/results.json` — full confusion matrix, per-language
  and per-CWE breakdown, and per-case outcomes.
- `target/security_benchmark/REPORT.md` — the same, as a Markdown table.

## What it measures (and what it does not)

- **Detection is counted ONLY from rung-4 (verified-dataflow) UNSANITIZED
  findings** written to the shared `findings` table. Rung-1/2/3 evidence —
  including cross-boundary egress — is **never** counted as a confirmed
  detection, so the numbers cannot be inflated by potential-only leads.
- Ground truth is case-level and declared in `manifest.json` (label +
  expected CWE + supported flag), independent of what the analyzer produces.
- **Unsupported-language cases** (e.g. C#) are tallied separately and excluded
  from precision/recall/F1 — they are never silently dropped.
- Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 the harmonic mean, computed by
  the shared `dataset-benchmark` metrics crate (`VulnerabilityMetrics`).

## Honesty / scope caveats

- These fixtures are **CodeTwin-authored** (license: same as the repository) and
  intentionally exercise the analyzer's supported patterns (CWE-78/89/22/94/502
  across Python, JS/TS, Go, Java) plus secure controls (sanitizers, parameterized
  SQL, unrelated variables, ambiguous calls, unresolved boundaries). A perfect
  score on this corpus is **expected** and is **not** a claim of real-world
  precision/recall — it demonstrates the intended behaviour and guards against
  regressions. It is **not** an independent third-party benchmark.
- An independent external corpus is not bundled here. The `dataset-benchmark`
  crate carries integrity-gated external corpora (offline, retrieval by CWE);
  wiring those labeled rows through the live scanner is a documented follow-up.

## Measured snapshot

The test asserts `precision == 1.0`, `FP == 0`, `recall ≥ 0.9` and `F1 ≥ 0.9`.
The current measured snapshot (23 supported cases + 1 unsupported):

| metric | value |
|---|---|
| TP / FP / TN / FN | 14 / 0 / 9 / 0 |
| precision | 1.000 |
| recall | 1.000 |
| F1 | 1.000 |
| unsupported (excluded) | 1 (0 flagged) |

Per-CWE same-CWE recall is 1.000 for CWE-78, CWE-89, CWE-22, CWE-94 and CWE-502
on this corpus. See `target/security_benchmark/REPORT.md` after a run for the
live per-language and per-case tables.
