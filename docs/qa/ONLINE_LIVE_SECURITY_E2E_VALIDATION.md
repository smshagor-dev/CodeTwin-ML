# Online Live Security E2E Validation

Updated: 2026-11-13

| Check | Result | Evidence / limitation |
|---|---|---|
| GitHub main inspection | Completed | Baseline `20cb419`, no open PRs at the time development began |
| `AGENTS.md` | Not present | GitHub repository root returned 404; no undocumented agent rules assumed |
| Rust compiler / Cargo tests | BLOCKED | No `rustc` or `cargo` in the execution environment |
| Git clone from container | BLOCKED | `Could not resolve host: github.com`; GitHub connector used for actual code writes |
| SQLite v82 DDL and UPSERT | Equivalent SQL smoke PASS | Python SQLite 3.46.1 in-memory schema, receipt UPSERT, CHECK guard, FK cascade, and DROP rollback |
| Real local HTTP crawl test | Added, NOT EXECUTED | `crates/web-security-testing/tests/local_lab.rs`: exhaustion must yield pending URLs and partial coverage |
| SQLite persistence + report test | Added, NOT EXECUTED | `crates/codetwin-core/src/web_security.rs`: atomic receipt, invalid receipt guard and JSON/Markdown partial classification |
| Frontend typecheck and tests | NOT EXECUTED | Repository dependencies not installed here |
| Chromium, sidecar, Windows installation | NOT EXECUTED | No access to Windows workspace `E:\\CodeTwin-ML` in this environment |
| GitHub Actions jobs on baseline main | FAIL BEFORE STEPS | Rust/frontend/browser jobs returned empty step details; log blobs unavailable |

## Recommended verification commands

```bash
cargo fmt --all -- --check
cargo test -p web-security-testing --test local_lab exhausted_budget_is_partial_and_accounts_for_unvisited_links -- --nocapture
cargo test -p codetwin-core partial_coverage_survives_persistence_and_both_report_formats -- --nocapture
cargo test -p codetwin-core
npm --workspace @codetwin/desktop run test
npm run build
```

No end-to-end success, large-site throughput or physical Windows behavior is claimed from this branch.
