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

---

## Milestone 2 validation record (2026-11-13; PR #402)

| Check | Result | Evidence |
|---|---|---|
| SQLite v83 counters / lease / dedupe / FK / rollback | **PASS, equivalent SQL only** | Python SQLite 3.46.1 in-memory reproduction of the v83 DDL with a stub `web_security_scans`; checked `UPDATE ... RETURNING`, queued→leased→completed counts, skipped insert, uniqueness, FK cascade and DROP |
| 20,001 URL inventory and receipt accounting | **TEST AUTHORED, NOT EXECUTED** | Rust `web_discovery_queue.rs`: 10 x 2,000 synthetic child URL batches without network requests |
| Interrupted/expired lease, recovery and explicit resume | **TEST AUTHORED, NOT EXECUTED** | Same Rust unit module; stale owner receipt rejection and lease reclamation |
| Queue cancellation and credential-bearing URL rejection | **TEST AUTHORED, NOT EXECUTED** | Same Rust unit module |
| POST form action must not become GET discovery | **TEST AUTHORED, NOT EXECUTED** | Rust `discover.rs` HTML parser regression |
| Rust compilation / fmt / clippy | **BLOCKED** | The local execution environment has no Cargo/Rust compiler |
| Frontend typecheck, tests and build | **NOT EXECUTED** | No installed project dependency checkout |
| GitHub Actions | **UNAVAILABLE, NOT GREEN** | Required jobs are failing before runner steps (see issue #47); logs are unavailable |
| Real loopback HTTP crawl/pause/resume integration | **TEST AUTHORED, NOT EXECUTED** | `web_discovery_commands.rs`: local TCP server, real `ScopedRequester` GETs, budget=1 pause, reauthorization, second URL fetch, SQLite receipts and final coverage |
| Windows desktop + browser runtime | **BLOCKED** | No physical Windows desktop access |
| 200k/2M URL performance | **NOT EXECUTED** | No real measurements or estimates presented as evidence |

### Verification commands once a development runner is available
```bash
cargo fmt --all -- --check
cargo test -p codetwin-core web_discovery_queue -- --nocapture
cargo test -p codetwin-desktop real_loopback_http_resumes_after_budget_pause_and_preserves_receipts -- --nocapture
cargo test -p web-security-testing resumable_get_queue_never_treats_post_form_action_as_navigation
cargo test -p web-security-testing --test local_lab exhausted_budget_is_partial_and_accounts_for_unvisited_links
cargo test -p codetwin-core partial_coverage_survives_persistence_and_both_report_formats
cargo clippy -p codetwin-core -p web-security-testing -p codetwin-desktop --all-targets -- -D warnings
npm --workspace @codetwin/desktop run test
npm run build
```

The smoke check validates an *equivalent migration reproduction*, not the actual shipped migration invoked through `Database::migrate()`. Compilation and package testing remain release gates.
