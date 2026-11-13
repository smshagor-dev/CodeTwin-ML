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

---

## Milestone 3 validation and provenance (2026-11-13)

| Verification | Actual result | Evidence/limitation |
|---|---|---|
| Latest main and stacked PR prerequisites | Checked | PR #400 and #402 remain draft, based on `20cb419` baseline |
| SQLite v84 equivalent schema validation | PASS | Local Python SQLite 3.46.1 manually reproduced v84 additions including browser duplicate counters; tested origin FK, source GET-only CHECK, cascade, and down-migration |
| Shipped migration validation automation | Authored, NOT EXECUTED in repo | `scripts/check_web_discovery_migrations.py` reads actual v83/v84 SQL and runs upgrade/rollback tests; Python CI wired |
| Anonymous browser GET redaction/filtered-handoff tests | Authored, NOT EXECUTED | `browser.rs`, `web_discovery_queue.rs`, `web_discovery_commands.rs` |
| Rust `cargo test` and `cargo clippy` | BLOCKED | No Rust/Cargo toolchain in this execution environment |
| Frontend typecheck/build | NOT EXECUTED | No checked-out project dependencies |
| Live Playwright Chromium + real HTTP handoff | NOT EXECUTED | No compiled desktop/bundled Chromium in available environment |
| Physical Windows app acceptance | NOT EXECUTED | No Windows desktop access |
| GitHub Actions | NOT GREEN | Existing runner allocation failure; do not infer source correctness or failure from empty jobs |

### Validation commands
```bash
python scripts/check_web_discovery_migrations.py
cargo fmt --all -- --check
cargo test -p codetwin-core web_discovery_queue -- --nocapture
cargo test -p web-security-testing safe_anonymous_get_handoff_url -- --nocapture
cargo test -p codetwin-desktop supervised_browser_handoff_filters_post_queries_private_ids_and_foreign_origins -- --nocapture
cargo test -p codetwin-desktop real_loopback_http_resumes_after_budget_pause_and_preserves_receipts -- --nocapture
cargo clippy -p codetwin-core -p web-security-testing -p codetwin-desktop --all-targets -- -D warnings
npm run typecheck
npm run test
npm run build
```

Do not mark Milestone 3 release-ready or merge until the Rust/desktop tests and packaged-binary validation are executed.

---

## Milestone 4 validation record (2026-11-13)

| Check | Status | Evidence |
|---|---|---|
| Equivalent SQLite v85 DDL | **PASS** | Python SQLite 3.46.1 in-memory test of trigger-maintained finding/evidence counters, duplicate suppression, rollback, CHECK constraints and reversible ALTER TABLE DROP COLUMN |
| Shipped v83–v85 SQL in CI | **Test authored, NOT executed here** | `python scripts/check_web_discovery_migrations.py`, invoked from existing Python CI job |
| Real HTTP passive security findings | **Rust integration test extended, NOT executed** | `real_loopback_http_resumes_after_budget_pause_and_preserves_receipts`; checks findings across pause/resume, final scan totals and redacted evidence |
| Atomic receipt rollback | **Rust test authored, NOT executed** | `passive_findings_evidence_endpoint_and_queue_receipt_are_one_transaction` rejects malformed JSON evidence without leaving orphan endpoint, finding or child |
| Legacy passive coverage gaps | **Rust test authored, NOT executed** | `legacy_unchecked_pages_remain_explicit_partial_coverage_after_upgrade` |
| Missing analysis cannot be acknowledged | **Rust test authored, NOT executed** | `required_passive_analysis_cannot_be_skipped_or_backdated` |
| Rust `cargo fmt`, `clippy`, `test` | **BLOCKED** | Cargo/Rust compiler not installed in this execution environment |
| TypeScript typecheck, real packaged Windows app and Chromium | **NOT EXECUTED** | Local desktop runtime and dependencies unavailable |
| GitHub CI | **NOT GREEN** | Prior runs failed before job steps; separate from source-code test evidence |

Recommended acceptance commands in a correctly provisioned development runner:

```bash
python scripts/check_web_discovery_migrations.py
cargo fmt --all -- --check
cargo test -p codetwin-core web_discovery_queue -- --nocapture
cargo test -p codetwin-desktop real_loopback_http_resumes_after_budget_pause_and_preserves_receipts -- --nocapture
cargo clippy -p codetwin-core -p web-security-testing -p codetwin-desktop --all-targets -- -D warnings
npm run typecheck
npm run test
npm run build
```

No source-level or Windows E2E test is marked passed before it actually runs. Review remains blocked on PR #400/#402/#403 validation.

---

## Milestone 5 validation record (2026-11-13)

| Verification | Result | Evidence and limitations |
|---|---|---|
| Local SQLite synthetic inventory | **PASS (equivalent schema)** | SQLite 3.46.1, 20,000 unique rows, 80 pages of 250, row watermark preserved when a URL was inserted mid-walk; `EXPLAIN QUERY PLAN` selected `idx_web_discovery_inventory_page`; simulated in-memory DB, not CodeTwin production worker |
| Shipped SQL v83-v86 checks | **Authored, NOT EXECUTED** | `python scripts/check_web_discovery_migrations.py`; CI Python job now includes v86 index, 20k rows, watermark and down migration |
| Rust backend pagination tests | **Authored, NOT EXECUTED** | `cargo test -p codetwin-core inventory_ -- --nocapture` |
| Desktop typed API / table | **Source added, NOT BUILT** | Tauri `list_resumable_web_inventory`, typed `WebInventoryPage`, `WebDiscoveryInventory` component |
| Hardware/Windows Chromium E2E | **NOT EXECUTED** | No Windows desktop or Rust toolchain available |
| Real 200k/2m website run | **NOT EXECUTED** | Synthetic stored inventory is not a measured network crawl |

Follow-up integration commands:

```sh
python scripts/check_web_discovery_migrations.py
cargo fmt --all -- --check
cargo test -p codetwin-core inventory_ -- --nocapture
cargo clippy -p codetwin-core -p codetwin-desktop --all-targets -- -D warnings
cargo check -p codetwin-desktop --locked
npm run typecheck
npm run test
npm run build
```

Do not merge this stacked draft or label it release ready until builds, regressions and physical testing are complete.

---

## Milestone 6 implementation and validation (2026-11-13)

| Check | Status | Evidence |
|---|---|---|
| SQLite 3.46.1: 20k child links, JSON1 256-link inserts, duplicate suppression and synthetic late-batch rollback | **PASS, local equivalent SQL** | In-memory 20,000 inserts, zero duplicates on second insertion, second-batch failure and rollback leaving no orphan URLs; database-level smoke only |
| Shipped SQL v87 in Python CI | **Authored, NOT EXECUTED here** | `python scripts/check_web_discovery_migrations.py` includes actual migrations, 4096-link batch insert, duplicate suppression, failure rollback, reversible schema |
| Atomic large receipt and precise insertion counts | **Rust tests authored, NOT EXECUTED** | `five_thousand_links_from_one_response_are_chunked_and_exactly_deduplicated`, `failing_late_chunk_rolls_back_every_child_and_parent_receipt` |
| Real loopback HTTP root with 4096 anchors | **Rust integration test authored, NOT EXECUTED** | `large_real_loopback_page_keeps_all_scoped_links_not_just_first_2048`: after exactly one GET, 4096 links are queued and the scan pauses |
| Read-only form action exclusion | **Rust regression test authored, NOT EXECUTED** | `resumable_get_queue_extracts_thousands_of_links_from_a_single_page` |
| Cargo fmt/clippy/test, npm typecheck/test/build | **NOT EXECUTED** | No local Rust or project dependencies |
| Windows packaged binary, Chromium and real 200k/2m network site | **NOT EXECUTED** | Platform/runtime unavailable |

Validation commands for the configured CI/desktop runner:

```bash
python scripts/check_web_discovery_migrations.py
cargo fmt --all -- --check
cargo test -p codetwin-core web_discovery_queue -- --nocapture
cargo test -p web-security-testing resumable_get_queue_extracts_thousands_of_links_from_a_single_page -- --nocapture
cargo test -p codetwin-desktop large_real_loopback_page_keeps_all_scoped_links_not_just_first_2048 -- --nocapture
cargo clippy --workspace --all-targets -- -D warnings
npm run typecheck && npm run test && npm run build
```

No unlimited-page, 100% website coverage, source review success, compiled binary or passing GitHub Actions result is claimed here.

---

## Milestone 7 validation (2026-11-13)

| Check | Result | Evidence |
|---|---|---|
| Synthetic SQLite 100k delayed + 1 ready | **PASS (equivalent schema)** | Local Python SQLite 3.46.1, 15 samples: old median 8.6986 ms, indexed median 0.0022 ms; planner used `idx_web_discovery_retry_due` and `idx_web_discovery_ready`; actual SQL `UPDATE ... RETURNING` claimed exactly the eligible row |
| Retarget existing stacked PR #402 onto merged #400 | **DONE** | PR #400 merged 2026-11-13 03:52:58 UTC; PR #402 base now `main`, mergeable but CI remains non-green |
| Shipped SQL v83–v88 Python smoke | **Updated, NOT EXECUTED here** | `python scripts/check_web_discovery_migrations.py`; includes fixed post-close bug, planner assertions, due/fresh/nonpositive legacy scheduling and reversible v88 migration |
| Rust retry and cancelled-scan regressions | **Authored, NOT EXECUTED** | `cargo test -p codetwin-core claim_skips_large_future_retry_backlog`, `due_retries_are_claimed_before_fresh_items_without_starvation`, `nonpositive_legacy_ready_timestamp_is_not_stranded`, `indexed_queue_still_respects_cancelled_scan_and_scope_isolation` |
| Reproducible performance harness | **Authored, NOT EXECUTED from repo checkout** | `python scripts/benchmark_web_discovery_claims.py --rows 100000 --samples 25`; uses actual shipped SQL, verifies both index query plans and the atomic claim |
| Cargo, frontend, Windows binary, actual browser+HTTP scan | **NOT EXECUTED** | Toolchains and Windows desktop unavailable here; stacked CI has failed before runner steps |

**Release gates:** Run the shipped Python smoke and benchmark; `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace`; frontend typecheck and build; physical Windows packaged binary; authorized loopback browser-to-HTTP workflow. Verify queue depth/fairness with realistic failure distributions, and do not mistake a SQLite microbenchmark for unlimited website crawling.

---

## Milestone 8 validation (2026-11-13)

| Check | Status | Evidence and caveats |
|---|---|---|
| GitHub CI failure diagnosis | **CONFIRMED job-start blocker** | Run 43363089298: 4 jobs, no runner ID/name, `steps: []`, 0 ms billable Ubuntu/Windows. Cause is unknown; inspect GitHub UI annotations and private-repo Actions policies/billing before assuming source failure |
| Query-bearing passive finding identity | **Rust unit regression authored, NOT EXECUTED** | `passive_finding_references_must_redact_lease_query_values`: raw query finding rejected, query-free target accepted, exact queue URL retained |
| Passive metadata allowlist | **Rust unit regressions authored, NOT EXECUTED** | `passive_metadata_allowlist_excludes_unknown_sensitive_fields`, `malformed_passive_metadata_does_not_persist_unvalidated_strings` |
| Query-bearing live loopback HTTP | **Rust integration regression authored, NOT EXECUTED** | `real_loopback_passive_finding_and_evidence_redact_query_values`: 2 safe GETs, findings/evidence omit query/body/header data |
| Rust compilation and frontend typecheck | **NOT EXECUTED** | Local cargo/rustc absent; GitHub Actions jobs never started; source-level review is not compiled evidence |
| Global database/report query privacy | **NOT COMPLETE** | Raw URLs remain in private job/endpoint records; legacy data and aggregate exports need separate review |

Exact CI failure details and operator actions: `docs/qa/GITHUB_ACTIONS_RUNNER_STARTUP_BLOCKER_2026-11-13.md`.

After hosted runner allocation works, run `python scripts/check_web_discovery_migrations.py`, `cargo fmt --all -- --check`, `cargo check --workspace --all-targets --locked`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `npm ci`, `npm run typecheck`, `npm run test` and `npm run build`. Confirm behavior in a packaged Windows build with a local authorized site, not with arbitrary Internet targets.

---

## Milestone 9 report privacy and detail-integrity verification (2026-11-13)

| Validation | Status | Evidence |
|---|---|---|
| JSON export redacts stored query/auth/response metadata | **Rust test authored, not executed** | `shareable_json_and_markdown_exports_hide_legacy_query_values_without_data_loss`; covers target/scope JSON, endpoint URL/redirect, legacy finding URL, request Authorization metadata, response Set-Cookie/body excerpt, exact private-record retention |
| Markdown export redacts URLs and nested JSON | **Rust test authored, not executed** | Same persistent fixture and `web_report_redaction::tests::markdown_literal_urls_and_encoded_json_are_redacted` |
| Relative route/redirect query sanitization | **Rust test authored, not executed** | `web_report_redaction::tests::relative_route_templates_never_export_query_values` |
| 205 endpoints / 501 findings | **Rust test authored, not executed** | `capped_report_details_disclose_true_totals_and_severity_summary`: expect Markdown 200/205, JSON findings 500/501, full severity low=501 |
| Full export or encryption of raw queue/database URLs | **Not implemented** | Report detail windows remain bounded and database records remain exact; all-data export and at-rest protection are separate tasks |
| Cargo, Python migration smoke, npm and Windows Chromium physical testing | **Not executed in this environment** | GitHub hosted runners failed before steps, and no local rustc/cargo available |

Required checks on a functioning CI/Windows runner:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test -p codetwin-core shareable_json_and_markdown_exports_hide_legacy_query_values_without_data_loss -- --nocapture
cargo test -p codetwin-core capped_report_details_disclose_true_totals_and_severity_summary -- --nocapture
cargo test -p codetwin-core web_report_redaction -- --nocapture
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python scripts/check_web_discovery_migrations.py
npm ci && npm run typecheck && npm run test && npm run build
```

Perform report-export inspection using **only synthetic/owned fixtures**, then verify the authorized Windows app workflow. Source code tests are not a substitute for executed passing results.

---

## Milestone 10 local handoff — complete JSONL export

| Gate | Current evidence |
|---|---|
| All persisted endpoint, finding, evidence and source-link details | **Implementation committed; Rust test authored but not executed**: `full_jsonl_streams_every_persisted_record_beyond_preview_caps` verifies 512+512+1 rows and final manifest/complete |
| SQLite snapshot and export count reconciliation | **Code committed, not compiled**; full JSONL stream validates per-type totals against a consistent read transaction |
| Disk-full, partial file cleanup and no false completion | **Code committed; Rust failure-injection test authored**: `jsonl_writer_failure_never_writes_completion_receipt_or_changes_database`; desktop async writer removes temporary file before surfacing errors |
| JSONL schema, count/marker/URL validation | **Python implementation and tests authored, not yet run from repo checkout**; run `python -m unittest scripts.test_verify_web_security_jsonl -v` |
| Windows packaged browser and end-to-end scanning | **NOT EXECUTED**; script can build packages but real browser/target fixtures require the user's machine |
| GitHub hosted CI | **FAILED BEFORE JOB STEPS on prior stacked PRs**; check current run's allocation separately |

### Local Windows validation

Checkout the integration branch rather than `main`, which does not yet contain all stacked drafts:

```powershell
git fetch origin
git switch -C web-security-validation origin/streaming-complete-security-exports
pwsh -File scripts/validate-web-security-local.ps1
# Optional, after Windows Tauri/Chromium prerequisites are installed:
pwsh -File scripts/validate-web-security-local.ps1 -BuildWindowsPackage
```

After exporting an authorized synthetic scan with **Export Full JSONL**:

```powershell
python scripts/verify_web_security_jsonl.py "C:\\path\\to\\codetwin-security-report.jsonl"
```

Expected last line: `{"type":"complete", ...}` with exact written counts. The value `website_coverage_complete` may correctly remain `false` due to unvisited, failed, skipped, omitted or undiscovered scope. Validation records from the PowerShell script appear in `local-validation/` with an explicit `physical_browser_testing_completed: false` until real physical tests are manually documented.

**No claim of 100% end-to-end website security is supported until runtime verification on a controlled target, CI and clean Windows packaging pass.**
