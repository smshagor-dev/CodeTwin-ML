# Online Live Security Implementation Status

Updated: 2026-11-13 (read-only baseline: `20cb419363d828e2266b51b5067ff3405b155d17`)

## Website coverage integrity (first development slice)

**Code implemented, Rust/Windows execution not verified.** This branch introduces:
- `ScanCoverage` with distinct discovered, visited, failed, skipped, pending URL counts, truncated response counts and request-budget exhaustion.
- A conservative coverage verdict. HTTP budget exhaustion and known unvisited work cannot be presented as complete observed-scope testing.
- Reversible SQLite v82 migration and persisted `WebScanCoverageRecord`.
- Transactional terminal completion with coverage receipt. A failed receipt prevents a successful terminal transition.
- Coverage query via Tauri, a desktop Partial Coverage display, and coverage details in JSON/Markdown reports.
- Loopback HTTP and SQLite persistence/report regression tests (authored, not executed in this environment).

**Limitations that are still open:**
- No durable per-URL task queue or restart resume yet. Counters are persisted at terminal execution, not continuously for every discovered URL.
- Browser exploration and HTTP scanning still have separate entrypoints.
- Existing hard budgets, source-route limits, OpenAPI discovery bounds, browser page/state caps, and UI list truncation remain.
- Evidence grading is not yet unified across browser, database, and business-logic engines.
- Current runner jobs fail before steps; CI cannot be interpreted as a source-code test failure or successful validation.
- No physical Windows desktop was controlled.

**Do not merge this draft without Rust compilation, loopback regression tests, migration upgrade/rollback tests and frontend checks.**

## Planned next work
1. Per-URL persisted inventory, durable leasing, and resumable queue.
2. Browser/HTTP correlated execution.
3. Large-site streaming and exact partial/coverage receipts for all bounded discovery stages.
4. Expanded vulnerability evidence, database and synthetic workflow tests.
5. Physical Windows acceptance, packaging and release verification.

---

## Milestone 2 — Durable resumable anonymous HTTP discovery (stacked draft PR #402)

**Status: implemented in source; Rust runtime tests NOT executed.** Base: PR #400 `website-coverage-integrity`; stacked branch `persistent-web-scan-queue`. This is not yet the complete unified security scanner.

New implementation:
- SQLite v83 reversible schema for per-URL queue, leases, retry backoff, durable per-URL receipts, trigger-maintained counters and deduplication.
- Native `WebDiscoveryQueue` with atomic work claiming, receipts plus discovered child insertion, lease-owner checks, expired-lease reclaim, pause/resume, restart recovery and cancellation.
- A real Rust `ScopedRequester` worker executes anonymous GETs locally; per-run rate/request budgets remain enforced and additional URL batches require explicit operator resume.
- A second, clearly labeled mode in the existing scan dialog: **Resumable HTTP Discovery**. The UI displays running, queued, leased, completed, failed and skipped outcomes. Resume requires renewed authorization.
- Completion and v82 observed-scope coverage receipt are committed together; failures, truncated responses, depth-skipped and omitted links prevent complete coverage claims.
- Automated Rust regression tests authored for stale ownership, crash recovery, cancellation, form-action safety, URL secrecy, and 20,001 synthetic URLs (no network traffic in bulk test).

**Explicit limitations**: no live authenticated or state-changing replay; no active vulnerability probes in this mode; no real Chromium integration; no automatic reauthorization; no physical Windows run; no compile validation; no 200k/2M throughput measurements. Pausing is cooperative and in-flight read-only GETs may complete before the worker stops. Existing standard scanner remains separate.

**Changed paths**: `web_discovery_queue.rs`, migration `0083_web_discovery_queue*.sql`, `db.rs`, `lib.rs`, `web_discovery_commands.rs`, `main.rs`, discovery extractor, React dialog/panel/API/types.
**PR**: https://github.com/smshagor-dev/CodeTwin-ML/pull/402
**GitHub base dependency**: https://github.com/smshagor-dev/CodeTwin-ML/pull/400

Next: full Rust/Windows validation and fixes; controlled browser/HTTP co-scheduling; keyset-paginated endpoint inventory; 200k/2M synthetic measurements; broader verified test coverage.
