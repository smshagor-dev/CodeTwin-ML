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
