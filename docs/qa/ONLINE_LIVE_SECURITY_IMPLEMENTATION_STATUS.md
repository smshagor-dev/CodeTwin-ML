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

---

## Milestone 3 — Anonymous Chromium to durable HTTP handoff (stacked draft)

**Code implemented; full Rust/Windows/browser execution not verified.**

Browser-supervisor `GET` results can now feed the disk-backed HTTP discovery queue through an **explicit opt-in** on the Autonomous Pentest page. This mode is limited to browser exploration **without an identity/workflow contract**. Existing authenticated/contract-based browser assessments preserve their previous behavior. Existing autonomous passive scanner mode is unchanged when the handoff checkbox is off.

Work in this branch:
- Source `browser::BrowserReport.seeds` is generated only by the controlled Chromium/Rust transport. The handoff accepts only GETs whose exact URL is unchanged by the browser evidence redactor, has no query values and remains within the authorized target origin/scope. Post/redirect/mutating, query-bearing, dynamic-user and external URLs are withheld.
- `WebDiscoveryQueue::attach_anonymous_browser_gets` writes deduplicated URL seeds and exact browser-session provenance in a **single SQLite transaction**, before the existing local HTTP queue worker is launched.
- Reversible v84 schema records a linked autonomous browser session, total candidate count, accepted/rejected/duplicate counts, and incomplete browser exploration. Rejected candidates become explicit coverage gaps, not invisible success.
- Runtime handoff stores the resulting web scan ID in the autonomous report. The Autonomous and Workspace Web Security pages display queue status, provenance, withheld candidates and limitations.
- Dependency-free `scripts/check_web_discovery_migrations.py` loads actual shipped migration v83 and v84 SQL and verifies counters, GET-only provenance, FK cascade and rollback; integrated into the Python CI job.
- Rust regression tests added for safe-url privacy, browser origin provenance, duplicate/sensitive filtering, and in-process handoff. Browser seed cap at 500 is an explicit partial-coverage condition.

Important limitations:
- This is **Chromium discovery → resumable HTTP discovery**, not a completed unified vulnerability-testing pipeline. The anonymous durable queue does not yet run active security probes, authenticated principal comparisons or server-side business invariants.
- No automatic replay of credential-bearing or state-changing requests; restart recovery remains approval-gated.
- The original browser 500-seed, 50-page and bounded HTTP budgets remain. No claim of unlimited pages, no 200k/2M throughput benchmark, no completed Windows build.
- PR #400 and #402 must be validated and merged/rebased first.

Follow-up priorities: trustworthy passive-finding persistence inside queued HTTP execution; browser/HTTP evidence correlation; benchmarked pagination for very large scopes; physical Windows acceptance and CI runner repair.
