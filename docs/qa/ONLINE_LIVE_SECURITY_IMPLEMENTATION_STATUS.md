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

---

## Milestone 4 — Durable passive HTTP findings and redacted evidence (stacked draft)

**Status: implemented in Rust source and SQLite v85, but Cargo/Windows builds have not executed.** Depends on reviewable PR #403, which depends on PRs #402 and #400.

- The existing non-destructive `web_security_testing::passive::analyze_response` is reused by the real `ScopedRequester`-backed queued HTTP GET worker. It evaluates actual response status, headers and a bounded body. No mutation, SQL-injection payloads or authentication bypass tests are added to this mode.
- A new `WebDiscoveryPassiveEvidence` payload passes the actual endpoint, passive `WebFindingInput`s and `WebEvidenceInput`s into `WebDiscoveryQueue::acknowledge_with_passive_evidence`.
- The leased URL receipt, child URL discovery, endpoint, deduplicated findings and evidence are written **inside the same SQLite transaction**. If validation or any insertion fails, all writes roll back and the lease remains available for recovery.
- Evidence metadata excludes raw response bodies, body excerpts, full headers (including Set-Cookie), and query parameter values. The original body SHA-256, status, elapsed time, content type and truncation flag remain for review. Individual findings retain their `Potential`/`Likely`/ `Confirmed` classification from the existing passive analyzer, not upgraded to confirmed by a successful GET.
- Reversible schema v85 adds durable passive-analysis-required, checked-page and legacy-gap receipts, and trigger-maintained insert-only counters for **unique** findings and evidence. Legacy finished pages that were not passively analyzed prevent a new "complete" coverage claim after upgrade.
- Desktop Workspace and autonomous browser handoff views display checked pages, findings and evidence counts. Terminal web scan counters read SQLite receipts rather than inferred UI updates.
- Regression tests authored: invalid evidence JSON must roll back all endpoint/finding/child/receipt writes; replay cannot inflate counts; zero-finding pages receive durable checked receipts; legacy unreviewed pages stay partial; loopback HTTP test checks real finding persistence and that a synthetic sensitive body marker is never persisted as evidence.
- `scripts/check_web_discovery_migrations.py`, already wired into CI on PR #403, now checks real migration **v85** triggers, distinct counts, rollback and downgrade as well as v83/v84.

Known limitations remain: no actual Cargo/build/Windows validation in this environment; browser and active vulnerability testing have not been unified into an unlimited engine; the original bounded scope and per-run budgets remain. This implementation does not claim 100% completeness for unknown URLs.

---

## Milestone 5 — Database-backed URL inventory pagination (stacked draft)

This milestone adds an **unbounded persisted URL inventory with bounded per-page reads**, distinct from the request budget and crawler discovery limits. The desktop no longer needs to pretend that a 500-row endpoint list represents every discovered URL.

Implemented:
- New SQLite v86 `idx_web_discovery_inventory_page(scan_id,id)` index, reversible down migration and registered schema version.
- Core `WebDiscoveryQueue::inventory_page(scan_id,cursor,limit)`: **keyset ID > last_id**, frozen upper row-ID watermark, ordered bounded `LIMIT page_size+1` (page max 250 rows). No `OFFSET`, no loading all queued URLs. A new first page can include URLs inserted after an earlier snapshot.
- Rows include depth, lease/completion status, attempts, HTTP status, response bytes, truncation and anonymous Chromium provenance. Query values and common object identifiers are redacted before the renderer sees an URL; the private SQLite worker still holds exact scoped URLs.
- Dedicated Tauri read-only `list_resumable_web_inventory` IPC, typed React API, responsive paged Workspace Web Security UI, next/previous/reset/refresh and **indexed jump-to-row-ID** controls, and progress measured **only over currently known inventory**. The full website or undiscovered routes are not claimed covered.
- Rust regression cases authored for malformed/stale cursors, cross-scan isolation, browser source provenance, 500+ queued rows with bound 250, and snapshot behavior during late URL insertion. `scripts/check_web_discovery_migrations.py` now exercises **shipped v83-v86 SQL**, keyset query plan/index, growing 20,003 URL inventory and downgrade.

**What does not change:** Browser seed cap (500), per-HTTP-response link cap (2048), configured request/depth budgets, explicit scan authorization, pause/resume gating, and CPU/network throughput limits. New URLs are limited to 16 KiB **per URL** to prevent oversized individual rows; this is not a global URL-count cap. The UI can page arbitrarily many stored rows, but this milestone does NOT make arbitrary websites instantly scannable or guarantee ingestion of millions of unique URLs. Existing `list_web_security_endpoints` still has its original 500-row view for the older scan mode; this new table reads the separate persistent queue directly.

Acceptance requires real Cargo/TypeScript/Windows tests. Earlier stacked PRs #400, #402, #403 and #404 are not yet validated or merged.

---

## Milestone 6 — Bulk URL ingestion without the old 2048-link cutoff (stacked draft)

**Implemented, not yet compiled or release validated.** Base branch is `web-inventory-pagination` (PR #405); underlying drafts #400, #402, #403 and #404 are required.

### What changed
- The explicit 2,048-child URL cutoff was removed from the queue receipt and read-only HTTP worker. Every safe in-scope link that fits the response's total URL-byte budget is now eligible for persistence.
- One URL response is still bounded: individual canonical URL length ≤16 KiB; combined per-response candidate URL length ≤32 MiB; the network response itself is bounded by the owner's `response_limit_bytes`. Invalid/out-of-scope/credentialed URLs are not automatically fetched. Exceeded candidates are counted as `omitted_links`.
- URL insertions now use **fixed 256-row JSON1 batches** with a constant two-parameter SQLite statement. `ON CONFLICT(scan_id,url) DO NOTHING` deduplicates already known links. Every batch is committed with the parent lease acknowledgement, passive endpoint/finding/evidence and coverage counters in one SQLite transaction. A late-batch failure rolls back earlier successful inserts and the parent receipt together.
- Reversible SQLite v87 counters: `candidate_links`, `inserted_links`, `duplicate_links`, `ingestion_batches`. These distinguish new inventory growth from repeated anchors and report actual persisted work.
- UI: Workspace Web Security, anonymous Chromium handoff and paged inventory show inserted/duplicate/batch counts alongside honest observed-scope progress.
- Rust regressions authored: 5,120 unique links + duplicates/self-link from a single response, 300-link late-batch rollback and retry, failed-response no fake new URLs, actual local HTTP page with 4,096 hrefs staying queued after the one-GET budget, and 4,096-link HTML parser refusing POST form actions.
- Python migration CI smoke extended to load **shipped v83–v87 SQL**, insert 4,096 URL children in 256-row chunks, reject duplicates, roll back a failing second chunk and downgrade v87. Earlier 20,000-row keyset inventory coverage remains in the same CI script.

### Not yet solved / no unsupported completion claims
- This does not automatically crawl pages after the configured request budget is exhausted. Explicit owner reauthorization remains necessary to resume.
- Browser-only discovery still has its own finite seed/page caps; this change concerns the passive HTTP link queue, not unlimited Chromium observation or automated active penetration tests.
- No Rust compiler or Windows desktop is available in this coding environment; no compiled end-to-end or 2-million-URL performance result exists.
- Merging the stacked draft requires Rust tests, actual local HTTP/Chromium/Windows integration and CI results, not only a source diff or equivalent SQLite smoke.

---

## Milestone 7 — Indexed ready/retry scheduling and queue-claim profiling (stacked draft)

**Source implemented; Rust/Windows validation still required.** This branch stacks on `batched-web-link-ingestion` (PR #406). PR #400 is already merged into `main`; PR #402 was retargeted to `main`. Remaining drafts #402–#406 still require review.

- New **SQLite v88**, reversible partial covering indexes:
  - `idx_web_discovery_retry_due(scan_id,next_attempt_ms,depth,id)` on queued retries with positive retry timestamps
  - `idx_web_discovery_ready(scan_id,depth,id)` on queued URLs with nonpositive retry timestamps
- The worker's existing **atomic UPDATE ... RETURNING** now picks the earliest eligible due retry first (to prevent retry starvation), otherwise the next fresh/nonpositive queued URL by depth and row ID. Parent `web_discovery_runs.status='running'` and item status are still checked as part of the write. Stale leases and cancelled scans remain protected by existing ownership checks.
- This avoids walking long prefixes of future-dated retry rows when a new eligible URL is ready. It changes scheduling order for due retries, not owner authorization, request budgets, active probing or crawler scope.
- Rust regressions authored for 2,000 future-dated items, a due retry outranking fresh links, legacy negative timestamps, scan isolation and cancellation.
- Fixed a **real CI smoke-script bug**: it attempted to query a closed SQLite connection. The Python script now loads shipped **v83–v88 migrations**, checks both partial indexes with `EXPLAIN QUERY PLAN`, tests atomic claim of due/fresh/legacy-ready items, verifies cancellation blocks claims and confirms downgrade removes the indexes.
- Added `scripts/benchmark_web_discovery_claims.py`, a reproducible, SQLite-only microbenchmark with configurable row and sample counts. It uses shipped v83/v88 schema, verifies index plans and runs the real atomic lease SQL. It is not a live network or packaged desktop benchmark.

A local equivalent-schema SQLite 3.46.1 fixture with **100,000 future retries and one eligible URL** gave median candidate selection **8.6986 ms old** versus **0.0022 ms new** across 15 samples on this execution container. This is a narrowly defined in-memory synthetic measurement, not end-to-end throughput or a speedup guarantee. No Cargo/rustfmt/Windows runtime was available.

---

## Milestone 8 — passive finding/evidence query privacy and CI startup triage (stacked draft)

New branch `passive-evidence-privacy-guards` stacks on #407. Earlier stacked drafts remain open. The change is **scoped to findings and new passive evidence**, not an assertion that all internal URL storage/report exports are redacted.

- The privileged HTTP discovery queue continues to persist the exact scope-approved GET URL for retry identity/deduplication. Separately, `passive_report_url` removes query parameters, fragments and URL credentials from finding `target` and `endpoint_url` values.
- `acknowledge_with_passive_evidence` checks that the finding's sanitized target and endpoint match the current leased GET URL after deterministic redaction, rather than accepting raw query-bearing finding metadata. The full private endpoint record remains tied to the leased URL.
- Response evidence metadata now uses an explicit **allowlist** of numeric status/elapsed time/bytes, validated MIME, 64-digit SHA-256 digest and truncated boolean. This replaces the previous remove-two-known-keys strategy; future unreviewed analyzer output such as headers, raw body, cookies or new response snapshots cannot enter those evidence JSON fields.
- Added Rust regression tests for query-bearing leases, failure atomicity, original URL retention in the private queue, credential stripping, malicious unknown metadata fields, malformed response metadata and actual loopback HTTP analysis of a URL with a sensitive query value.
- Added [specific CI runner startup diagnosis](GITHUB_ACTIONS_RUNNER_STARTUP_BLOCKER_2026-11-13.md): GitHub Actions CI run 43363089298 on private repo failed before any job steps with no runner allocated (0 ms billable runtime). That outcome neither passes nor compiles the Rust/TypeScript source.
- **Known privacy gap, deliberately not disguised:** historical database rows, the exact `web_discovery_items` queue, `web_security_endpoints` records and report endpoint inventory can still contain query values. This milestone does **not** encrypt the queue, redact every exported report field, or sanitize previously saved findings. A separate migration/report-export privacy review is required before claiming all URL query data private.

Build/test status: code and Rust tests committed, but no Rust compiler, Windows runtime, or working GitHub-hosted runner available here. Do not label release ready.

---

## Milestone 9 — redacted shareable security-report exports (stacked draft)

Branch `redacted-security-report-exports` builds on PR #408; earlier #402–#408 remain stacked. **Code authored and committed; Rust execution still blocked by unavailable runner/toolchain.**

**Implemented:**
- New private `web_report_redaction` module. Export-only JSON sanitizer recursively strips HTTP(S) URL query values, fragments and credentials, including inside historical `scope_json`, `config_json`, authentication metadata and serialized request/response evidence. Recognized sensitive JSON key values (tokens, passwords, cookies, session identifiers, authorization, headers/body excerpts) are masked; URL query values in relative route templates and redirect locations are also omitted.
- `AuthorizedWebSecurityStore::generate_report` now sanitizes a **copy** before JSON serialization. Markdown export sanitizes embedded JSON, source route templates, stored evidence JSON and HTTP URL literals in report text; the underlying `web_security_scans`, `web_security_endpoints`, `web_security_findings` and private resumable queue are not modified.
- Both report formats indicate privacy limitations: recognize that arbitrary free text, filenames and legacy metadata may still require human review before external sharing. No blanket assertion of leak-proof exports or encrypted database storage.
- Corrected another existing coverage ambiguity: report details use existing bounded APIs (JSON first 500 endpoint/finding rows; Markdown first 200 endpoints and 500 findings). JSON now exposes `export_detail_coverage` showing included/total counts and truncation booleans; Markdown states the exact stored/listed counts and marks partial detail exports.
- Finding severity summary is now computed over **all persisted findings with a single SQL aggregate**, not only the first 500 exported records. Report header uses actual persisted finding count, not the truncated `findings.len()`.
- Added Rust unit tests for credential/unknown-query redaction, nested JSON and historical evidence sanitization, relative route/redirect query redaction, and a persistence integration test proving raw private URLs remain intact while both export formats omit the marked query/evidence value. Added a 205-endpoint/501-finding fixture to verify transparent capped detail counts and exact severity totals.

**Limitations not resolved:** Stored records still contain full scoped URLs, shareable report redaction cannot automatically recognize every free-text secret, and report detail export remains bounded rather than streaming all rows. This does not imply complete coverage of undiscovered or skipped URLs. Existing CI shows jobs failing before a runner starts; all Rust tests and physical Windows/Chromium E2E remain unexecuted.

---

## Milestone 10 — Full streaming JSONL security exports and local validation handoff

**Code implemented, reviewable, but NOT compiled or Windows-verified in this environment.** New branch `streaming-complete-security-exports` stacks on PR #409. It is a local validation candidate, not a security certification.

- `AuthorizedWebSecurityStore::write_full_report_jsonl` emits a **complete known, persisted** scan inventory (endpoint rows, finding rows, evidence rows and source-to-endpoint links) as newline-delimited JSON through a borrowed `std::io::Write`. SQLite `query_map` yields one row at a time; no first-200/500 report-detail truncation and no giant report allocation is required. All four record types are read from one consistent SQLite transaction snapshot.
- JSONL begins with a versioned `manifest` containing scope/coverage, expected row counts and privacy limitations. A `complete` row with exact written counts is emitted **only if all records agree with the snapshot and every previous write succeeds**. The last row distinguishes **complete stored detail** from **complete website security coverage**; the latter can remain false even for a complete export.
- Every JSONL record, including historical JSON-in-string metadata, uses the same default export-time URL/query/credential redaction policy introduced in #409. This is not a guarantee against unrecognized arbitrary secrets in free text; review before distribution.
- A **separate async Tauri command** `export_full_web_security_jsonl` writes directly from an independent SQLite connection to a new temporary file with 64 KiB buffering, flushes and fsyncs it, and renames only on success. Failed/partial writes remove the temporary file; existing destination is not intentionally overwritten. The React Web Security panel offers **Export Full JSONL** with a busy state and a file-picker JSONL extension. The older JSON/Markdown preview/export flows remain bounded and unchanged.
- Rust regressions authored: 512 distinct URLs and 512 findings plus evidence with no detail truncation, correct manifest/completion counts, query redaction and unchanged private rows; a fault-injected `Write` that fails mid-manifest cannot emit a completion row or mutate stored scan state.
- Standalone Python `scripts/verify_web_security_jsonl.py` checks report lines and completion/count invariants in bounded memory. `scripts/test_verify_web_security_jsonl.py` tests missing completion, truncated line, count mismatch, nested query, credentialed URL and trailing data. CI Python job runs these tests **if/when GitHub Actions runner assignment is restored**.
- Windows PowerShell handoff script `scripts/validate-web-security-local.ps1` runs real migration smoke, Python verifier tests, Rust fmt/check/tests/clippy, npm install/typecheck/tests/build, a 100k deferred-retry SQLite benchmark and optional browser sidecar/Windows Tauri packaging. Logs actual per-step exits and marks physical browser testing NOT COMPLETE.

**Still dependent on local physical verification:** Rust toolchain and Windows Chromium runtime unavailable in this execution environment. CI historically fails before job steps are allocated. No external live site tested. This is full **stored-record export**, not a complete all-routes website crawl, free-text secret detector, indefinite monitoring agent, or completed Windows release.
