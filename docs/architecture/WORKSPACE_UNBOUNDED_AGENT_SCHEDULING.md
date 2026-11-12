# Workspace-first, project-size-independent agent orchestration

## Product contract

Workspace is the single operational entry point for discovery, indexing, agent
assignment, execution, reports, remediation, and verifiable coverage.

**No hard ceiling on project-wide file or line counts.** A two-thousand-file
project and a two-million-line project use the same workflow. A bounded batch
size, model context, RAM allotment, request budget, or time quantum is a
**per-work-unit safety guard**, never a project-wide completion condition.
Disk space, hardware limits, execution permissions, and unsupported file
formats remain real constraints and must be reported accurately.

Page counts are not file counts or lines of code. Product metrics must present
all three separately; files in the persistent index are not equivalent to files
successfully examined by each analyzer.

## Current state (initial visibility milestone)

- The source index is exposed to Workspace and Code Analysis with keyset-paged
  SQLite reads; no 500-file *total* ceiling is imposed by these views.
- The scope browser uses 100-file pages and Code Analysis uses 250-file pages.
  These values bound client memory; users can traverse the entire index.
- The one-click Workflow button is explicitly labeled **Review indexed
  evidence**. It assigns read-only workflow roles but does not run a fresh,
  exhaustive line-by-line scan. A completed review is not a completed audit.
- This first milestone does **not** remove executable analyzer limits or
  implement a durable large-project work queue.

## Streaming large-project import (current PR implementation)

- Tauri Project Import / Re-index / Full Rebuild use the new streaming
  `ProjectIndexService::index_project_with_progress` path. The legacy synchronous
  library `index_project()` API is preserved for compatibility and is **not
  yet** switched to streaming.
- Source discovery counts eligible files without retaining a list of all paths;
  source parsing then emits one `StreamEntry` at a time. Each 16-file batch
  is stored in SQLite `source_index_stream_files`, with parser observations
  serialized as bounded per-file payloads.
- Database schema v64 records the unfinished import's run id, path identity,
  parser fingerprint, rebuild mode, generation and staged file hashes. On
  restart or explicit resume, a new generation verifies every encountered hash
  and reuses only matching staged receipts. Removed files from an interrupted
  pass are excluded.
- Promotion reads staged files in 16-row SQLite pages, rehashes source content,
  and applies the complete new index in a single transaction. A failure during
  promotion rolls back all changes to the live index, leaving the checkpoint
  available for a later attempt.
- Imports, route-handler binding and graph node/edge construction now have
  **paged SQL execution paths** within the streaming promotion; they do not
  collect all files, symbols, imports or routes in project-wide in-memory
  vectors/maps.
- Project discovery runs on a background worker and no longer stops at five
  directory levels. Generated vendor/build directories remain excluded.
- Default project-wide **20,000-source-file**, **256 MiB source** and
  **120-second** index thresholds were removed. The 5 MiB per-source-file
  parser guard remains; skipped files and parse errors must be reported.
- Rust worker sends `project-index://progress` notifications. Discovery is
  indeterminate, source parsing represents 0–80%, durable promotion 80–99%,
  and **100% only after a completed SQLite commit**. Workspace, Projects and
  the desktop header show progress. Projects offers **Resume import** when a
  persisted checkpoint exists.
- Added regression coverage for count-bounded default removal, 517-file
  progress, interrupt/resume, stale hash rejection, atomic failure behavior,
  incremental unchanged files, deleted files, import edges and cross-file
  graph integrity.

### Remaining engineering and validation limitations

- **No completed benchmark** on a real 20,000+ file / million-line codebase
  yet; new tests were added but CI execution is unavailable. Keep the PR in
  draft until Rust and desktop tests, Windows UI and real large-directory
  checks pass.
- The legacy non-progress synchronous `index_project()` path still holds an
  `IndexResult` in memory. It must be migrated separately without breaking
  compatibility tests.
- Although per-file parsing and DB promotion use bounded pages, large source
  files, symbol-heavy single files, SQLite WAL growth, disk capacity and
  filesystem stability remain practical limits. A full source tree can never
  be promised to fit any physical disk regardless of free space.
- A single final SQLite transaction preserves atomic visibility but can write
  a large WAL and must be profiled with real workloads. Promoting in smaller
  independently committed transactions would need versioned visibility / MVCC
  before it could preserve current readers' consistency.
- Unsupported languages, generated directories and files over the parser guard
  are excluded from parsed coverage; a project being registered must never
  be confused with exhaustive source analysis.
- Native autonomous review and security-analysis caps belong to issue #395:
  no full 2-million-line **AI security audit** is implied by project import.

Existing limits that must be replaced before claiming full coverage:

- `assessment_jobs.rs`: maximum 2,000 indexed files per review,
  a 32 MiB total snapshot input budget, and finite time budgets.
- `native_agents.rs`: 2,000-file maximum for one existing review.
- `security_analysis.rs`: maximum 20,000 active files per SAST run,
  per-file size/unsupported-language exclusions, and partial-coverage output.
- `quality_analysis.rs`: bounded symbols and graph edges.
- `query_service.rs`: historical list/search query limits of 500 results;
  these can remain for **per-page** calls but must not truncate aggregate
  audit/coverage calculations.
- `specialist_workers.rs`: normal evidence review reads a bounded snapshot of
  existing findings; it does not independently invoke full analyzers.

## Required execution architecture

1. **Discovery + scope manifest.** Persist a source tree identity, index run
   id, per-file hashes and exclusion reasons. Record all eligible files and
   unknown/unsupported files. Use a stable snapshot, not a mutable path-only
   cursor, so reindexing invalidates stale work.
2. **Persistent chunk queue.** Partition eligible files into small,
   deterministic batches (start with 128-512 files per batch; adapt to byte
   size and model context). Persist one row per batch, source digests,
   stage, lease/heartbeat, retries, and a checkpoint cursor. Never require all
   files or all tokens in memory at once.
3. **Automatic agent assignment.** Dispatch the right registered reviewer
   for each batch based on file language, source framework, vulnerability
   class and prior evidence: indexing/source mapping, SAST/secrets, dependency
   and configuration, tests, cross-file relationship review, optional local
   model reasoning, evidence verification, and remediation planning.
   The operator selects authorized capabilities; agents cannot self-grant
   execution, network or file-write permissions.
4. **Resource-aware scheduler.** Use capped CPU/RAM/model-context **per
   running worker**, and dynamically limit concurrency by actual system
   memory/CPU usage. Pause/resume and shutdown must preserve progress.
   Failed batches are retried with bounded backoff, quarantined after repeat
   failure, and never counted as inspected.
5. **Cross-batch synthesis.** Validate findings by hash-bound source
   references. Cross-file and cross-module issues need a second pass over the
   dependency graph; source-file batch completion alone is insufficient.
6. **Evidence and coverage.** Store the source manifest hash, attempted,
   analyzed, skipped, failed, stale and unverified counts **per stage**.
   A 100%-complete state requires every required stage to settle and its
   scoped coverage to pass verification. Partial and unsupported coverage
   must remain visible, not be reported as a clean scan.
7. **UI and report.** Workspace owns progress, active agents, per-batch
   state, exact file/line coverage, findings, evidence, elapsed time, calibrated
   ETA, pause/resume/cancel, replay and export. The other tabs are optional
   drill-downs on the same persisted state.

### Suggested state transition

`discovered → indexed → queued → assigned → analyzing → verifying → settled`

Terminal states per batch: `verified`, `partial`, `failed`, `skipped`,
`cancelled` and `stale`. A global run is `completed` only if all required
batches and cross-file verification are successful; otherwise it is `partial`,
`failed`, or `blocked` with explicit reasons.

### Meaningful metrics, not decorative 100%

| Metric | Ground truth |
| --- | --- |
| Files in scope | Stable indexed scope manifest |
| Files analyzed | Completed analyzer receipts, not indexed count |
| Source lines analyzed | Verified file ranges actually passed to an analyzer |
| AI files / tokens | Real local or cloud inference receipts |
| Agents | Registered roles with durable assigned/running/settled state |
| Unchecked | Eligible minus verified, with reason for exclusions |
| ETA | Calibrated from recent stage throughput, or “calculating” |
| Completion | All mandatory scoped stages and cross-file verification |

## Verification checklist for the full implementation

- Index and browse more than 500 and 2,000 files without trimming the total.
- Create a fixture with more than 20,000 active files and confirm that a
  **full** audit uses multiple batches rather than failing or silently
  sampling the first 20,000.
- Resume a killed process from its checkpoint without skipping or duplicating
  completion receipts.
- Modify source files during a run: stale hashes invalidate affected batches.
- Inject disk exhaustion, model timeout, parse errors, unsupported language,
  cancellation, and worker crash; each yields visible incomplete coverage.
- Validate cross-file vulnerabilities whose related files land in different
  batches.
- Run on low-memory and CPU-only machines with bounded worker concurrency;
  verify no unconstrained in-memory materialization.
- Compare file and line counts against the manifest and ensure a new run
  reports 0 files analyzed until evidence exists.
- Confirm that one-click evidence review and full fresh audit cannot share
  an ambiguous `Complete` label.

## Progress of the implementation

Implements indexed-file visibility, streaming source import with SQLite
checkpoint/recovery and atomic final promotion. The unlimited-source corpus
**agent security audit**, resource-aware AI scheduling, line-by-line coverage
receipts and cross-batch security verification remain in issue #395.
