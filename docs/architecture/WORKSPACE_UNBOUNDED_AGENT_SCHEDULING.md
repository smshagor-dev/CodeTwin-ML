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

## Large-project import and real percentage (implemented in this PR)

- Source discovery no longer has a five-level directory depth ceiling; generated
  dependency/build directories are pruned before descent. Discovery runs on a
  blocking worker instead of freezing the desktop UI.
- Default source indexing no longer has the legacy **20,000 source files**,
  **256 MiB total source** or **120-second total** rejection thresholds.
  Optional explicit test-only resource limits still enforce fail-closed behavior.
- A first pass counts eligible source files without keeping all pathnames in
  memory. Only after that count is known does the user see a **determinate**
  percentage. During discovery, the UI is indeterminate and shows discovered
  eligible file count. A second pass parses files and reports processed/total
  in actual source-file units, including current relative path.
- Progress updates are emitted from the Rust worker as
  `project-index://progress` and consumed by Workspace, Projects and the
  shared desktop header/status bar. Cancellation is checked in both passes.
- The UI displays at most **99%** until SQLite persistence succeeds, then
  **100%**. A failed or interrupted import never reports a completed import.
- Skipped files and parse errors are explicitly reported after import; completed
  indexing is not equivalent to verified SAST or model review.
- **Known limitation**: the legacy source-indexer still constructs an
  `IndexResult` in memory before a single large SQLite persistence
  transaction. Although the fixed project count/byte/time caps are removed,
  extremely large trees can still hit RAM, disk, filesystem, SQLite or parser
  limits. The required follow-up is streaming, durable per-batch indexing and
  checkpointed database writes. Per-file parser size protection (5 MiB) also
  remains, with visible skip metrics.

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

## Scope of the first PR

Implements index traversal, Workspace visibility, honest naming, and a
regression test for 517 files. The distributed/restartable full-scan runtime
above is still a required next engineering milestone; none of its guarantees
should be claimed from the first PR.
