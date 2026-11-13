# CodeTwin-ML — Local Windows Physical E2E Validation Report

> Status: **IN PROGRESS** — this report is written incrementally during physical testing.
> Every verdict below is backed by actual command/execution evidence captured on this machine.
> Verdict vocabulary: **PASS** (physically tested, evidence) · **FAIL** (tested, reproduced defect) ·
> **PARTIAL** (incomplete/mixed) · **BLOCKED** (environment/tooling limit) · **NOT TESTED**.

## 0. Baseline under test

| Item | Value |
|---|---|
| Tested branch | `main` (fast-forwarded from `origin/main`) |
| **Exact commit** | `20cb419363d828e2266b51b5067ff3405b155d17` |
| Commit subject | `Merge pull request #399 from smshagor-dev/verified-scanning-integration` |
| Commit date | 2026-11-12 15:36:46 -0500 |
| Sync method | `git stash` (preserved local work) → `git switch main` → `git pull --ff-only origin main` |
| Working tree | clean except untracked `CodeTwin-ML/` (a pre-existing nested clone, left untouched) |

### PR status (corrects the task's assumption)
The task cautioned that PR #399 might still be a draft/unmerged. Verified via `gh`:

| PR | Title | State | Merged |
|---|---|---|---|
| #397 | Workspace: full-tree streaming secret scan + verified security stage | **MERGED** | 2026-11-12T20:27:29Z |
| #398 | Quality: SQLite-spooled full-graph analysis beyond symbol/edge limits | **MERGED** | 2026-11-12T20:27:50Z |
| #399 | Integration: three-stage resumable scanning, secrets, large-quality graph | **MERGED** | 2026-11-12T20:36:46Z |

All three are on `main` under test.

## 1. Environment (measured)

| Component | Value |
|---|---|
| OS | Microsoft Windows 11 Pro 10.0.26300 (64-bit) |
| CPU | 12th Gen Intel Core i5-12400F — 6 cores / 12 threads |
| RAM | 13.8 GB total, **2.5 GB free at session start** (tight for release builds) |
| Disk | C: 79.3 GB free · **E: 46.5 GB free** (repo + 25.2 GB `target/`) |
| Rust | rustc 1.97.1 / cargo 1.97.1 |
| Node / pnpm | node v24.16.0 / npm 11.13.0 / pnpm 11.10.0 |
| Tauri CLI | tauri-cli 2.8.4 |
| Go | go1.26.4 windows/amd64 |
| Python | 3.14.5 |
| Desktop control tooling | **No `computer-use`/`remote-devices` MCP available.** Only chrome-devtools (Chrome CDP). App is Tauri/**WebView2**. |

## 2. Test-project ground truth (measured)

Repo `E:\CodeTwin-ML` used as a real medium mixed-language workspace.
Excluding `target/`, `node_modules/`, `.git/`, and the nested clone:

- **2,966 files total**; by extension: 849 `.rs`, 244 `.sql`, 187 `.py`, 184 `.tsx`, 179 `.md`, 126 `.ts`, 96 `.php`, 90 `.json`, 70 `.toml`, 34 `.js`, 27 `.go`.
- `fixtures/` = 165 files across labeled labs: `p2-commerce-lab`, `p24-trace-lab`, `p25-laravel-lab`, `typescript-basic`.

## 3. Findings

### FINDING 1 — `main` does not compile (build blocker) — **FAIL**, fix applied on branch
- **Scenario:** `cargo tauri build --no-bundle` (frontend pre-built separately; `beforeBuildCommand` nulled via config patch) on commit `20cb4193`.
- **Result:** `error: could not compile codetwin-core (lib) due to 8 previous errors`.
- **Root cause:** `crates/codetwin-core/src/quality_analysis/spooled.rs` (added by PR #398) calls `.optional()` 8× on `rusqlite` query results but never imports the `rusqlite::OptionalExtension` trait; the parent `quality_analysis.rs` does not import it either, so `use super::*` cannot supply it. `error[E0599]: no method named optional found for enum Result<T, E>`.
- **Why it reached main:** CI is billing-blocked in this repo, so #397–#399 merged without a passing compile gate.
- **Fix (branch `fix/quality-spooled-optional-import`):** add `use rusqlite::OptionalExtension;` to `spooled.rs`. Minimal, no behaviour change.

### FINDING 2 — three `pub mod` declarations dropped from `lib.rs` (build blocker) — **FAIL**, fix applied
- **Scenario:** after fixing Finding 1, `cargo check --release --workspace` still failed (`E0432`/`E0433`).
- **Root cause:** `codetwin-core/src/lib.rs` was missing `pub mod security_trace;`, `pub mod evidence_trail;`, and `pub mod startup_recovery;`. The module files exist and are referenced by the desktop binary (`adversarial_commands.rs`, `main.rs::recover_all`) and by `web-security-testing`. This is a merge artifact (the #398/#399 integration dropped the declarations while keeping the files and callers).
- **Fix:** restore the three `pub mod` declarations. A static sweep confirms all 94 codetwin-core module roots are now declared (0 orphans).
- **Regression test:** `crates/codetwin-core/tests/restored_module_exports.rs` — fails to compile if any declaration is dropped again.
- **Verification:** `cargo check --release --workspace` → **exit 0** (clean). Full `cargo tauri build --no-bundle` → **compiles all crates successfully**; see §4.

### FINDING 3 — 6 core unit tests fail on `main` — **FAIL** (pre-existing, reported, not fixed)
After making `main` compile, `cargo test -p codetwin-core --release --lib` = **646 passed, 6 failed, 2 ignored** (96 s). None of the 6 are in code touched by the Finding 1/2 fixes, and because `main` did not compile before these fixes (CI billing-blocked), these tests had **never run on `20cb4193`** — `main` shipped broken.
- `assessment_jobs::tests::unlimited_scope_and_deadline_zero_are_supported_explicitly` — panics `CHECK constraint failed: max_files BETWEEN 1 AND 2000`. The "unlimited scope" feature sends `max_files: 0`, but `migrations/0028_assessment_jobs.sql:7` still caps `max_files BETWEEN 1 AND 2000` (while `0047` uses 200000 — inconsistent). Proper fix = a new table-rebuild migration (SQLite cannot alter a CHECK); **not** attempted here to avoid risky schema surgery.
- `persistent_index::streaming::tests::{cancelled_index_retains_durable_stage_and_resume_promotes_all_files, staged_files_survive_a_stopped_attempt_and_do_not_replace_live_index, incremental_streaming_preserves_import_resolution_and_removes_deleted_files, promotion_refuses_stale_source_without_changing_live_index, streamed_import_keeps_unsupported_files_in_the_coverage_inventory}` — `index_streamed` returns `Err` even on a trivial 2-file project (panic before assertions). **Root cause found (Finding 5).**

### FINDING 4 — startup panic on a pre-existing (divergent-lineage) database — **FAIL** (not fixed; isolated-profile workaround used)
- **Scenario:** launched the real production `codetwin-desktop.exe` against the existing AppData DB (prior branch session, schema v72).
- **Result:** window appears, then the process exits in ~15 s. `app-stderr.log`: `thread 'main' panicked … Failed to setup app: error encountered during setup hook: sqlite error: table ffi_analysis_runs already exists … at offset 586` (from `migrations/0073_ffi_analysis_runs.sql`, a bare `CREATE TABLE`).
- **Root cause:** main's migrations are not idempotent / self-healing. A DB from a different lineage (tables already present) makes a bare `CREATE TABLE` fail at startup. The branch had an idempotency/self-heal fix; **main does not.** A truly fresh DB migrates cleanly (verified — see below), so this is lineage-specific, not universal.
- **Workaround for testing (non-destructive):** the app supports `CODETWIN_DATA_DIR` (absolute) to run against an isolated profile "without touching the user's data" (`apps/desktop/src-tauri/src/data_dir.rs`). Launched with `CODETWIN_DATA_DIR=<scratch>` → **app runs and stays up**, fresh `codetwin.sqlite3` created, window live, CDP reachable. The user's real DB was never modified.
- Note: setting `APPDATA`/`LOCALAPPDATA` does **not** redirect Tauri (it uses the Win32 `FOLDERID_RoamingAppData` known-folder API); `CODETWIN_DATA_DIR` is the correct override.

### FINDING 5 — project import/indexing broken: `Invalid column index: 5` — **FAIL**, fix applied on branch
- **Scenario:** on the running app, invoked `index_project { path: "E:/CodeTwin-ML/fixtures" }` through the live Tauri IPC (`__TAURI_INTERNALS__.invoke`).
- **Result:** immediate `sqlite error: Invalid column index: 5`. Import is the gate to deep scan/findings, so the whole core workflow is blocked. This is the live-app root cause of the 5 streaming unit-test failures in Finding 3.
- **Root cause:** `persistent_index/streaming.rs::page()` SELECTs 5 columns (`relative_path_identity, relative_path, content_hash, result_kind, payload_json`, indices 0-4) but the row closure reads `reason: row.get(5)?`. The `reason` column exists in `source_index_stream_files` and is written by the INSERT (line 201-209, `?7`); the SELECT simply omitted it.
- **Fix:** add `reason` to the `page()` SELECT column list. Minimal, aligns the read with the INSERT and the `StagedFile` struct. **Verified:** the `Invalid column index: 5` error is gone — but it reveals the next, deeper defect (Finding 6). So this fix is necessary but not sufficient; import still fails.

### FINDING 6 — streaming index: nested transaction (`cannot start a transaction within a transaction`) — **FAIL** (not fixed; architectural)
- **Scenario:** with Finding 5 fixed, the 5 `persistent_index::streaming::tests` now fail with `Sqlite(... "cannot start a transaction within a transaction")` (e.g. `streamed index`, `resume`, `recover changed source`). This is the same path `index_project` uses live.
- **Root cause:** `streaming.rs` opens transactions with `connection.unchecked_transaction()` (which bypasses rusqlite's own in-transaction guard). `promote()` opens a transaction (line 618) and, during per-file persistence, a deeper helper opens another transaction on the same connection → SQLite rejects the nested `BEGIN`.
- **Assessment:** this is a transaction-lifecycle / architecture defect, not a safe one-line change. **Not fixed** in this QA pass (would risk data-integrity regressions). The streaming import/scan pipeline is therefore **non-functional on main** and needs a focused follow-up (thread a single transaction/savepoint through `promote`'s persistence, or commit staging before promotion).

## 4. Feature verdicts (filled in as tested)

| # | Feature | Verdict | Evidence |
|---|---|---|---|
| Sync to origin/main | repo synchronized, commit confirmed | **PASS** | §0 |
| Frontend build (`tsc -b && vite build`) | exit 0, `dist/` produced | **PASS** | vite built 124 modules, index-BR3J-zTE.js 801 kB |
| Desktop release build (as shipped on main) | compile error | **FAIL** | §3 Finding 1 |
| Desktop release build (with 4 fixes) | compiles all crates; link blocked only by running old exe | **PASS (compile)** | `cargo check --release --workspace` exit 0; full build compiled codetwin-core/web-security-testing/codetwin-desktop |
| Launch real desktop exe (existing DB) | panics on divergent-lineage DB | **FAIL** | §3 Finding 4; `app-stderr.log` |
| Launch real desktop exe (fresh `CODETWIN_DATA_DIR`) | runs, window live, CDP reachable | **PASS** | PID stable, `01-launch.png` |
| Physical UI render + navigation (CDP over WebView2) | UI renders; real DOM-click nav Workspace→Code Analysis works | **PASS** | `01-launch.png`, `02-code-analysis.png` |
| Project import / indexing (`index_project`) | `Invalid column index: 5` → after fix, `cannot start a transaction within a transaction` | **FAIL** | §3 Findings 5 & 6 |
| Deep scanning + coverage reconciliation | **blocked** — import never completes, so no scan can run | **FAIL (blocked by import)** | §3 Findings 5 & 6 |
| Live monitoring / pause-resume / recovery | depend on a working import/scan | **NOT TESTED (blocked)** | — |
| Finding persistence / dedup / redaction | depend on a working scan | **NOT TESTED (blocked)** | — |
| Finding persistence / dedup | — | NOT TESTED YET | — |
| Live monitoring | — | NOT TESTED YET | — |
| Recovery / pause-resume | — | NOT TESTED YET | — |
| Backend unit tests (`cargo test -p codetwin-core --lib`) | 646 passed / 6 failed / 2 ignored | **PARTIAL** | §3 Finding 3 |
| Regression test (`restored_module_exports`) | compiles & guards module exports | PENDING RUN | after re-link |

## 5. Conclusion — is `main` ready for local use?

**No. `main @ 20cb4193` is not ready for local use.** It is substantially broken:

1. **It does not compile as shipped** (4 defects: a missing `rusqlite::OptionalExtension` import and three `pub mod` declarations dropped from `lib.rs`). PRs #397–#399 merged without a passing compile because **CI is billing-blocked**. Fixed on branch `fix/quality-spooled-optional-import` (build now green, `cargo check --release --workspace` = exit 0).
2. **It crashes on startup against an existing/divergent database** (non-idempotent migration `0073`). A fresh DB migrates and launches fine (verified via `CODETWIN_DATA_DIR`).
3. **Core project import/indexing is non-functional** — two layered defects in `persistent_index/streaming.rs`: a SELECT column mismatch (fixed) and a nested-transaction bug (not fixed; architectural). Because import never completes, **deep scanning, findings, monitoring, and recovery cannot be exercised at all** on main.
4. **6 of 652 codetwin-core unit tests fail** (5 streaming + 1 `assessment_jobs` "unlimited scope" blocked by a leftover `max_files BETWEEN 1 AND 2000` CHECK in migration `0028`).

**What physically passed:** repo sync; frontend build; desktop **compiles** (with the 4 fixes) and the real `codetwin-desktop.exe` **launches, renders, and is physically navigable** (real screenshots over WebView2 CDP) against a fresh profile; 646/652 core unit tests.

**What failed:** build-as-shipped; startup on the existing DB; project import; and therefore the entire scan/finding/monitoring/recovery chain downstream of import.

**What was fixed (branch `fix/quality-spooled-optional-import`):** the 4 compile blockers (+ regression test `restored_module_exports.rs`) and the import SELECT column bug (Finding 5).

**What remains blocked / open:** Findings 4 (migration idempotency), 6 (streaming nested transaction), and the `assessment_jobs` cap (Finding 3) — none safely fixable as a minimal change; each needs focused follow-up. Deep scanning, live monitoring, concurrency/agent assignment, progress-indicator accuracy, and recovery were **not testable** because import is broken.

**Environment limitation (disclosed):** no `computer-use`/`remote-devices` desktop-control MCP was available; physical UI testing was done by driving the real app's WebView2 over the Chrome DevTools Protocol (real DOM clicks, JS-bridge IPC, screenshots), which is genuine but could not operate the native OS folder-picker dialog.

_Last updated: active session, 2026-11-13._
