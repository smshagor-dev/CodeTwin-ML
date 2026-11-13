# Universal Platform — Stages 7–12 Completion Report

**Branch:** `universal-platform-gaps` · **PR:** #393 · **Status:** open (do not merge while release gates are blocked)

This report covers the work delivered in Stages 7–12 on top of Stages 1–6
(FFI/REST/gRPC/IPC boundary analysis, taint source→sink tracing, route
frameworks). It states plainly what was built, what was verified and *how*, and
what remains or is environment-blocked. Nothing here claims validation that was
not actually executed.

> Audience: reviewers of PR #393.

## What shipped

### Stage 7 — Rails authorization, auth-vs-authz, Swift (`e5c01af`)
- **Rails `before_action` authorization** (`authz_analysis.rs`): a lexical Ruby
  analyzer parses controller classes (with `< Superclass`), `def` actions, and
  `before_action`/`skip_before_action` callbacks with `only:`/`except:` filters.
  Applicability is resolved up the inheritance chain (cross-file) and
  `skip_before_action` removes inherited callbacks per action.
- **Authentication vs authorization**: guards (decorators, annotations, in-body
  checks, Rails callbacks) are classified by *kind*. A sensitive operation
  guarded only by authentication is reported as a distinct `authentication_only`
  finding (CWE-862, rung-3), not treated as authorized. ASP.NET `[Authorize]`
  (bare) is authentication; `[Authorize(Roles=…)]` is authorization. Only
  authorization defuses an IDOR.
- **Swift**: `tree-sitter-swift` native parsing wired into source-indexer, with
  the registry’s lexical fallback retained.

### Stage 8 — Desktop Security Graph (`e22d3dc` backend, `868630e` frontend)
- **Backend** (`security_graph.rs`, read-only, no migration): `build_graph`
  aggregates FFI / REST / gRPC / IPC / taint edges and authorization findings
  for a project at a chosen run (default: latest). Filters by category,
  resolution state, minimum evidence rung, and search; excludes sanitized taint
  by default; **bounded** (`DEFAULT_MAX_EDGES=1500`, hard cap 6000) with a
  `truncated` flag. Unresolved targets become explicit `external` nodes — the
  graph never invents relationships. `list_graph_runs` enumerates
  graph-bearing runs for snapshot selection. Exposed via the read-only
  `security_graph` / `security_graph_runs` Tauri commands.
- **Frontend** (`SecurityGraphPanel.tsx` + `securityGraphApi.ts`): an SVG graph
  with zoom/pan, category/search/rung filters, a run-snapshot selector, and an
  evidence detail pane (edge: from/to, resolution state, evidence rung, CWE,
  confidence; node: boundaries + anchored findings with `file:line`). A
  deterministic force layout is used for small graphs and a cheap grid layout
  above a node threshold (virtualization). Filters are pushed to the bounded
  backend query — never an unbounded fetch trimmed client-side.

### Stage 9 — Mixed-language E2E + measured precision/recall (`305d4fc`)
A single project exercising **every** cross-boundary analyzer at once through
the real `ProjectIndexService`, read back through the Stage-8 graph: Rust→C FFI,
TS→FastAPI REST, Python + JS command-injection taint (CWE-78), and Rails/FastAPI
authorization. Each vulnerable construct is paired with a secure control in its
own file, giving an observable precision measurement: **precision 1.0 (zero
false positives on controls), recall 1.0** over the labeled set.

### Stage 10 — Performance / security hardening (`6ff1f32`)
Regressions locking in existing protections: the graph query stays bounded at
scale (`truncated` beyond the cap, never beyond the hard max), and
`normalize_relative_path` rejects `..` traversal and absolute/drive/UNC paths
while normalizing in-tree `..` — containing a scan to the project root. (The
scanner already sets `walkdir follow_links=false` and canonicalizes the root.)

### Stage 11 — Full-workspace validation + fixes (`b5d2ce5`)
Running the suites locally surfaced three issues, all fixed:
1. Languages parsed natively for symbols but with no native security analyzer
   (Ruby, C#, Swift) silently lost lexical security probing once their grammars
   were wired. They now run the lexical security probes again (e.g. Ruby
   `system(...)` → CWE-78 reaches the findings store).
2. Additive observability (FFI/service/security/authz) now runs **before** the
   run is finalized, so `run_completed` is the true terminal progress event and
   a `scan_progress::latest()` poll sees completion, not a trailing phase.
3. A stale `platform_features` assertion (plannable-role count) now tracks
   `model_planner::PLANNABLE_ROLES.len()`.

### Final acceptance pass (`df3cec1`, `b6d2ab4`, `c476501`)
An independent final review against the acceptance checklist, with fixes:

1. **Mixed-language E2E now exercises all six boundaries at once.** The single
   real-`ProjectIndexService` fixture adds **gRPC** (Go generated-client stub →
   `.proto` service, resolved) and **IPC** (Node `fork` → worker
   `process.on('message')`, resolved) alongside the existing FFI, REST, taint and
   authz, with positive/negative controls and resolved-vs-unresolved assertions
   (precision 1.0, recall ≥ 0.75 on the labeled set; zero false positives).
2. **Finding lifecycle — fixed vulnerabilities do not stay open (graph).** A new
   test (`fixed_vulnerabilities_do_not_remain_open_after_rescan`) sanitizes a
   CWE-78 taint flow and adds an authorization guard, rescans, and asserts the new
   run's graph is clean while the historical run stays immutable. Graph findings
   are run-scoped snapshots, never carried forward.

2b. **Finding lifecycle — shared findings store is reconciled (`323390b`).** The
   durable `findings` store (read by `list_findings`, reports, agents, desktop)
   upserted a rung-4 verified-dataflow finding to `open` while the flow was
   present but **never closed it** when the flow disappeared — so after a fix the
   graph was clean yet the shared list still reported the vulnerability as `open`.
   New `reconcile_resolved_flow_findings` runs **only after a complete
   security-flow scan** (`RUN_COMPLETED`, no skipped files) and transitions a
   no-longer-reported `security_flow` finding from `open` to `resolved` (stamping
   `resolved_at`/`last_run_id`). It touches only `status='open'` (manual review
   states like `false_positive` are preserved), updates only status fields (the
   finding row and its `finding_evidence` are never deleted), and a stable
   fingerprint reopens the same finding on a regression. Covered by 5 unit tests
   and a real-`ProjectIndexService` **A/B/C** integration test
   (`finding_lifecycle.rs`: vulnerable → fixed → regressed) asserting **both** the
   latest-run graph and the shared findings list agree at each step, plus a
   manual `false_positive` surviving a fix+rescan.
3. **Real "latest run" bug fixed.** The lifecycle test surfaced that
   `latest_run_id` / `list_graph_runs` tie-broke equal `created_at`/`started_at`
   timestamps by `run_id` (a content hash, no time order). Two scans in the same
   `datetime('now')` second could resolve "latest" to the **older** run — a
   fixed vulnerability would then appear still-open. Both now tie-break on the
   monotonic implicit `rowid`, so "latest" is deterministically the
   most-recently-written run. Regression test added; the lifecycle and graph
   history tests pass 5/5 across repeated runs.
4. **Security graph scalability — authorization findings are now bounded.** The
   authz block previously read every `authz_findings` row and accumulated them
   all in memory with no cap and no truncation flag (the edge blocks were already
   bounded). It is now bounded (`DEFAULT_MAX_FINDINGS=2000`, hard cap `8000`) with
   truncation reporting, `max_findings` wired through the Tauri command and
   frontend. Every category block also gained a `SCAN_BUDGET` guard so a highly
   selective post-SQL filter over a huge table cannot degrade into an unbounded
   scan. Regression test added.
5. **Cross-boundary / semantic-resolution audit (no code change needed).** The
   rung ladder is enforced and tested: `RUNG_CONFIRMED` (5) is never emitted;
   cross-boundary and interprocedural flows reach rung-4 only through a
   *uniquely-resolved* call chain; ambiguous / unresolved / depth-exceeded
   crossings yield no rung-4 (a resolved boundary egress is rung-3, never a
   specific CWE). Structural evidence is never promoted to verified data flow.
6. **Release-build warning fixed.** `autonomous_commands.rs` imported `PathBuf`
   unconditionally but used it only under `#[cfg(debug_assertions)]`, so the
   optimized release build warned; the import is now cfg-gated. The release build
   is warning-free.

## Verification — what was actually run

| Check | Command | Result |
|---|---|---|
| Core tests (39 suites, per-crate) | `cargo test -p codetwin-core` | **724 passed, 0 failed** |
| Source-indexer tests (3 suites) | `cargo test -p source-indexer` | **82 passed, 0 failed** |
| Migrations | (applied on every DB open; `db.rs` schema/backup tests, part of the 717) | **schema → v72, backup-on-upgrade verified** |
| Workspace lint | `cargo clippy --workspace --all-targets -- -D warnings` | **clean** |
| Desktop Rust (debug) | `cargo check -p codetwin-desktop` | **compiles, 0 warnings** |
| **Tauri production app (release)** | `cargo tauri build --no-bundle` | **built, 0 warnings — `codetwin-desktop.exe`, ~71 MB optimized, frontend embedded; launches and renders the embedded UI** |
| Production frontend bundle | `npm run build` (tsc -b + vite build) | **built `dist/` (incl. Security Graph panel)** |
| Desktop typecheck | `tsc --noEmit` | **clean** |
| Desktop unit tests | `vitest run` | **102 passed** (incl. `securityGraphApi` 8) |
| Determinism | lifecycle + graph-history tests ×5 | **5/5 pass** |

Rust test binaries are run **per crate**: a single `cargo test --workspace` on
this Windows host exhausts the linker's PDB/disk limits (`LNK1140/1318`), an
environment constraint, not a code failure — the per-crate runs above cover the
same targets.

## CI status (HEAD at review time)

All nine CI checks on the pushed branch report **the same single cause**, from
the GitHub Actions run annotations:

> *"The job was not started because recent account payments have failed or your
> spending limit needs to be increased."*

Every job failed in 2–3 s **before starting** (no logs produced: `gh run view
--job <id> --log` returns "log not found"). This is an **account billing block**,
not a build, test, or config failure — there is nothing in the code or workflow
to fix, and required checks must not be bypassed. CI will run once billing is
restored. (The only non-billing annotation is the informational
`ubuntu-latest → Ubuntu 26` runner-image migration notice.)

## Production build artifacts

- **`target/release/codetwin-desktop.exe`** — ~71 MB optimized Tauri app binary
  built with **`cargo tauri build --no-bundle`** (the Tauri CLI's production
  context, which embeds the frontend `dist/`). It **launches and runs** as a GUI
  app (window present, responsive); both sidecars are present for the host triple
  (`codetwin-security`, `codetwin-browser`, `x86_64-pc-windows-msvc`).
  - Note: plain `cargo build --release` does **not** produce a working app — it
    bakes in the dev-server URL instead of the embedded frontend; the Tauri CLI
    build is required. (Reported honestly after an earlier draft claimed the
    plain-cargo binary was production-ready; it was not.)
- **Two desktop startup fixes landed while running it** (`e8ea77b`): the Windows
  **console window is hidden** in release (`windows_subsystem = "windows"`; PE
  subsystem verified = 2, GUI), and migration 0057 is now **idempotent** so a
  database carrying an object whose `schema_migrations` row was lost (divergent
  branch state) **self-heals** at startup instead of crashing on
  "table already exists". Verified end-to-end: the app builds a consistent fresh
  v72 DB and launches cleanly.
- **Installer packaging (MSI / NSIS) was not produced**: `tauri.conf.json` sets
  `bundle.targets: "all"`, but WiX (`candle`/`light`) and NSIS (`makensis`) are
  **not installed on this host**, so the installer step cannot run here. The
  application itself compiles, links and runs in release mode; only the OS
  installer packaging is environment-blocked.

## Not verified / blocked (honest limitations)

- **CI is billing-blocked** (see above), so no CI run backs these results — they
  are local, per-crate.
- **Desktop UI rendering** is only partially verified: the production app now
  **launches and runs** (GUI window present and responsive, no console), but its
  WebView2 content is not programmatically screenshotted here (Tauri uses WebView2,
  not Electron, so there is no Playwright driver / remote-debug port), and the
  `vitest` setup has no DOM runtime (no jsdom/testing-library) by design. The
  panel's API, layout maths and filtering are unit-tested; the pixel render is
  confirmed only by running the app. Adding a DOM test runtime would mean new
  dependencies touching the preserved `package.json`/lockfile, so it was
  deliberately not done.
- **Windows installers (MSI/NSIS)** not produced — WiX/NSIS absent (above).
- Other workspace crates (`endpoint-security`, `web-security-testing`,
  `model-gateway`, …) were compiled + linted via `clippy --workspace` and
  release-built as desktop dependencies, but their full test suites were not
  re-run this pass; they do not depend on the changed code paths.
- **Analyzer scope** (unchanged from prior stages): taint analysis is
  intra/inter-procedural and regex-based (Python/JS/TS/Go/Java); Ruby/C#/Swift
  get native symbol parsing + lexical security probes but no dataflow taint;
  authz is rung-3 (potential), never auto-confirmed. The Stage-5.6 benchmark's
  1.0 precision/recall is on a CodeTwin-authored corpus (disclosed), not an
  independent third-party set.

## Merge readiness

Code, tests, lint, and a warning-free **release build** pass locally; the
acceptance-checklist gaps found in this pass are fixed and regression-tested.
**Do not merge** until the release gates that are currently blocked can run: a
green CI pipeline (needs billing restored) and human review. The branch is
mergeable (no conflicts) against its base `scan-report-exports`; the pre-existing
`data_dir` refactor and the nested repository are preserved untouched. Keep
PR #393 open.
