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

## Verification — what was actually run

| Check | Result |
|---|---|
| `cargo test -p codetwin-core` (38 suites) | **714 passed, 0 failed** |
| `cargo test -p source-indexer` | **80 (+2) passed, 0 failed** |
| `cargo clippy --workspace -- -D warnings` | **clean** |
| `cargo clippy -p codetwin-core -p source-indexer --all-targets -- -D warnings` | **clean** |
| `cargo check -p codetwin-desktop` | **compiles** |
| `tsc --noEmit` (desktop) | **clean** |
| `vitest run` (desktop) | **102 passed** |

Test binaries are run **per crate**: a single `cargo test --workspace` on this
Windows host exhausts the linker’s PDB/disk limits (`LNK1140/1318`), an
environment constraint, not a code failure — the per-crate runs above cover the
same targets.

## Not verified / blocked (honest limitations)

- **CI is billing-blocked**, so no CI run backs these results — they are local.
- **Desktop UI rendering** is not verified (no headless Tauri runtime here); the
  panel’s logic, layout, and API are unit-tested, but the visual render is not.
- **Tauri production bundle** was not built.
- Other workspace crates (`endpoint-security`, `web-security-testing`,
  `model-gateway`, …) were compiled + linted via `clippy --workspace` but their
  full test suites were not re-run this pass; they do not depend on the changed
  code paths.
- **Analyzer scope** (unchanged from prior stages): taint analysis is
  intra/inter-procedural and regex-based (Python/JS/TS/Go/Java); Ruby/C#/Swift
  get native symbol parsing + lexical security probes but no dataflow taint;
  authz is rung-3 (potential), never auto-confirmed. The Stage-5.6 benchmark’s
  1.0 precision/recall is on a CodeTwin-authored corpus (disclosed), not an
  independent third-party set.

## Merge readiness

Code, tests, and lint gates pass locally. **Do not merge** until the release
gates that are currently blocked can run: a green CI pipeline and human review.
Keep PR #393 open.
