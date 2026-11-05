# Scan Workspace Conformance Audit

**Date:** 2026-11-04
**Scope:** The "terminal-first Local & Web Deep Scan" specification vs. the current `main`-line codebase.
**Method:** Static reading of the implementation (Rust crates + Tauri commands + React desktop UI). No code was changed. No full test/build run was performed — see [Caveats](#caveats).

---

## Executive summary

The pasted specification describes a terminal-first, one-click Local + Web scan platform with a live event stream, real backend progress, an automatic orchestrator, evidence-backed findings, a verified-repair workflow, and strict no-credential-collection rules.

**That platform already exists and is the default experience of the app.** The default route `workspace` renders `AssessmentWorkspace` — a 777-line live-terminal UI backed by `assessment_stream.rs` (whose header reads *"Nothing here is simulated: every item is derived from SQLite rows"*), the `task-orchestrator` crate, and ~20 analyzer crates exposed through a typed tool catalog.

A literal reading of the spec's instruction to *"remove the previous dashboard-oriented UI and rebuild"* would **destroy working, tested functionality** and is not recommended. The remaining work is a set of **targeted gaps**, not a rebuild.

### Verdict at a glance (acceptance criteria §15)

| # | Criterion | Verdict |
|---|-----------|---------|
| 1 | Local & Web use the same terminal-first design | ✅ PASS |
| 2 | Clicking Scan opens the terminal immediately | ✅ PASS (caveat) |
| 3 | Frontend displays actual backend events | ✅ PASS |
| 4 | Date/time and elapsed duration are accurate | ✅ PASS |
| 5 | Current file/page **and line ranges** reflect actual processing | 🟡 PARTIAL |
| 6 | All applicable existing engines orchestrated automatically | 🟡 PARTIAL |
| 7 | Database, source, security, deps, runtime, QA checks included | 🟡 PARTIAL |
| 8 | Skipped/unsupported checks clearly identified | 🟡 PARTIAL |
| 9 | No credentials requested | ✅ PASS |
| 10 | No fake findings or fake progress | ✅ PASS |
| 11 | Scans can be cancelled safely | ✅ PASS |
| 12 | Results persist and can be exported | 🟡 PARTIAL |
| 13 | Source code not modified without approval | ✅ PASS |
| 14 | Both desktop & web workflows have real end-to-end tests | 🟡 PARTIAL |
| 15 | Existing Rust/frontend/security tests remain passing | ⚪ UNVERIFIED |

**9 PASS · 5 PARTIAL · 1 UNVERIFIED · 0 fully MISSING.**

---

## Detailed findings

### ✅ 1. Unified terminal-first design for Local & Web — PASS
- `apps/desktop/src/workspace/routes.ts` — `workspace` is the default/fallback route.
- `apps/desktop/src/workspace/WorkspaceShell.tsx:123` — `case "workspace": return <AssessmentWorkspace/>`; nav comment (line 27) explicitly calls this *"the terminal-first workspace"*.
- A single `AssessmentWorkspace` renders **both** targets; a top-bar Local/Web toggle sets `targetMode`. Local drives workflow runs; Web drives guided sessions; both render in the same terminal (`AssessmentWorkspace.tsx:59-366`).

### ✅ 2. Clicking Scan opens the terminal immediately — PASS (caveat)
- Inside the workspace, **Scan now** starts a run/session in place — no navigation detour (`AssessmentWorkspace.tsx:305-317`).
- `scanNow` (`WorkspaceContext.tsx:289-320`) plans a read-only assessment, auto-approves only read-only scope, and starts the run.
- **Caveat:** when Scan is triggered from a *non-terminal* surface (e.g. a Dashboard quick action) it toasts *"Live progress is in the terminal"* but does not programmatically navigate to the `workspace` route. Minor UX gap, not a correctness gap.

### ✅ 3. Frontend displays actual backend events — PASS
- `assessment_stream.rs:1-18` — events are derived from the durable workflow event log (migration 47) + persisted findings; comment: *"Nothing here is simulated."*
- `AssessmentWorkspace.tsx:171-182` — Tauri push channels `assessment://items` and `workflow://settled`; `catchUp` (118-128) replays the durable `seq` cursor.
- Stage tags, timestamps, agent/tool attribution, and expandable per-event detail (`EventRow`, 556-583).

### ✅ 4. Date/time and elapsed duration accurate — PASS
- Elapsed derived from real `started_ms`/`finished_ms` (`AssessmentWorkspace.tsx:246`); 1s tick only while live (198-202); `formatClock`/`formatDuration` from backend ms timestamps.

### 🟡 5. Current file/page **and line ranges** reflect actual processing — PARTIAL
- **Present:** The persistent index stores real `start_line`/`end_line` per symbol and import (`assessment_jobs.rs:413-414`); Code Analysis surfaces exact symbol line spans (`CodeAnalysisPage.tsx:116`). Finding cards carry a real `location` (file[:line]).
- **Gap:** The spec wants *Current file* and *Current line range* as **first-class live header fields that advance during the active scan**, plus `files scanned N/M` and `endpoints discovered` counters. Today those live in event message text and the context panel's task/agent list, not as dedicated progressing counters. There is no "line X–Y of file F" ticker during analysis.
- **To close:** emit per-file / per-line-range progress events from the source/security analyzers and bind them to dedicated header fields + a `files N/M` counter.

### 🟡 6. All applicable engines orchestrated automatically — PARTIAL
- **Present:** `task-orchestrator` (DAG/executor/worker/state/store) plus a rich typed tool catalog (`tool_catalog.json`) exposing `code.sast`, `code.secrets`, `code.history-secrets`, `supply.dependencies`, `supply.sbom`, `supply.licenses`, `infra.database`, `infra.iac`, `host.configuration`, `infra.containers`, `qa.discovery`, `qa.execution`, `repair.verified`, `reports.unified`, and more.
- **Gap:** The one-click local `scanNow` creates an *investigation* whose fixed goal is *"source security, secrets, dependency and test-evidence review"* (`WorkspaceContext.tsx:299`). Database, runtime/host-config, IaC/container, and full QA engines are **reachable via their own workspaces and agent tools but are not demonstrably part of the single default one-click plan.** So "all applicable engines, one click" is not clearly guaranteed — it depends on what the planner selects for that goal.
- **To close:** make the default local scan plan explicitly fan out to every applicable analyzer for the detected stack (or add a "Deep" scan mode that does), and show each engine's inclusion/skip in the terminal.

### 🟡 7. Database/source/security/deps/runtime/QA included — PARTIAL
- Same evidence as #6. Each engine **exists and is individually exercisable** (dedicated `DatabaseWorkspace`, `RuntimeWorkspace`, `QaWorkspace`, `database-analyzer`/`runtime-analyzer`/`qa-analyzer` crates). The PARTIAL is specifically about automatic inclusion in the *default one-click* scan, not about capability existence.

### 🟡 8. Skipped/unsupported checks clearly identified — PARTIAL
- **Present:** Per-finding verification limitations (e.g. `assessment_stream.rs:494` *"its validity was not tested"*), disabled actions that state why (`AssessmentWorkspace.tsx:648-649`), and explicit web authorization gating.
- **Gap:** No first-class, aggregate **"skipped / unsupported / NOT TESTED" count** in the summary bar or final report (spec §11 lists it as a required summary line). Skips are communicated per-item and informally rather than as a coverage ledger.
- **To close:** add a coverage/skip tally to `AssessmentSummary` + the summary bar + report.

### ✅ 9. No credentials requested — PASS
- Web scan defaults to `authMode: "none"` with empty cookie/bearer/header fields (`WorkspaceContext.tsx:331-337`); authorization is a checkbox attestation, not a credential (`AssessmentWorkspace.tsx:346-363`). Secret *values* are never displayed (`assessment_stream.rs:494`; agent tool returns findings with "no secret values", `agent_tools.rs:650`).

### ✅ 10. No fake findings or fake progress — PASS
- `assessment_stream.rs` builds every event/finding from SQLite rows; progress is derived from real task settlement counts (`ContextPanel`, `AssessmentWorkspace.tsx:713-746`). The only synthetic motion is the opt-in **Replay** of *already-recorded* real events (438-446), clearly badged `REPLAY`.

### ✅ 11. Scans can be cancelled safely — PASS
- Stop wired to `workflowApi.cancel` for any non-terminal run (`AssessmentWorkspace.tsx:309`); pause/resume reflect real backend states (307-308). Partial results are preserved (durable event log + persisted findings). Interrupted repairs recover to a safe state requiring re-approval (`repair_application.rs:273`).

### 🟡 12. Results persist and can be exported — PARTIAL
- **Persist:** ✅ SQLite-backed runs, events, findings, reviews; resumable via `seq` cursor.
- **Export present:** terminal exports `.log` and `.json`, copy-visible-lines, per-finding Markdown/JSON (`AssessmentWorkspace.tsx:499-504, 646-647`); backend has `task-orchestrator/report.rs::render_markdown` and `pdf_report.rs`.
- **Gap:** Spec §11 asks for **JSON, HTML, Markdown and SARIF**. HTML and SARIF are **not implemented for security/assessment reports** — `render_html` exists only for `dataset-benchmark` reports (`dataset-benchmark/src/report.rs:456`), and SARIF appears nowhere as an emitter (only a vocabulary note in `security_intelligence.rs:40`).
- **To close:** add SARIF 2.1.0 and HTML emitters for assessment reports and surface them in the terminal's Export menu.

### ✅ 13. Source not modified without approval — PASS
- `repair_application.rs:106-107` refuses to apply a plan whose `status != "approved"`; base content-hash checks (`:354`), sidecar/rollback protection, and re-approval after interruption (`:273`). Strong enforcement.

### 🟡 14. Real end-to-end tests for both desktop & web — PARTIAL
- **Present:** `crates/codetwin-core/examples/e2e_smoke.rs` and `crates/web-security-testing/tests/security_fix_e2e.rs`; 171 Rust test files, 18 frontend `.test.*` files; a `windows-desktop-e2e` skill exists.
- **Gap:** No **browser/UI-driven** desktop E2E (no Playwright/WebDriver harness in `apps/`) and no non-Tauri web-frontend E2E. The spec's §9/§13 "matching functional web interface over SSE/WebSocket through a local companion backend" is not evidenced in the main tree — the live stream is Tauri-desktop only (`@tauri-apps/api/event`). This is the largest structural gap if a true browser web client is required.
- **To close:** decide whether a non-Tauri web client is in scope; if so, build the SSE/WebSocket companion transport + E2E; if not, add a desktop UI E2E harness and amend the spec.

### ⚪ 15. Existing tests remain passing — UNVERIFIED
- Not run in this audit (heavy Rust build + constrained disk; see Caveats). Memory from prior sessions notes **local CRLF line endings break some P2.3/P2.4 patch tests** (an environment artifact, not a regression) and **CI has been intermittently blocked on billing**. Recommend a clean `cargo test` + `pnpm test` run on a normalized checkout before trusting this criterion.

---

## Functional-section mapping (§1–§14)

| Spec section | Status | Where |
|---|---|---|
| §1 Unified interface / initial screen / live terminal fields | Mostly present | `AssessmentWorkspace.tsx`, `WorkspaceShell.tsx` |
| §2 Real-time terminal (tags, filter, search, export, redaction) | Present | `LiveStream`, `assessment_stream.rs` |
| §3 Local file-by-file scanning | Present | `source-indexer`, `security-analyzer`, `persistent_index.rs` |
| §3.2 Line-by-line deep inspection (AST/data-flow) | Partial (live line ticker) | see #5 |
| §3.3 Code intelligence / digital twin | Present | `reference-indexer`, `impact_analysis.rs`, `query_service.rs` |
| §4 Full local security inspection (SAST/secrets/CVE/SBOM/IaC/Docker) | Present (engines) / Partial (auto-run) | `security-analyzer`, `secret-scanner`, `dependency-audit`, `sbom.rs`, catalog |
| §5 Database deep scan (static, no live DB) | Present | `database-analyzer`, `database_analysis.rs`, `infra.database` tool |
| §6 Web page/endpoint scan (bounded, authorized) | Present | `web-security-testing`, guided sessions |
| §6.4 Web-to-source correlation | Present | route/source indexing services |
| §7 No credential collection | Present | see #9 |
| §8 Automatic orchestrator (17-stage pipeline) | Partial | `task-orchestrator`; default plan breadth — see #6 |
| §9 Genuine live progress (event schema, indeterminate, reconnect) | Present (Tauri) / Partial (web transport) | see #3, #14 |
| §10 Terminal UI layout | Present | `AssessmentWorkspace.tsx` + `assessment.css` |
| §11 Results & reports summary (+SARIF/HTML, skip tally) | Partial | see #8, #12 |
| §12 Verified repair workflow | Present | `repair_application.rs`, `repair_workflow.rs`, `RepairWorkspace` |
| §13 Preserve existing architecture | N/A (constraint) | honored by this audit's recommendation |
| §14 Security & performance guardrails | Present | path canonicalization, scope gates, authz enforcement |

---

## Prioritized gap backlog

Ordered by value-to-effort, lowest risk first. None require touching the working core.

1. **SARIF + HTML assessment report export** (criterion 12) — additive emitters + Export-menu entries. *Low risk, high value, self-contained.*
2. **Coverage/skip ledger** (criterion 8) — add skipped/unsupported/NOT-TESTED tallies to `AssessmentSummary`, the summary bar, and reports.
3. **Live per-file / per-line progress + `files N/M` and endpoint counters** (criterion 5) — emit granular progress events from analyzers; bind to dedicated header fields.
4. **Default "Deep" local scan that fans out to every applicable engine** (criteria 6/7) — make database/runtime/IaC/QA inclusion explicit and visible in one click.
5. **"Restart" control + auto-navigate-to-terminal on remote Scan triggers** (criteria 2/§10) — small UX additions.
6. **Decide web-client scope** (criterion 14) — either build the non-Tauri SSE/WebSocket companion client + E2E, or add desktop UI E2E and amend the spec. *Largest effort; needs a product decision first.*
7. **Verify the test suite green on a normalized checkout** (criterion 15) — CRLF normalization + `cargo test`/`pnpm test`.

---

## Implementation progress (updated 2026-11-05)

Work on the backlog has begun on branch `scan-report-exports`. Verified = built and unit-tested locally (`cargo test -p codetwin-core`, frontend `tsc` + `vitest`); GitHub Actions is billing-blocked and was **not** used.

| Backlog item | Status | Evidence |
|---|---|---|
| 1. SARIF + HTML report export (criterion 12) | ✅ Done, verified | New `codetwin-core/src/assessment_report.rs` renders SARIF 2.1.0 + self-contained HTML from real finding cards; `export_assessment_report` Tauri command; terminal Export menu. 5 unit tests (SARIF shape/levels/location parsing, HTML escaping, empty case). |
| 2. Coverage/skip ledger (criterion 8) | ✅ Done, verified | `AssessmentSummary` gains `failed`/`blocked`/`skipped`/`not_tested`, derived from real task states + policy-denied tool invocations; shown in the summary bar and both report formats. Pure `coverage_bucket` unit test. |
| 3. Default "Deep" scan fan-out to all engines (criteria 6/7) | 🟡 In progress, verified | Deterministic plan now runs `repo → [source, deps, security, **database**, **runtime**, qa] → verify → report → quality`. Added `database_reviewer` + `runtime_reviewer` specialist roles, `findings.database`/`findings.runtime` read-only tools (static analysis; nothing executed; inapplicability reported, never silently passed), and `database`/`runtime` finding-stream sources. Runtime also covers IaC/container (Docker/compose) config. QA discovery (`qa_planner`) was already in the plan; **QA execution remains approval-gated** (not read-only, correctly excluded from the default scan). Tests: `deep_scan_plan_connects_database_engine` (+runtime); 349 `codetwin-core` tests green. |
| 2b. Live per-file / per-line progress (criterion 5) | ⬜ Not started | Requires analyzers to emit structured mid-run progress events (current file, line range, files N/M) into the workflow event log; the live terminal then binds dedicated header fields. Backend instrumentation of real size. |
| 5. Non-Tauri web client + SSE/WebSocket companion (criterion 14) | ⬜ Not started | Largest item: a local companion backend streaming the shared scan contracts over SSE/WS with session reconnection and scope enforcement, plus a browser frontend. Separate PR. |
| 6. E2E (desktop + web) | ⬜ Not started | Depends on 3/2b/5 landing. |

Updated verdicts after this work: criterion 12 (export) and criterion 8 (coverage) move from 🟡 PARTIAL toward ✅ for **local** runs (SARIF/HTML/JSON + full ledger); web-session report export and a findings-Markdown report remain. Criteria 5, 6, 7, 14 are unchanged pending items above.

## Caveats

- This is a **static** audit. I did not execute the app, run the orchestrator, or run the test suite, so runtime-only behaviors (actual event cadence, real cancellation timing, real report contents) are inferred from code, not observed.
- "PARTIAL" means the capability exists but does not fully meet the spec's letter; it does **not** mean broken.
- File:line references are accurate as of the `p1-native-endpoint-security` branch at audit time and may drift.
- A nested `CodeTwin-ML/` directory and `.claude/worktrees/` copies exist in the tree; this audit reports only the primary working tree.
