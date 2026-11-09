# Universal Security Platform — Capability Audit & Implementation Status

Branch: `universal-platform-gaps`

This document has two parts:

1. **Original audit findings** — the evidence-based assessment of what the
   CodeTwin-ML platform already implemented versus the "Universal Security
   Platform" specification, with `file:line` citations.
2. **Verified implementation outcomes** — what has actually been built and
   tested on this branch, and what remains. Verified means a test was executed
   and passed, not that a document asserts it.

> Honesty rule: a capability is only marked ✅ **Verified** when a named test
> was run and passed in this branch. Everything else is marked 🟡 **Partial**,
> 🔴 **Not started**, or 📋 **Pre-existing** (shipped before this branch).

---

## Part 1 — Original audit findings

The platform is ~175 KLOC of Rust across 19 crates plus a React/Tauri desktop
app, with 888 `#[test]`/`#[tokio::test]` functions across 172 files. Most of the
specification was already implemented. The genuine gaps were concentrated in
language breadth, per-line accounting, cross-language tracing, and live
progress.

| Spec area | Status at audit | Primary evidence |
|---|---|---|
| §3 Universal language support | 🟡 Partial — key gap | Detection 9 langs, extension-only: `crates/project-discovery/src/lib.rs:96-107` (`_ => return`). Parsing: `crates/source-indexer/src/lib.rs:554-607` |
| §4 File inventory | 📋 Pre-existing | `crates/codetwin-core/src/persistent_index.rs` |
| §4/§13 Per-source-line ledger | 🔴 Missing | Coverage was check-level only: `crates/codetwin-core/src/assessment_report.rs:267-271` |
| §5 Route/API discovery | 📋 Pre-existing (6 frameworks) | `crates/source-indexer/src/routes.rs` (Next.js, Express, FastAPI, Django, Flask, Laravel) |
| §6 Cross-file/-language tracing | 🟡 Partial | `crates/codetwin-core/src/semantic_resolution.rs` (resolved/unresolved edges); no FFI boundary model |
| §7 Personal AI agents | 📋 Pre-existing | `crates/codetwin-core/src/specialist_workers.rs:94-271`, `native_agents.rs` |
| §8 Dataset intelligence | 📋 Pre-existing | `crates/dataset-benchmark/` (CWE/lang normalization, integrity status, precision/recall/F1) |
| §9 Vuln detection (core) | 📋 Pre-existing | `crates/security-analyzer/src/lib.rs` (~10 CWE rules); `web_security.rs`, `security_campaign.rs` |
| §10 Business-logic analysis | 📋 Pre-existing | `crates/codetwin-core/src/guided_security.rs`, `security_campaign.rs` |
| §11 Evidence-based verification | 📋 Pre-existing | states Confirmed/Potential/NeedsManual/FalsePositive/Unresolved/FixedVerified across 10 modules |
| §12 Live terminal interface | 🟡 Gap at file/line | `crates/codetwin-core/src/assessment_stream.rs` streams events; no current_file/line/function fields |
| §13 Coverage manifest | 🟡 Partial | SARIF+HTML export present; lacks the 7 separate metrics |
| §14 Remediation | 📋 Pre-existing | `crates/codetwin-core/src/repair_application.rs:96-106` (approval-gated, content-hash backups) |

---

## Part 2 — Verified implementation outcomes (this branch)

### ✅ Verified — Universal language detection registry (§3)

New module `crates/codetwin-core/src/language_registry.rs`.

- Detects language by **extension, shebang, content signature, and well-known
  file name**, replacing extension-only detection.
- Maps 60+ languages (C, C++, C#, Go, Python, Java, Kotlin, Rust, Swift, Ruby,
  PHP, JS, TS, Dart, Zig, Assembly, Fortran, Pascal/Delphi, Ada, COBOL,
  Solidity, Vyper, R, Julia, Scala, Objective-C, shell, PowerShell, SQL, HCL,
  and more) to an **`AnalysisTier` capability** (`Native` / `Structural` /
  `Lexical` / `Unresolved`) — not a supported/unsupported boolean.
- Unknown files become an explicit `Unknown` / `Unresolved` record; binaries
  are classified via magic bytes. **Nothing is dropped.**

Verified by `cargo test -p codetwin-core --lib language_registry::` — **11
tests pass**, including `previously_unsupported_languages_are_recognised_not_dropped`,
`unknown_extension_is_unknown_never_dropped`, `extensionless_script_detected_by_shebang`.

### ✅ Verified — Lexical fallback analyzer + per-line ledger (§3 ladder, §4 seed)

New module `crates/codetwin-core/src/lexical_scan.rs`.

- A **real** token-level fallback (not a stub): classifies every source line as
  `blank` / `comment` / `lexically_analyzed` / `not_applicable` / `blocked`,
  stored as **compact run-length intervals** (a 10k-line file is one run, not
  10k rows). Blank and comment lines are accounted for but never counted as
  security-verified.
- Runs language-agnostic security probes
  (CWE-798/321/78/95/327/330/295/89) against code lines only (commented-out
  code does not fire), at `lexical` confidence — leads for the verification
  engine, never asserted as confirmed.
- Binary/unresolved content is recorded as `blocked`, never silently skipped.

Verified by `cargo test -p codetwin-core --lib lexical_scan::` — **10 tests
pass**, including `every_line_is_accounted_for`,
`detects_hardcoded_secret_in_unsupported_language`,
`commented_out_code_does_not_fire`, `binary_file_is_blocked_not_skipped`,
`runs_are_compact`.

### ✅ Verified — Inventory never drops unsupported-language files (§4, §7 no-silent-skip)

The bare `continue` at `crates/source-indexer/src/lib.rs` that discarded files
with no native parser is replaced. `IndexResult` gains an
`inventoried_unparsed` list; such files are recorded (with detected extension)
and counted into `files_scanned` in `persistent_index.rs`.

Verified by `cargo test -p source-indexer` — **66 unit + 2 integration tests
pass**, including `inventories_unsupported_language_files_instead_of_dropping`.

### 🟡 Partial / 🔴 Remaining (not claimed as done)

| Item | Status | Note |
|---|---|---|
| P0 #2 persisted per-line ledger (DB) | 🟡 Partial | `lexical_scan` produces the ledger; persisting it to a DB table (migration) and attaching lexical findings to the scan is **not yet wired**. Currently in-memory/returnable only. |
| P0 #1 native parsers for new languages | 🔴 Not started | New languages are at `Lexical` tier; no new tree-sitter grammars added. Tier labels are honest about this. |
| `project-discovery` detection | 🔴 Not started | Still 9-language (leaf crate; cannot depend on `codetwin-core`). The canonical registry lives in `codetwin-core`; `project-discovery` not yet migrated. |
| P1 live file/line progress (§12) | 🔴 Not started | `assessment_stream.rs` still lacks current_file/line/function fields. |
| P1 seven coverage metrics (§13) | 🔴 Not started | Still a check-level ledger. |
| P2 cross-language / FFI edges (§6) | 🔴 Not started | — |
| P2 additional route frameworks (§5) | 🔴 Not started | NestJS/Spring/ASP.NET/Rails/Gin not added. |
| Agent + dataset wiring to new modules | 🔴 Not started | Registry/lexical not yet consumed by specialist workers or the orchestrator. |

### Preserved (not touched)

- Pre-existing uncommitted `app_data_dir()` → `codetwin_data_dir()` refactor and
  dependency bumps remain unstaged and intact.
- The untracked nested `CodeTwin-ML/` clone was not modified or deleted.
- Endpoint/web/source/security/guided/business-logic/dataset/remediation
  functionality unchanged; no existing tests modified.

---

## Commands run (actual results)

| Command | Result |
|---|---|
| `cargo test -p codetwin-core --lib language_registry::` | 11 passed |
| `cargo test -p codetwin-core --lib lexical_scan::` | 10 passed |
| `cargo test -p source-indexer` | 66 + 2 passed |

Not yet run on this branch: full workspace `cargo test`, Clippy `-D warnings`,
desktop build, frontend checks, Linux target. These remain before the branch is
merge-ready.
