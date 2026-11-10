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

### ✅ Verified — Persisted per-source-line ledger, populated during real scans (§4, §13)

Migration `0060_source_line_ledger` adds two tables: `source_line_ledger`
(compact run-length interval rows keyed by scan run + file) and
`source_line_ledger_file` (per-file roll-up), with indexes and CHECK
constraints. The `line_ledger` service records (idempotently per
project/run/file) and reads coverage back (`coverage_for_run`).

Crucially, this is **wired into the real scan**: `ProjectIndexService`, after
the index transaction commits, runs the lexical fallback over every file
inventoried without a native parser and persists its per-line ledger
(`record_unparsed_coverage`, size-guarded at 2 MB, best-effort so a single file
never fails the index).

Verified by:
- `cargo test -p codetwin-core --lib line_ledger::` → 4 tests (record/read-back,
  idempotent re-record, compact intervals, blocked-binary recorded not lost).
- `cargo test -p codetwin-core --lib persistent_index::` → 12 tests, including
  `index_records_line_ledger_for_unparsed_files` (a real `index_project`
  line-accounts an unsupported-language `.rb` file).

### 🟡 Partial / 🔴 Remaining (not claimed as done)

| Item | Status | Note |
|---|---|---|
| P0 #2 persisted per-line ledger (DB) | ✅ Verified | Migration 0060 + `line_ledger` service + populated during real indexing (see above). |
| Per-line ledger for **native** files | ✅ Verified | `record_coverage_ledger` now ledgers natively-parsed files at the `structurally_analyzed` tier (or `partially_analyzed` if parsed-with-errors), alongside the lexical pass for unparsed files. Test `native_files_get_structural_line_ledger`. Every in-scope text file now has a persisted per-line disposition. |
| Lexical findings in reports/UI (P0.3) | ✅ Verified | `lexical_findings::persist_lexical_findings` writes lexical leads into the existing `findings`+`finding_evidence` tables (stable fingerprint, dedup on rescan, CWE + source path/line, confidence 0.3 = potential). `list_findings` broadened to `analyzer_key IN ('appsec','lexical_scan')`, so they surface in the security list, the assessment stream (terminal + SARIF/HTML export), and the AI agent `findings` tool. Test `lexical_finding_in_unsupported_file_reaches_findings_db`. |
| P0 #1 native parsers for new languages | 🔴 Not started | New languages are at `Lexical` tier; no new tree-sitter grammars added. Tier labels are honest about this. |
| `project-discovery` detection (P0.4) | ✅ Verified | Registry extracted to new leaf crate `codetwin-lang`; `codetwin-core` re-exports it; `project-discovery` detects 60+ languages + `Unknown` (no silent `return`). Tests `codetwin-lang` (11) + `detects_many_languages_and_records_unknown`. Desktop compiles; clippy clean. |
| P1 live file/line progress (§12) | 🔴 Not started | `assessment_stream.rs` still lacks current_file/line/function fields. |
| Incremental rescan ledger reuse (P1 1.1) | ✅ Verified | Unchanged files were never ledgered on a rescan, so a no-change second scan read as lost coverage. `record_coverage_ledger` now reuses the prior run's verified ledger for each unchanged file **only when content hash AND analyzer version match** (unchanged already implies a matching analysis fingerprint), copied forward via `line_ledger::copy_file_ledger_forward` with explicit provenance — migration `0062` adds `provenance='reused'`, `source_run_id`, original `analyzed_at`; **no false re-execution claim**. No reusable prior ledger ⇒ analyzed fresh this run (lexical tier, honest) so it stays accounted. Tests `rescan_reuses_unchanged_ledger_with_complete_accounting`, `changed_file_between_scans_is_reanalyzed_not_reused`. Rollback (`DROP COLUMN`) verified. |
| Index↔assessment run linking (P2 s1) | ✅ Verified | Migration `0063` pins `assessment_jobs.index_run_id` (+ content-addressable `source_snapshot_hash`) to the specific completed source_index run, captured ATOMICALLY with the running-claim and immutable thereafter (trigger). No implicit latest-run lookup; no completed index run ⇒ explicit failure; `validate_snapshot_compatibility` fails a stale pin. Tests: pins the real run + 64-char hash, immutable binding, distinct revisions pin distinct snapshots. |
| Route snapshot membership (P2 s2) | ✅ Verified | Migration `0064 route_snapshot_members` records, per index run, the exact route set of that snapshot (incl. unchanged routes carried forward), classified `discovered`/`unchanged`/`modified` with denormalized identity so history survives route-row changes. `record_route_snapshot` wired into the atomic coverage pipeline; `route_snapshot` read module (`route_count` incremental-safe, `route_members`, `membership_breakdown`). Test (3-revision Express): unchanged stay visible, deleted leave current snapshot but persist in history, modified gain new rep while old preserved. Fixes the incremental-rescan 0-route-count bug. |
| Snapshot-scoped coverage metrics (P2 s3) | ✅ Verified | `coverage_metrics::compute_scoped(index_run, finding_run_ids)` — routes via the route snapshot; findings/verification scoped by `run_id IN (finding runs)` and reviews by `scan_run_id IN (...)` (latest-verdict window kept in scope). No project-cumulative reads. `compute()` kept as a single-run wrapper. Test: two index runs each with their own finding+verdict; A sees only A's, B only B's (no contamination). |
| Historical report isolation fix (P2 s6a) | ✅ Verified | `coverage_for_run` no longer falls back to `load_latest_for_project` (which could attach a newer unrelated assessment's coverage to a historical/standalone run). Resolves ONLY via a verified link: the run was an assessment step → that job's snapshot, or the run is the index run **exactly one** snapshot pins (`load_unique_for_index_run`, ambiguous ⇒ None). No verified link ⇒ coverage unavailable. Test covers standalone/historical/ambiguous/missing. |
| A/B/C snapshot isolation acceptance (P2 s6b) | ✅ Verified | `tests/snapshot_isolation_abc.rs` drives the **real** `ProjectIndexService` + `AssessmentJobs` over 3 revisions (login eval-vuln+confirmed review → login fixed/refund deleted/reports new-vuln → admin modified). Asserts: route history (unchanged/deleted-preserved/modified), B doesn't inherit A's finding, a confirmed review scoped to A doesn't count toward B yet A's own scope still reflects it, and A's stored snapshot is byte-immutable after B+C. Also fixed `record_route_snapshot` prior-membership ordering to `rowid` (second-resolution `created_at` ties could misclassify an unchanged route as modified). |
| Cross-language / FFI analysis (P2 foundation + 3 adapters) | ✅ Verified (backend) | Migration **0067** `cross_language_edges` — snapshot-scoped (keyed to the index run) relationship model: source/target file+path+language+symbol+line, `boundary_type`, `trust_boundary`, explicit `resolution_state` (resolved/candidate/ambiguous/unresolved/unsupported), confidence, evidence, analyzer id/version; **NULL target symbol when unresolved — never invented**. `cross_language` module with pure, fixture-tested analyzers: **3A Rust↔C/C++** (`extern "C"` imports resolved against in-project C/C++ definitions — one=resolved, many=ambiguous, header-only=candidate, none=unresolved; `static` excluded; `#[no_mangle]` exports = resolved native entrypoints; `#[link]` evidence), **3B Python↔native** (ctypes/cffi loads = candidate boundaries, runtime-bound symbols not invented), **3C Go↔CGo** (`C.<name>` calls resolved against the CGo preamble + package C files with explicit states). Wired into `ProjectIndexService` (best-effort, post-completion, snapshot-scoped) via `record_cross_language_edges`; `persist`/`list_edges` run-scoped. Tests: 10 unit (per-state fixtures per adapter) + `tests/cross_language.rs` real-scan integration (resolved/unresolved/export + Python candidate, snapshot isolation). Does not promote structural evidence to confirmed vulnerabilities. **Integrity (round 2):** record_cross_language_edges analyzes the **complete** current snapshot (indexed + unchanged FFI files, classified by extension) so a changed C file re-resolves callers in unchanged Rust files (removed target → unresolved), with **content-hash validation** (changed-during-scan/unreadable files excluded from evidence); **comment blanking** (`blank_comments`) so fake FFI syntax in `//`/`/* */`/`#` comments is never a false edge (CGo preamble read from raw first); and an explicit **FFI execution record** (migration 0068 `ffi_analysis_runs`, states pending/running/completed/partial/failed/unavailable + reason/counts/analyzer id) — FFI stays an optional post-completion stage but is never silently assumed completed (persist failure → `failed`, excluded files → `partial`, no FFI files → `unavailable`). Tests: incremental re-resolution + historical immutability, comment decoys ignored, execution-record states round-trip + real-scan completed/unavailable. **Reliability (round 3):** the FFI stage now validates **every** FFI-relevant file — unchanged ones included — against the authoritative run-pinned hash from `scan_file_inventory` (`load_inventory_hashes`, `read_status='read'` only), re-reads each on the raw bytes, and excludes any file absent from or differing from that pinned snapshot (→ honest `partial`), so evidence from a file modified between indexing and FFI analysis is never attached to the run; a full **execution lifecycle** (`running` published before analysis; terminal state published only on success); **atomic persistence** (`persist_with_record` commits the whole edge set AND the terminal `ffi_analysis_runs` record in one `unchecked_transaction` — a fault rolls both back, leaving `running`, never a false `completed` over a partial edge set; retries idempotent); **startup recovery** (`cross_language::recover_interrupted` flips interrupted `pending`/`running` records to `failed`, wired into desktop `main.rs` setup beside the other store recoveries); and a **durable non-silent backstop** (the caller records a `ffi_analysis`/`ffi_analysis_failed` scan-progress event so an FFI failure is observable even if its own execution record could not be written, while never un-completing the finished scan). Tests (+6): startup recovery (only non-terminal records flip; idempotent), atomic commit-together, fault-injected rollback-of-entire-edge-set via an aborting trigger + idempotent retry, and the required regression where a previously-unchanged file changes after the pinned snapshot (→ partial, excluded, import stays unresolved) + the matching-snapshot completed path + no-FFI-files unavailable path. **Java↔JNI (3D, done):** `analyze_java_jni` — Java `native` method declarations (package + nearest-enclosing class), `System.loadLibrary`/`System.load` library evidence, and `RegisterNatives` detection. Each native method is resolved against in-project C/C++ JNI exports by the **exact** mangled symbol `Java_<pkg>_<Class>_<method>` (`jni_short_symbol`, `.`→`_`, `_`→`_1`, `$`→`_00024`), never by bare method name, so an unrelated C function sharing the short name is not matched. States: single exact definition + library evidence → `resolved`; definition without library evidence, or an overloaded/declared-only form → `candidate`; multiple matching defs (overloads/dupes) → `ambiguous`; no match → `unresolved`, or `unsupported` when the project uses `RegisterNatives` (dynamic runtime binding, not statically resolvable). `boundary_type='jni_native_method'`, wired into `analyze()` + `ffi_language_name`/`ffi_language_for_path` (Java is tree-sitter-parsed → `indexed_files`). Tests: 8 unit (mangling/escapes, resolved-with-loadLibrary, candidate-without-library, bare-name-not-matched, RegisterNatives→unsupported, overload→ambiguous, unresolved, comment-decoy) + real-scan integration (positive resolved crc32→`Java_com_example_Crypto_crc32`, negative unresolved). Argument-signature mangling for overload disambiguation not reconstructed (overloads stay candidate/ambiguous, honest). **JNI precision (v2):** library-load ownership is now scoped to the native method's OWN class (or an enclosing class), not any `System.loadLibrary` anywhere in the project — an unrelated load in a different class yields `candidate`, not `resolved`; native methods are associated with their exact enclosing class via brace-matched scopes (`java_class_scopes`, string/char literals blanked by `blank_java_literals`), so **nested classes** mangle with the binary name `Outer$Inner` (`$`→`_00024`) and a method after a nested class body associates with the outer class. **Per-adapter analyzer versioning:** each edge is now stamped with its own adapter identity+version via `adapter_identity(boundary_type)` (`rust-c-v1` / `python-native-v1` / `go-cgo-v1` / `java-jni-v2` / `node-native-v1`) instead of a blanket `rust-c-ffi-v1`; the `ffi_analysis_runs` stage record carries `ffi-stage-v2`, bumped so results are never reused across incompatible analyzer versions (FFI fully recomputes the snapshot each run, so there is no cross-run edge cache to go stale). Tests +5 (unrelated-load→candidate, nested-class mangling + enclosing-library evidence, method-after-nested→outer, adapter_identity table, persisted per-adapter version round-trip). **Node↔native (done):** `analyze_node_native` detects JS/TS native-addon load sites — `require('….node')`, `require('bindings')('addon')`, `require('node-gyp-build')(…)` (name from package.json/single gyp target), ESM `import … from '….node'`, and runtime-constructed template paths — with string-safe detection (`blank_js_strings` blanks string interiors so a `require(...)` inside a comment OR string is ignored, while the path arg is read from the strings-preserved text). Resolves each against in-project native evidence: C/C++ N-API registrations (`NODE_API_MODULE`/`NAPI_MODULE`/`NODE_MODULE` → module name + init fn) and `binding.gyp` targets→sources. States: single name-matched registration → `resolved` (target = registering C file + init symbol); binding.gyp target → its single registering source → `resolved`; multiple matches → `ambiguous`; runtime-constructed path or undeterminable name → `candidate`; local addon with no registration/target → `unresolved`; bare external specifier → `unresolved` (external, out of project). `.node` binaries are NEVER parsed; `binding.gyp`/`package.json` are read as bounded, validated metadata. Pipeline: `ffi_language_name`/`ffi_language_for_path` now classify JavaScript/TypeScript + (by basename) binding.gyp/package.json as `NodeBuildMeta`, and the candidate set includes `inventoried_unparsed` so no-parser metadata is still read, hash-pinned against the inventory, and excluded (→ `partial`) if changed. Structural boundary only — a resolved edge (confidence ≤0.8) is never a confirmed vulnerability. Tests: 9 unit (local .node resolved, bindings resolved, multi-export resolved, external→unresolved, dynamic→candidate, duplicate-name→ambiguous, comment/string decoys ignored, gyp-target→registering-source, no-loads→none) + real-scan integration (resolve → remove export → unchanged-caller rescan → unresolved, historical isolation, vulnerable+secure control stays structural) + changed-metadata→partial. **FFI precision (Stage 4, done, rust-c-v2):** Rust `#[link_name = "X"]` on an extern import now resolves against the real linked C symbol `X` (source keeps the Rust name; a C function merely sharing the Rust name no longer false-matches); `#[export_name = "Y"]` sets the exported symbol to `Y` (else `#[no_mangle]` exports the fn name). C++ ABI/linkage: `collect_c_symbols` gates C++ symbols to `extern "C"` regions (`extern_c_block_ranges`, brace-matched) — a plain, name-mangled C++ function is no longer a false C-ABI FFI target, while an `extern "C"`-block C++ function resolves. Tests +5 (link_name→renamed symbol, link_name mismatch→unresolved, export_name sets exported symbol, mangled C++→unresolved, extern "C" C++→resolved). **Remaining:** source→sink security tracing (Stage 5); route frameworks (NestJS/Spring/ASP.NET/Rails/Gin/Echo); C#/Ruby/Swift parsing; desktop security-graph panel; big mixed-language E2E; perf/hardening; full-workspace verification. |
| Service-boundary analysis — REST (Phase 4) | ✅ Verified (backend) | Migration **0069** `service_boundary_edges` + `service_analysis_runs` — a SEPARATE relationship model from FFI (a service boundary crosses a process/network boundary, not a language/ABI boundary; both ends may be the same language), so HTTP/gRPC/IPC calls are never misclassified as native FFI. Snapshot-scoped (run-keyed); fields: source/target file+language+symbol, `category` (rest/grpc/ipc), `http_method`, `route_template`, `service_identity`, `address_evidence`, `trust_boundary`, `resolution_state`, confidence, evidence, analyzer id/version. `service_boundary` module: **REST client→server resolution** — `collect_rest_calls` detects HTTP client call sites in JS/TS (fetch, axios), Python (requests/httpx), Go (net/http), Rust (reqwest), Java (HttpRequest) with string-safe detection (`blank_js_comments` recognizes `'`/`"`/backtick strings so a `//` inside a URL is never mistaken for a comment; calls inside comments/strings ignored). `analyze_rest` resolves each call against the run's server route snapshot (`route_snapshot::route_members`) by compatible **method + path structure** (`match_path`: template params `:x`/`{x}`/`<x>`/`*` match any segment; literal segments must equal; a client dynamic segment aligning a param is an exact match, aligning a literal is only plausible). States: single exact method+path match → `resolved`; >1 → `ambiguous`; dynamic/non-literal URL → `candidate`; external host → `unresolved` (external_service); unmatched → `unresolved`; same path + different method → `unresolved`. Targets never invented. Pipeline: `record_service_boundary_edges` runs after FFI (own lifecycle: `running` before analysis, atomic `persist_with_record`, terminal only on success, per-category `service_analysis_runs` record, `recover_interrupted` wired into desktop `main.rs`, durable `service_analysis`/`service_analysis_failed` scan-progress backstop); client files validated against the run-pinned inventory (changed → excluded → `partial`). **Structural only** — a resolved edge (≤0.75 confidence) is evidence of a boundary, NOT proof a call reached a server at runtime and NOT a confirmed vulnerability. Tests: 9 unit (TS→param route resolved, method-mismatch→unresolved, two-services→ambiguous, external→unresolved, dynamic-base→candidate, unmatched→unresolved, comment/string decoys ignored, Go+Rust clients, atomic persist + recovery) + real-scan integration (TS client → Python FastAPI `/users/{id}` resolved + external github unresolved; change server route → unchanged client rescan → unresolved; historical isolation; no-clients→unavailable). **Correctness (slice 2a):** migration **0070** adds a `source_col` call-site discriminator to `service_boundary_edges` (recreated table; UNIQUE + deterministic `id` now include it) so **multiple calls of one category on one source line are distinct relationships** (the 0069 identity collided on `source_start_line`); the edge upsert now targets the deterministic `id` PK (REST edges have NULL `source_symbol`, and SQLite treats UNIQUE NULLs as distinct, so the tuple target never matched → PK collision on re-persist — fixed). **Service-ownership** is now explicit: a relative path resolves under a documented same-origin assumption, an absolute local URL carries its `host:port` as (weak) ownership evidence recorded in `resolution_detail`, and neither is silently asserted as verified; external hosts stay `unresolved`/external, dynamic URLs `candidate`, multiple in-project matches `ambiguous`. Tests (+2): two calls on one line → two distinct edges with per-call `source_col` + host:port evidence + idempotent DB round-trip (no collision), and relative-path resolution documents its same-origin assumption. Migration 0070 up/down verified. **gRPC/Protobuf (Stage 1, done):** `analyze_grpc` — `collect_proto_services` parses `.proto` `package`/`service`/`rpc` (+ `stream` unary/client/server/bidirectional, brace-matched service bodies, comments/strings blanked) and `collect_grpc_calls` detects generated-client call sites in Go (`NewXxxClient`), Python (`XxxStub`), Java (`XxxGrpc.newStub`), JS/TS (`new XxxClient`) by first binding a stub VARIABLE to a SERVICE identity, then resolving method calls on that variable — so a bare method name is never matched alone. Resolution: service-name match (case-insensitive) + method present in that service → `resolved` (target = .proto file, `route_template=pkg.Service/Method`, `service_identity=pkg.Service`, streaming noted); method in >1 matched service → `ambiguous`; service matched but method absent → `unresolved`; no matching in-project service → `unresolved`; client with no in-project `.proto` → `candidate`. `category='grpc'`, `analyzer_version="grpc-v2"` (v2: **package-qualified ownership** — when the same service name is declared in >1 Protobuf package, the client's package/module qualifier on the stub expression narrows to the owning package; if it matches none, the relationship stays `ambiguous`, so two packages with the same service+RPC names can never falsely resolve). Pipeline: `.proto` classified as `Protobuf` (read via inventory, no native parser needed), and `record_service_boundary_edges` now runs REST and gRPC as INDEPENDENT categories (`run_service_category`: each its own `running→terminal` `service_analysis_runs` record, so an incomplete gRPC run is never reported completed because REST succeeded). Tests: 7 unit (Go→proto resolved, streaming metadata, method-not-in-service→unresolved, two-services, client-without-proto→candidate, bare-method-no-stub→none, comment decoy) + real-scan integration (Go client → demo.Greeter/SayHello resolved; remove RPC → unchanged client rescan → unresolved; historical isolation; own completed grpc record). **IPC (Stage 2, done):** `analyze_ipc` (category='ipc', analyzer_version ipc-v1) — Node `child_process.fork('./worker.js')` senders resolved to the forked module ONLY when that in-project file has a `*.on('message')` handler (not by name alone); `net.connect`/`createConnection(path)` resolved to an in-project `.listen(path)` by exact socket/pipe path; `\\.\pipe\…` classified as named_pipe, else unix_socket. States: one matching receiver → resolved (target = receiver file, trust_boundary=same_host_ipc); >1 → ambiguous; none → unresolved (never invents a receiver handler); runtime-constructed `fork(\`…${}\`)` path → candidate. Wired as the 3rd `run_service_category` (independent running→terminal ipc record). Tests: 9 unit (fork→handler resolved, fork-no-handler→unresolved, sender-no-receiver, socket→listener resolved, socket-no-listener→unresolved, mismatched paths, dynamic→candidate, duplicate-listener→ambiguous, named-pipe classified) + real-scan integration (fork→worker resolved; remove handler → unchanged sender rescan → unresolved; historical isolation; own completed ipc record). **Stage 3 acceptance + IPC precision (done):** IPC false positives fixed — a fork receiver must be `process.on('message')` (not an arbitrary EventEmitter's `.on('message')` like a WebSocket), and fork targets resolve by the module path RELATIVE TO THE SENDER's dir (Node implicit `.js`/`.mjs`/`.cjs`/`/index.js`), never by bare basename (so `./worker.js` in `a/` never cross-matches `b/worker.js`). Full A/B/C acceptance via real `ProjectIndexService`: one mixed fixture (TS→Python FastAPI REST, Go→Protobuf gRPC, Node fork IPC, external) across 3 revisions — scan A all resolve + external unresolved + per-category completed records; scan B (route changed, RPC removed, IPC receiver removed; clients unchanged) → all three re-resolve to unresolved with no stale edges; scan C (RPC restored, duplicate route → REST ambiguous, IPC endpoint changed → new worker) → correct states; run A byte-immutable after B/C; rescan idempotency (no duplicate/extra edges). Tests +2 IPC-precision unit + 1 A/B/C integration. **Remaining:** IPC breadth (Go/C unix sockets, Windows CreateNamedPipe C API, non-fork process.send/child.send pairing); dedicated cancellation/db-failure integration (unit-level rollback covered by persist_with_record atomic test). |
| Security source→sink tracing (Stage 5, slice 1) | ✅ Verified (backend; Python only) | Migration **0071** `security_flows` + `security_flow_runs` — snapshot-scoped flow evidence with an explicit **5-rung ladder** (1 structural / 2 resolved / 3 potential / 4 verified-dataflow / 5 confirmed) so structural guesses are never confused with demonstrated flow; rung 5 is NEVER set by static analysis. `security_flow` module: `analyze_python` is an **intra-procedural taint analyzer** — follows an untrusted `request.{args,form,values,json,data,cookies,headers,files}` value through assignments / string-building / `.format()` (per-function scope, comments blanked, strings preserved) to an OS-command sink (`os.system`/`os.popen`/`subprocess.*`), tracking the value across REAL assignment steps (co-located source+sink with no tracked connection → NO flow). Emits rung-4 (verified data-flow) with CWE-78; a value passing an applicable sanitizer (`shlex.quote`/`pipes.quote`/`int`, inline or on the path) is recorded `sanitized=1` with evidence and is NOT a confirmed vulnerability (mitigated/secure control). Lifecycle: `running` before analysis, atomic `persist_with_record`, terminal only on success, `recover_interrupted` wired into desktop `main.rs`, durable `security_flow_analysis`/`_failed` scan-progress backstop; Python files validated against the run-pinned inventory (changed → excluded → partial); unavailable when no Python. Tests: 8 unit (request→os.system unsanitized rung-4, sanitized→mitigated, inline sanitizer, constant-no-flow, source+sink-no-connection→none, comment/string decoy, **measured precision/recall on a 3-vulnerable/3-secure labeled set = TP3/FP0/FN0/TN3 → precision 1.0 recall 1.0 ON THAT SET**, persist+recover round-trip) + real-scan integration (vuln+secure fixtures, fix→rescan→no unsanitized flow, historical isolation, unavailable-no-python). **Correctness hardening (5.1b):** strict per-function taint-scope isolation (removed the overlapping module-scope pass → taint can no longer leak between unrelated functions); sanitizers must wrap the ACTUAL tracked value (`shlex.quote(x)` sanitizes `x`, not a different variable); **shell vs. safe argument-vector** distinction (os.system/os.popen and subprocess with `shell=True` → CWE-78; a `subprocess([...])` argument vector without `shell=True` is NOT command injection and is not flagged); sink-arg capture fixed for nested parens. +4 regression tests. **Honest limits:** Python-only, intra-procedural, OS-command sink + HTTP source only; NO inter-procedural/cross-boundary propagation yet, NO rung-1/2/3 structural emission, NOT yet integrated into findings/finding_evidence/CWE/SARIF/HTML/desktop/agents (handoff). Precision/recall is on a tiny hand-labeled set, not a benchmark corpus. |
| Live scanning progress (P1.2) | 🟡 Backend verified; UI unrun | **Scanner API:** `source-indexer` gained `index_project_with_cancel_and_progress` + `ScanProgress`/`ScanPhase` (backward-compatible optional callback from real walk/parse points; per-file disposition with real symbol/route counts, unchanged→`cached_analysis_reused`, no fabricated line numbers/percentages) and an explicit `enumeration_errors` fix replacing silent `filter_map(Result::ok)`. **Pipeline:** `persistent_index` persists each event to `scan_progress_events` (migration 0066, run-scoped, per-run monotonic seq, real `created_ms`, autocommit → live over WAL) + orchestrator phases inventory→ledger→routes→coverage→`run_completed`/`run_failed`; keyed to `analysis_runs`, never conflated with assessment jobs. **Reads:** `scan_progress::{page (cursor), latest, latest_run}`, project+run scoped. **Tauri:** `latest_scan_run`, `scan_progress_page`. **React:** `scanProgressApi` (tested pure `summarize`/`appendEvents`/`isTerminal`/`phaseLabel` — counts not percentages, reused≠executed, bounded memory) + `ScanProgressPanel` (polls cursor, bounded log, terminal state a failed scan can't fake) wired into ToolsPage. Tests: source-indexer 69 lib (progress/unchanged-reused/clean-no-errors/(unix)unreadable-dir); `tests/scan_progress.rs` (ordered/terminal/run-scoped/cursor; failed≠completed); 94 vitest (6 new). Frontend `tsc -b` clean; desktop Rust compiles. **UI RENDERING NOT RUN** (no headless Tauri). **Remaining:** Tauri prod build; P2 cross-language. |
| Desktop coverage panel (P2 s7) | 🟡 Logic verified; UI unrun | Tauri `assessment_coverage_snapshot(job_id)` returns the job's immutable stored snapshot; React `CoveragePanel` (wired into ToolsPage) selects a historical assessment and renders all seven dimensions with their honest Ratio/CountOnly/Unmeasured state + scope + unresolved + the pinned index run/source hash; `StoredCoverageSnapshot` is `Serialize`. Frontend `tsc -b` clean; 88 vitest pass (3 new `formatCoverageValue`); desktop Rust compiles. **Visual/interaction behavior NOT run** (no headless Tauri here). **Remaining:** live progress (P1.2); P2 cross-language. |
| Coverage snapshot in SARIF/HTML reports (P2 s5) | ✅ Verified | `AssessmentReport` carries `coverage: Option<CoverageMetrics>`, resolved from the persisted snapshot (assessment step → that job's snapshot; else the run's project's latest; else none). SARIF `run.properties.coverage` = `{available, indexRun, metrics}`; HTML renders a "Coverage (7 metrics)" table with each metric's honest state (ratio/count-only/unmeasured) + scope — read from the store, never recomputed. Tests: SARIF+HTML include the snapshot, report without one states unavailable, `coverage_for_run` resolves project latest / returns None. **Remaining (s6+):** desktop React coverage panel; live progress; the full A/B/C findings+reviews integration fixture; P2 cross-language/frameworks. |
| Persisted coverage snapshots (P2 s4) | ✅ Verified | Migration `0065 coverage_snapshots` (immutable via UPDATE trigger) stores each assessment's run-scoped metrics once, linked to the pinned index run + finding-run scope + source hash. `coverage_snapshot::persist/load_*`; assessment completion persists its snapshot BEFORE reporting completed (finding scope = index run + tool runs). Agent `coverage.metrics` prefers the stored snapshot, falls back to on-the-fly compute (tagged). Test: two assessments on revisions A/B — each stores its own identities; A's metrics byte-identical after B's scan+assessment; trigger rejects rewrite. Historical metrics are read, never recomputed from mutable tables. |
| Atomic run completion (P1 1.2) | ✅ Verified | `persist_index_result` no longer publishes `'completed'`: the run stays `'running'` through index → inventory → ledger → `validate_run_integrity`, and `finalize_run_completed` (guarded on `status='running'`) promotes it only after all persist. No observable transient `'completed'` before coverage exists; a crash leaves honest `'running'`, a failure `'failed'`. `validate_run_integrity` fails a run whose ledgered files have unaccounted lines (honest partial-depth coverage is **not** a failure). Unsafe/invalid paths now recorded explicitly (`read_status='unsafe_path'`), not silently dropped. Tests `ledger_write_failure_fails_run_not_completed`, `successful_scan_publishes_completed_only_with_coverage_persisted`, `validate_run_integrity_flags_unaccounted_lines`. |
| Independent scan inventory (P1.1) | ✅ Verified (2 rounds) | Migration `0061 scan_file_inventory` — run-scoped authoritative expected set, written independently of the ledger. **Round 2 integrity fixes:** inventories **all four** IndexResult categories (indexed/unchanged/inventoried_unparsed/skipped); **DB-write errors propagate** (no `let _ =`); a coverage-persistence failure **marks the run failed, never falsely completed**; `expected_line_count` is **nullable** (unreadable/oversized/binary = unknown ≠ 0, excluded from the denominator); changed-during-scan files are flagged and never counted clean. `coverage_metrics` validates the ledger against it (missing files, hash/count mismatches, overlaps). Tests: binary→unknown, inventory-write-failure→run-failed, unchanged-on-rescan, + prior. |
| P1.1 seven coverage metrics | ✅ Verified (2 review rounds) | `coverage_metrics::compute`, consistent `CoverageValue` (Ratio / CountOnly / **Unmeasured**). Round 2 fixes: **missing walked file ⇒ line accounting is CountOnly (never false 100%)**; verification uses the **latest** review verdict per finding (window query, no double-count, verified ≤ findings); **empty scans ⇒ Unmeasured** not 0/100. Round 1: semantic = Unmeasured (native≠semantic); independent `files_scanned` denominator; interval validation (gaps/overlaps/dupes); disposition-based analyzer execution; review-verdict verification; route security Unmeasured. Agent tool `coverage.metrics`. **8 tests** incl. regressions. **Remaining:** fully independent persisted scan inventory (per-file content-hash-mismatch / changed-during-scan detection); explicit index↔assessment run link (schema); SARIF/HTML embed; desktop panel. |
| P2 cross-language / FFI edges (§6) | 🔴 Not started | — |
| P2 additional route frameworks (§5) | 🔴 Not started | NestJS/Spring/ASP.NET/Rails/Gin not added. |
| Agent coverage/context wiring (P0.5) | ✅ Verified | New read-only agent tool `coverage.summary` exposes the per-line ledger + per-language analysis tiers + limitations; lexical findings already reach the agent `findings` tool (P0.3). Test `language_coverage_and_latest_run_id_expose_per_language_tiers`. |
| Dataset ↔ agent retrieval (P0.5) | ✅ Verified | `dataset-benchmark::retrieval::retrieve_by_cwe` (offline-first, SHA-256 integrity gating, provenance, "reference not project findings / not training" disclaimer) + agent tool `dataset.examples`. **Wired through the desktop**: `WorkflowPlatform::with_datasets_root` → `CoreToolRuntime`; `platform()` sets `default_datasets_root()`. Only my single hunk of `workflow_commands.rs` was staged (index-only patch) — the uncommitted `data_dir` refactor stays intact. Tests: retrieval provenance/integrity, integrity-skip, offline-graceful, and `dataset_tool_availability_tracks_datasets_root` (configured vs unconfigured). |
| E2E mixed-language acceptance (P0.7/P0.8) | ✅ Verified (core) | `tests/mixed_language_acceptance.rs` drives the **real** `ProjectIndexService` over 8 languages: every file ledgered, every line accounted, honest tiers, unknown file inventoried, lexical CWE-78 in findings DB with correct path, rescan dedup, cancellation fails closed, and **parse errors → partially_analyzed** (not dropped, not over-claimed). DB-persistence-failure covered by `persistence_failure_rolls_back_repository_state_and_marks_run_failed`. **Remaining:** richer fixture with real routes/auth/payment flows (depends on P2 route expansion). |
| Per-language capability matrix (P0.6) | ✅ Verified | `language_capabilities()` reports, per language, detection/native_parsing/structural/semantic_dataflow(false everywhere)/lexical_fallback/native_security_rules/tier — honest, no relabeling. Test `capability_matrix_is_honest`. |
| New **native** grammars (P0.6) | 🔴 Env-gated | Adding real tree-sitter grammars (Ruby/C#/Swift/…) needs new C-compiled deps; this environment has documented `cc`/RAM build fragility and CI is billing-blocked, so new grammars are deferred. Tiers remain honest (lexical) rather than relabeled. |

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
| `cargo test -p codetwin-core --lib line_ledger::` | 4 passed |
| `cargo test -p codetwin-core --lib persistent_index::` | 12 passed |
| `cargo test -p codetwin-core --lib` (whole crate) | 375 passed |
| `cargo test -p source-indexer` | 66 + 2 passed |
| `cargo clippy -p codetwin-core --lib --tests -- -D warnings` | clean |
| `cargo clippy -p source-indexer --lib --tests -- -D warnings` | clean |
| `cargo check -p codetwin-desktop` | compiles |

Not yet run on this branch: full **workspace** `cargo test` / clippy (all 19
crates), Tauri desktop **production build** (`tauri build`), frontend `tsc` +
vitest, and the Linux target. CI is reported as billing-blocked, so those
remain to validate before merge.

---

## Continuation handoff (next session)

State as of this commit: P0.1, P0.2, and **P0.3** are implemented and verified
(379 `codetwin-core` tests pass; clippy `-D warnings` clean on `codetwin-core`
and `source-indexer`; `cargo check -p codetwin-desktop` compiles). PR #393,
branch `universal-platform-gaps`, base `scan-report-exports`.

**Done through P0.4** (commit `d9acae8`): `codetwin-lang` leaf crate created,
`project-discovery` now registry-backed. `source-indexer` was *not* wired to
`codetwin-lang` (optional — it still uses its own `language_spec` for parser
selection; its inventory already records unparsed files). Wiring it is a small
follow-up if richer `inventoried_unparsed` language labels are wanted.

**Done through P1.1 (seven coverage metrics, `f5f963f`).** **Next: P1.2 live progress.**

**P1.2 plan (live file/line progress):** the indexer (`source-indexer::index_project_with_cancel`) is synchronous and returns a summary; it does not emit per-file events. Add an **optional progress callback** threaded through the walk loop (alongside the existing cancel flag) emitting `(phase, current_file, files_processed, total_discovered)`; surface aggregated + precise events through `assessment_stream.rs`; bind the React/Tauri terminal UI. Keep events aggregated (not one-per-line) with bounded buffering. The React binding is not unit-testable in this env (frontend harness not run here) — verify the backend event emission with an integration test, and document the UI wiring. Then P2.

**Earlier P1 plan (seven coverage metrics):**
- Seven metrics are mostly computable from existing persisted data: (1) file
  inventory = `files` rows; (2) source-line accounting = `line_ledger`
  `coverage_for_run` (already built); (3) analyzer execution = per-analyzer run
  coverage; (4) semantic-analysis = share of lines at native/structural vs
  lexical tier (from `source_line_ledger_file.analysis_tier` — `language_coverage`
  already exposes this); (5) route discovery = `source_routes`/routes tables; (6)
  route security analysis; (7) vulnerability verification = findings by
  status/confidence. Build a `coverage_metrics` module returning all seven with
  explicit numerator/denominator and an **unknown** denominator reported as
  unknown (never auto-100%). Start here — low risk, reuses persisted data.
- Live progress: `assessment_stream.rs` emits structured events; add current
  file/line/language/analyzer/route fields fed from real indexer/analyzer
  execution, then bind the React terminal UI. Larger; do after the metrics.
- P0.6 real native grammars (env-gated — needs new C deps; see table).
- **P0.7/P0.8** — mixed-language acceptance fixture (frontend/API/DB + payment/
  refund/cashback + C/C++/Rust/Go/Py/JS/TS/Assembly + unknown files), run the
  real pipeline, assert inventory/line-coverage/findings/evidence/no-silent-skip/
  parse-failure dispositions/cancellation/no-duplicate-on-rescan.
- **P1** live progress (current file/line/function/route/agent in `assessment_stream`
  + React UI) + seven independent coverage metrics.
- **P2** cross-language/FFI tracing + more route frameworks.

Environment notes: GateGuard fact-forcing gate fires on first Bash + first
Edit/Write per file (state facts, retry identical call passes); `git checkout`/
`git restore` destructive-gated (same retry); do **not** run `cargo fmt -p
<crate>` (reformats unrelated files); CI billing-blocked (local verification
only); new C-compiled tree-sitter grammars are build-risky here.

Environment notes for the next session: GateGuard fact-forcing gate fires on
first Bash and first Edit/Write per file (state facts, retry identical call
passes); `git checkout`/`git restore` are destructive-gated (same retry). Do
**not** run `cargo fmt -p <crate>` (it reformats unrelated files). CI is
billing-blocked, so only local verification is available.
