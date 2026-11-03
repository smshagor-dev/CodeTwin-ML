# Interprocedural security tracing and verified remediation (P2.4)

P2.4 connects a confirmed P2 runtime finding to the code most likely responsible for it:

`HTTP route → handler → controller → service → repository → data operation → missing guard`

It then lets an owner apply a reviewed multi-file fix whose verdict comes only from the
P2.3 retest. Static analysis never confirms anything. It produces **candidates** (data
operations, single-implementation edges) and **potential** hypotheses, and the runtime
evidence remains authoritative.

## Pipeline

| Stage | Code | Persistence |
|---|---|---|
| Call-site facts per file: imports, types and fields, method owners, local instances, receivers | `reference-indexer/src/facts.rs` | `security_source_facts` (keyed by file content hash + `FACTS_VERSION`) |
| Call graph over indexed function symbols | `codetwin-core/src/security_trace/graph.rs` | rebuilt from cached facts (in memory) |
| Route traces, data operations, checks, hypotheses, authorization matrix, root causes | `security_trace/analysis.rs` | computed on demand |
| Refresh runs (status, stats, diagnostics, interrupted-run recovery) | `security_trace/mod.rs` | `security_trace_runs` |
| Remediation plan (files, symbols, regression tests, suggested test commands) | `security_trace/plan.rs` | none (no edits) |
| Runtime ↔ source join for a P2 session | `web-security-testing/src/adversarial/investigate.rs` | session events |
| Audited multi-file apply | `adversarial/remediate.rs`, Tauri `p23_patch_apply_verify` | `adversarial_remediations`, `security_remediation_audit` |

Refresh re-parses only files whose indexed content hash changed. It confirms that every
file on disk still matches the index before parsing, runs parsing in parallel, and checks
cancellation between files. Tracing reads only hash-verified sources. A changed or missing
file is reported as a limitation and is never traced from stale facts.

## Call resolution

Every edge records its `resolution` and `confidence`. Edge statuses:

- **resolved**: tied to exactly one definition through syntax plus imports.
- **candidate**: a single implementation of an interface or trait, or an unimported
  type-name match. These edges are followed, but everything reached through them is marked
  `via_candidate`.
- **unresolved**: dynamic method names, untyped receivers, or interface dispatch with
  several implementations. These edges are never followed. Project definitions with that
  method name are listed as possible targets.

Calls to library code (framework facades, query-builder chains, standard library) are
counted as `external` and are not graph edges.

| Pattern | PHP / Laravel | TS / JS (Express, Next.js) | Python (FastAPI, Flask, Django) | Go | Rust |
|---|---|---|---|---|---|
| Same-file function | ✓ | ✓ | ✓ | ✓ (same package) | ✓ |
| Imported function | — | ✓ (`import`, `require`) | ✓ (`from x import f`) | ✓ (`pkg.Func`) | — |
| `this`/`self` method, incl. inherited | ✓ | ✓ | ✓ | ✓ (receiver) | ✓ (`self`, `Self::`) |
| Typed field: promoted ctor param, typed property, ctor param assignment | ✓ | ✓ | ✓ (annotated `__init__` params) | ✓ (struct fields) | ✓ (struct fields) |
| Field assigned `new X()` / `X(...)` / container `app(X::class)` | ✓ | ✓ | ✓ | ✓ (composite literal) | ✓ (`X::new()` / literal) |
| Static / type-qualified call | ✓ `X::m()` | ✓ | ✓ | — | ✓ `X::m()` |
| Local instance (`$x = new X; $x->m()`) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Imported module-level instance (`controller.claim()`) | — | ✓ | ✓ | — | — |
| Namespace / `use` resolution | ✓ (PSR-style namespace + class) | ✓ (relative paths, indexed imports) | ✓ (absolute and relative modules) | ✓ (package dir) | partial (type name) |
| Interface with one implementation | candidate | candidate | — | — | candidate (trait) |
| Route → handler | `[Controller::class, 'm']`, `'C@m'` | named and inline handlers | decorated functions | indexed routes | indexed routes |

Inline route handlers (for example `app.post(path, async (req, res) => …)`) are represented
by a synthetic node over the route span.

## Data operations, checks and hypotheses

Data operations are recognised from SQL text (including `INSERT OR … INTO`), the Laravel
query builder (`DB::table('t')->…->increment()`), Eloquent models (`Model::where()->update()`,
mapped to a snake-plural table), and generic ORM calls. A generic call is not counted when it
resolves to a project function, because that function is traced instead. Tables are linked to
schema definitions in SQL files, Prisma models and Laravel `Schema::create`. Every operation
is a `candidate`.

Checks are recognised per line: authorization, state comparison (or a `where` predicate on a
state column), idempotency, tenant, ownership, entitlement or quota, transaction, request
input, client-supplied authorization values, and SQL string construction. A lookup such as
`$status = repo->status()` is not a check; a comparison of the value is.

The trace walks the handler in source order and descends into each callee at its call line,
so a check "precedes" an operation only when it appears earlier on that execution-ordered
path. Branch conditions are not evaluated, which is one reason hypotheses stay `potential`.

| Hypothesis | Raised when |
|---|---|
| `financial_mutation_without_state_guard` | a balance/credit/refund mutation has no earlier state check |
| `duplicate_processing_unguarded` | an arithmetic balance change has no earlier idempotency check, lock or transaction |
| `privileged_route_without_authorization` | an admin-like route has no authorization middleware or check on the path |
| `tenant_predicate_missing` | an operation on a table whose schema has a tenant column has no tenant predicate or earlier tenant check |
| `ownership_check_missing` | a write keyed by a path id has no owner predicate or ownership check |
| `untrusted_input_in_query_construction` | SQL is built by string construction after reading request input |
| `client_supplied_authorization_value` | an identity, tenant, role or amount value is read from the request |

Each hypothesis names a **decision point**: the call line in the deepest business-layer
function on the path (not the repository) where the guard belongs. It also records the sink,
call path, evidence and confidence (the product of edge confidences × a rule weight).

## Runtime ↔ source

`investigate` maps each runtime finding (rule, test kind, request) to the traced route and
picks a hypothesis by finding type: authorization findings map to authorization, tenant and
ownership gaps; replay findings to the idempotency gap; other invariant findings to the
state guard. The result is a `candidate_root_cause`, `no_matching_source_gap` (the runtime
violation stays confirmed and the trace is shown for manual review) or `route_not_traced`.

The authorization matrix combines proposed requirements (each with its basis and the
enforcement found, if any) with runtime results:
**Confirmed** (runtime finding) > **Potential** (source-only gap) > **Passed** (all runtime
cases passed) > **Inconclusive** > **Skipped** > **Unsupported** (no synthetic contract
exercises the route).

## Remediation

- The project root comes from the indexed project linked to the digest-bound contract. A
  typed root is accepted only for unlinked sessions and must otherwise match the index.
- A patch may edit up to 16 files. The approval must name a person and quote the exact
  preview digest. Before writing, every file must still hash to its previewed `before`
  value. After writing, every file is re-read and must hash to its `after` value. Any
  failure restores all files.
- Approval, each written file (before/after SHA-256), test results and the verdict are
  appended to `security_remediation_audit`.
- A patch is **accepted** only when the exact failing cases pass on retest in a fresh
  synthetic namespace *and* the project's tests pass. A patch that fixes one invariant but
  not another is `not_fixed`. A patch that breaks the project's tests is never accepted.
- Test commands run without a shell, inside the root, bounded in time and output, and only
  when the owner submits them with the approval. Plan suggestions are never executed
  automatically.

## Performance (local measurement)

`benchmark_layered_project_is_incremental` (243 files, 80 routes, each route through
controller → service → repository) on a Windows development machine: index + facts
refresh 1.3 s, no-change refresh 2 ms, trace of all 80 routes 87 ms, one-file change
refresh 3.5 ms. Budgets: depth 10 and 200 nodes per trace, 500 routes per project,
1 MiB per source file, 96 MiB of source per trace, 20 000 call sites per file.

## Known limitations

- Dependency-injection containers configured at runtime (Laravel service providers, Nest
  modules), reflection, `__call` / `__getattr`, decorators that replace functions, and
  callbacks passed as values are not resolved. They show up as unresolved or external.
- Return-type inference is not performed: `$x = $this->resolver->resolve(); $x->m()` stays
  unresolved.
- Middleware is read from route declarations, enclosing Laravel groups, decorators and
  FastAPI `Depends`. Global middleware registered elsewhere (for example a Laravel HTTP
  kernel or an Express `app.use`) is not attributed to routes.
- Checks are lexical and branch-insensitive. A check inside an unrelated branch can mask a
  gap (a false negative), and a guard expressed in an unusual form can be missed (a false
  positive). Both are why source output is never more than `potential`.
- The runtime lab used for end-to-end tests is Python; the Laravel fixture is analysed
  statically only and is never executed.
