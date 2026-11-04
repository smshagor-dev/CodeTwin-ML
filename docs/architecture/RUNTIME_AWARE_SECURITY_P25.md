# Runtime-aware security analysis and framework validation (P2.5)

P2.5 validates CodeTwin against a real Laravel/Next.js application and extends the
[P2.4 tracer](INTERPROCEDURAL_SECURITY_TRACING.md) with real-framework resolution,
conditional guard analysis, runtime correlation and a coverage ledger. Runtime evidence
remains authoritative. Source analysis produces candidates and potential hypotheses, and
nothing source-only is shown as executed.

## The lab

`fixtures/p25-laravel-lab` holds a deliberately vulnerable, synthetic-data-only
application: Laravel 12, SQLite and PHPUnit for the API, and Next.js 15 (App Router,
`middleware.ts`, route handlers) for the frontend. It has a corrected overlay and an owner
contract. See its [README](../../fixtures/p25-laravel-lab/README.md) for the defects and
the test-only instrumentation. Prepare it with `node scripts/p25-lab/prepare.mjs`.

| Test | What it runs |
|---|---|
| `p25_laravel_lab::vulnerable_laravel_lab_findings_trace_to_source_and_runtime` | Full contract over real HTTP against `php -S`. Detected defects must equal the lab's ground truth exactly. Root causes, container and return-type resolution, framework middleware, runtime correlation, the coverage ledger and redaction are all checked. |
| `fixed_laravel_lab_passes_and_source_gaps_close` | The corrected variant: zero findings, every object-backed authorization case passes, and the source gaps close |
| `reviewed_laravel_fix_is_verified_and_incomplete_or_breaking_fixes_are_rejected` | Duplicate-only fix → `not_fixed`; a fix that breaks the PHPUnit suite → not accepted and rolled back; forged or anonymous approvals refused; a service + policy + regression-test fix → `fixed` and accepted; the re-indexed trace no longer reports the gap |
| `bounded_concurrency_breaks_vulnerable_idempotency_but_not_the_fixed_lab` | 4 workers × 2 rounds on cashback and the legacy quota route: the vulnerable variant is `Confirmed`, the fixed one is `Passed` with exactly one accepted request per round |
| `missing_state_oracle_is_inconclusive_and_an_interrupted_scan_recovers` | Without the state oracle every case is inconclusive. A scan cancelled after 5 cases resumes exactly the skipped cases and still finds both cashback defects. |
| `p25_framework_browser::chromium_explores_the_nextjs_frontend_per_identity` | Chromium through the scoped proxy: per-identity API calls via the Next.js route handler, the back office reached only by the admin, middleware redirects held, an out-of-scope request blocked, no credentials in events |

CI runs these in `.github/workflows/p25-framework-lab.yml` on `ubuntu-latest` and
`windows-latest`. On Linux, `php -S` runs 4 workers, so concurrency reaches SQLite in
parallel. The Windows built-in server is single-process and serializes requests, so a
Windows concurrency pass shows idempotency under replay, not under true parallelism.

## Object-backed authorization cases

A `RoutePolicy` may carry `setup: {workflow, steps}`. The workflow's owning actor creates
the synthetic object, with each step's prerequisites, before every identity's request. A
forbidden request is then judged on a real object, and a state change seen by the oracle
is an `unauthorized_state_change`. A setup always requires state-change approval, even
for read-only routes. A setup must name a workflow and transitions that exist, bind the
case, and match the workflow's tenant. Contracts without a setup plan exactly as before.

## Source tracing on real frameworks

| Pattern | Resolution |
|---|---|
| Method and constructor parameter injection (`store(Request $r, CashbackService $s)`) | typed parameter binding, `resolved` |
| Return types (`$g = $this->gateways->for($m); $g->charge()`) | `return_type_of_<callee>`; inherits the callee edge's status |
| Interface → implementation through the container (`$this->app->bind/singleton/scoped`) | registered provider (`bootstrap/providers.php`, `config/app.php`): `resolved`; unregistered provider: `candidate`; conflicting bindings: unresolved with the targets listed |
| Laravel policies (`Gate::authorize`, `$this->authorize`, `Gate::forUser()->authorize`, `->can`) | `{Model}Policy::{ability}` by auto-discovery convention, always `candidate` |
| Facade or Eloquent chains (`DB::table()->…->update()`) | library call, not an unresolved project call |
| Route prefixes and global, group and alias middleware (`bootstrap/app.php`, `app/Http/Kernel.php`) | applied to route paths; middleware carries `scope` (route, group or global) and the class an alias resolves to |
| Next.js `middleware.ts` / `proxy.ts` matchers | attributed to matching routes |
| Dynamic method names, untyped receivers, reflection | `unresolved`, never followed |

On the lab, P2.4 left 46 unresolved edges and 63 resolved. P2.5 leaves 8 unresolved
(genuine dynamic closures in the test-only state oracle) and 82 resolved.

### Conditional guards

Each recognised check records how it governs later code:

- `early_exit`: its branch throws, returns or aborts.
- `guard_call`: it fails by exiting, as `Gate::authorize` does.
- `encloses`: it governs only code inside its branch, tracked by trace sequence, so it includes callees.
- `predicate`: a `where` clause on its own statement.
- `unknown`.

Hypotheses only credit checks that control the operation, and cite look-alikes as
evidence. For example, the lab's `if ($order->status === 'paid') { Log::info(…) }` is
reported as not controlling the wallet credit. A tenant-only guard on a path-keyed write
raises `ownership_check_missing`. Reads authorized after loading
(`findOrFail` then `Gate::authorize`) are not flagged. Exiting guards narrowed by a
literal conjunct (`$format === 'pdf' && …`) carry a `qualifier`. This is bounded and
lexical: branches are recognised per function, with no symbolic execution or path
feasibility.

## Runtime correlation

`SecurityTraceService::read_runtime_trace` reads an owned application's adapter output (a
`.jsonl` file inside the indexed root only), and `correlate_runtime` joins it to the
static traces:

- Each executed call is classified as `static_and_runtime`, `runtime_resolved` (the static edge was a candidate or unresolved) or `runtime_only`.
- Each SQL statement is matched to its static data operation.
- Each static edge gets the strongest evidence class it has: `runtime_observed`, `statically_resolved`, `candidate`, `ambiguous` or `unresolved`.

Every correlation carries the indexed SHA-256 of the files on its trace, and malformed
lines are reported as diagnostics. The lab's `RecordRuntimeTrace` middleware is the
reference adapter. Laravel's default `SubstituteBindings` group middleware appears only
at runtime, which shows what the hybrid view adds.

## Coverage ledger

`adversarial::coverage_ledger` reports, per route:

- its sources (`source_index`, `contract`, `browser_observed`, `runtime_observed`);
- its state (`tested`, `inconclusive`, `skipped`, `discovered_only` or `out_of_scope`, each with a reason);
- the roles and identities tested;
- confirmed findings and potential (source-only) hypotheses.

Per workflow it reports the worst status per case kind and the invariant evaluation
counts. Metrics are measured ratios with their basis: route, authorization, workflow,
invariant and runtime-function coverage. Line coverage and detection effectiveness are
listed as not measured. The desktop investigation page shows the ledger and runtime
evidence through `p25_assurance`.

On the vulnerable lab run:

| Metric | Covered / total |
|---|---|
| Authorization cases | 30 / 30 |
| Invariants | 6 / 6 |
| Workflow transitions | 10 / 10 |
| Routes | 14 / 20 (the other 6 are discovered-only, with reasons) |
| Traced functions observed at runtime | 39 / 48 |

## Performance

`benchmark_laravel_scale_with_container_bindings` (explicit `--ignored`) generates a
2,405-file, 400-route Laravel-shaped project. Each route goes through controller, service,
an interface with two implementations and one registered binding, and a repository, with
a policy per resource.

Measured with a release build on an Intel i5-12400F (6 cores/12 threads), 13.8 GiB RAM,
Windows 11 Pro 10.0.26300 and rustc 1.97.1. The table shows the range over three runs.

| Measure | Result |
|---|---|
| Initial index | 1.32–1.38 s |
| No-change refresh | 12–13 ms |
| Trace all 400 routes | 273–280 ms |
| One-file change: index rescan | 439–451 ms |
| One-file change: facts refresh + trace of the affected route | 146–158 ms |
| Warm single-route trace | 34–36 ms |
| Correlate 2,000 runtime records | 412–415 ms |
| Cancellation latency during the first facts refresh | 13–14 ms (907–951 files parsed) |
| Recovery refresh | 105–108 ms (parses only the remaining files) |
| Peak working set (sampled externally) | 122–123 MiB |

The benchmark found one bottleneck, which is now fixed. Every `traces()` call read and
hashed every source file, about 221 ms of a 290 ms single-route trace. Sources are now
read lazily (still hash-verified and within the byte budget), and the call graph is
memoised under a fingerprint of files, facts versions, symbols, routes and imports. That
took the warm single-route trace from about 290 ms to 35 ms, the one-file change from
about 420 ms to 150 ms, and the all-routes trace from about 480 ms to 275 ms.

For comparison, the P2.4 baseline was a 243-file, 80-route project that traced all routes
in 87 ms.

These are synthetic-structure measurements on one machine, not a prediction for every
production codebase.

Real lab runs are bounded by the scanner's deliberate request rate limiter:

| Run | Cases | Requests | Time |
|---|---|---|---|
| Full contract, one variant | 120 | 530 | ~130 s |
| Chromium exploration, three identities | — | — | ~40 s |

## Limitations

- **Analysis depth.** Conditional analysis is lexical and per function, with no path feasibility or symbolic execution. Dataflow is limited to typed bindings and declared return types.
- **Coverage gaps by design.** Policy auto-discovery is a candidate (an explicit `Gate::policy` could override it). Contextual bindings, `when()->needs()`, service-provider `boot()` logic and facades over project classes are not modelled.
- **No source rules for some defects.** Entitlement and quota defects (the lab's CSV export and legacy usage route) have no source hypothesis rule. Runtime testing finds them.
- **Planner model.** In P2.5 the cross-route cases modelled tenants, not object owners. P2.6 adds object models; workflows without one still report same-tenant refusals as inconclusive.
- **Runtime adapter scope.** The adapter observes call stacks only where SQL runs, so functions that issue no queries are not observable. The adapter must be added to the owned application; CodeTwin never injects code into third-party applications.
- **Browser redirects.** The browser does not follow redirects (a deliberate scoped-transport control). Middleware redirects are recorded, not followed.
- **Single framework stack.** Only Laravel and Next.js were validated in P2.5. Other frameworks keep their P2.4 coverage.

P2.6 extends this with object-level authorization, path-sensitive verdicts, line-ending-safe
remediation and attested concurrency: see [OBJECT_AUTHORIZATION_P26.md](OBJECT_AUTHORIZATION_P26.md).
