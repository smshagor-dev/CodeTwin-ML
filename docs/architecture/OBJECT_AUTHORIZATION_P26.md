# P2.6 object-level authorization, path-sensitive analysis and hardening

P2.6 builds on P2.5. It models who owns a resource and who may act on it, decides whether
guards really control sensitive operations on every path, makes remediation safe on
CRLF checkouts, and only counts concurrency tests that actually ran in parallel.

Everything below was measured on the Laravel 12 lab (`fixtures/p25-laravel-lab`). These
are lab results, not claims about other applications.

## Object-level authorization

A workflow may declare an `object` model:

```json
"object": {
  "resource": "order",
  "delegates": ["delegate"],
  "delegate_transitions": [],
  "tenant_admin_access": false,
  "global_admin_access": false,
  "exists_pointer": "/exists"
}
```

The workflow actor owns and creates the object. Every case records the identity's
**relation** to it: `owner`, `delegate`, `same_tenant_non_owner`, `other_tenant`,
`tenant_admin`, `global_admin`, `anonymous` or `expired_session`. Roles are a separate
layer: `tenant_admin` and `global_admin` satisfy `admin` rules. Route policies may list
`delegates` next to `owner_identity`.

With an object model:

- Every identity acts on a **real object prepared by its owner**, in the transition's
  source state. A refusal is therefore a verdict, not a missing fixture.
- A 404 counts as a denial only when the state oracle attests that the object exists
  (`exists_pointer`). Without that attestation it stays inconclusive.
- A transition without prerequisites creates the caller's own object. Only role and
  tenant apply to it.
- The planner tests **one identity per (relation, role) class**, not every permutation.

A workflow without a model keeps the P2.5 tenant-only expectations. The plan then states:
"Workflow 'x' declares no object model". A same-tenant non-owner who is refused is
reported as inconclusive, with the reason, instead of being guessed.

### Results (`p26_ownership_lab`, Windows 11)

The ground truth is a hand-written table of 20 cases. It comes from the lab's documented
defects and its policies, and was not derived from CodeTwin output.

| | Vulnerable | Fixed |
|---|---|---|
| Authorization cases (route matrix + cross-identity transitions) | 143 | 143 |
| Inconclusive | 0 | 0 |
| Failed (findings) | 20 | 0 |
| True positives / false positives / false negatives | 20 / 0 / 0 | n/a |
| Relations with definitive evidence | 7 / 7 | 7 / 7 |
| Cases on owner-prepared objects with definitive evidence | 103 / 103 | 103 / 103 |

Precision and recall are both 1.0 over this 20-case lab dataset only. The same-tenant
peer, the delegate and the foreign administrator are decided on real objects. The
delegate's permitted read passes. The express-refund finding is backed by an
independent state readback (`unauthorized_state_change`).

## Path-sensitive guard analysis

`security_trace::paths` parses each traced C-like function (PHP, TypeScript/JavaScript,
Go, Java, C#, Kotlin) into a structured tree:

- sequences
- `if` / `else` / `elseif`
- loops (run zero or one time)
- `try` / `catch` / `finally`
- inline closures, whose guards never leak out
- `switch`, kept opaque

It enumerates paths with their branch conditions and prunes contradictory ones. It records,
for every line, which guard kinds dominate it on each path.

The guard rules:

- An exiting check guards the fall-through.
- An enclosing check guards only its own branch.
- A `catch` path loses the guards of its `try`.
- A helper whose every normal exit is guarded counts as a guard at its call site.
- Results are cached by a hash of the function text and its call context. State,
  statements and nesting are bounded, and the analysis honours cancellation.

For each sensitive operation and requirement (`authorization` or `business_state`), the
route verdict is one of:

| Verdict | Meaning |
|---|---|
| `statically_protected` | Some function on the call chain guards every analysed path to the call or operation. Role or policy middleware also qualifies. For reads, every response leaves the handler only after the guard. |
| `potentially_unprotected` | An analysed path reaches the operation without a guard of the required kind. |
| `ambiguous` | An opaque construct or the path budget prevents a conclusion. |
| `unsupported` | A function on the chain could not be parsed or placed on a path. |

`runtime verified` is never produced by source analysis. The desktop derives it only
when a confirmed runtime finding's root cause cites that alternative-path hypothesis. A
partially guarded operation becomes an `unguarded_alternative_path` hypothesis, with the
unguarded path's conditions and the request inputs they name (for example `express`). It
is preferred for authorization root causes.

On the lab (`path_sensitive_verdicts_on_the_laravel_lab`):

- The express refund is flagged: 1 of 2 paths unguarded, input hint `express`, decided in
  `RefundController.store`.
- The log-only `if ($order->status === 'paid') { Log::info }` is reported as
  non-controlling. Cashback stays potentially unprotected for `business_state`.
- A tenant check alone is not accepted as an ownership guard (`updateNote`).
- Load-then-authorize reads are protected.
- Every fixed path is statically protected.
- 45 of 45 lab verdicts were resolved; none was ambiguous or unsupported.

## Line-ending-safe remediation

Patches written with LF failed on Windows CRLF checkouts ("found 0"). Five P2.3/P2.4 tests
failed locally for this reason. The new rules:

- An edit is matched in the target file's own convention. A uniformly CRLF or LF file
  gets the search and replacement converted, so it keeps its formatting.
- A file with mixed line endings is never converted. A multi-line search must match its
  exact bytes.
- Edit text with mixed line endings is refused.
- `apply_patch` checks every file's exact original SHA-256 first. A re-checkout with
  different line endings voids the approval.
- Writes go through a sibling temporary file and a rename. Rollback and revert verify the
  restored bytes and report any file they could not restore.

On Windows (`core.autocrlf=true`), the five failing tests now pass:
`p23_remediation_lab` (2) and `p24_layered_lab` (3). Unit tests cover LF, CRLF, mixed
files, mixed edits, line endings changed after approval, stale and ambiguous searches,
multi-file rollback after a failed write, and byte-exact revert.

## Concurrency that really ran in parallel

A round now records a `parallelism` observation:

- requests in flight on the client;
- when the target attests execution windows through a declared `timing_header`
  (`start_us;end_us;worker`), the server overlap and the number of workers.

The status is `verified`, `serialized` or `unverified`. A violation still fails. A clean
round passes only when parallel execution was verified; otherwise it stays inconclusive.
A window longer than the client's own wait for that request cannot be real, so it is
discarded and the round becomes `unverified`.

The lab harness runs several single-process `php -S` workers behind a loopback balancer.
A lab-only middleware attests each request's window. On Windows
(`p26_concurrency_lab`):

| Lab | Workers | Parallelism | Verdict |
|---|---|---|---|
| Fixed, cashback and v1 quota | 4 | verified, overlap 4/4, 4 workers | passed (1 of 4 claims accepted) |
| Fixed, no timing header | 4 | unverified | inconclusive |
| Fixed | 1 | serialized | inconclusive |
| Vulnerable, cashback | 4 | verified | confirmed (`reward_once`) |
| Vulnerable, cashback | 1 | serialized | confirmed |

## Coverage ledger and desktop

The ledger (`p26-ledger-1`) adds, per route, authorization cells: identity, role,
relation, resource, owner, expected decision, status, HTTP status, and whether the object
was prepared. It also adds:

- per-relation coverage;
- object-level, relation and resolved-path metrics;
- a gap class for every untested route: `out_of_scope`, `test_instrumentation`,
  `insufficient_evidence`, `unsafe_state_change_not_approved`, `planned_not_executed`,
  `missing_expected_policy` or `skipped`.

On the P2.6 contract, route coverage is 18/20, up from 14/20 in P2.5. The four new route
policies are all safe on synthetic data. The two routes left are the lab's state oracle
(`test_instrumentation`). `POST /api/login` is out of scope.

The desktop investigation workspace shows the identity & resource matrix, relation
coverage, gap classes, path-sensitive verdicts with their evidence and runtime test
hypothesis, and per-round parallelism. Normalizers reject contradictions instead of
rendering them: a static runtime claim, a protected verdict with unguarded paths, a tested
route with a gap, or verified parallelism without overlap.

## Performance

Debug build on an Intel i5-12400F with 14 GB RAM, Windows 11, against the lab source
(`p26_performance_measurements`):

| Step | Time |
|---|---|
| Initial index | 210 ms |
| Initial trace refresh | 37 ms |
| 21 route traces with 45 path verdicts, cold / warm | 42 / 29 ms |
| Re-index after one file changed | 63 ms |
| Trace refresh after one file changed | 4.6 ms |
| Plan preparation (189 cases) | 23 ms |
| Full ownership assessment, one variant (848 requests, sequential cases) | 212 s |
| Concurrency lab (5 runs) | 33 s |

## Security review

This is a targeted review of the P2.6 trust boundaries. It found two defects, both fixed
with regression tests:

1. **Private-member masking.** `#` was masked as a comment in every language. In
   TypeScript, `this.#userId` hid a guard's closing parenthesis and branch.
2. **Attestation trust.** Attested windows were trusted unconditionally. They are now
   checked against the client's own timing.

Other boundaries reviewed:

- Synthetic identities carry no credentials into the plan, ledger or UI. Cells name
  identity IDs only.
- Object setup always requires state-change approval.
- A 404 counts as a denial only with an oracle-attested existing object.
- Hints derived from source code are rendered as escaped text and never run on their own.
  A runtime test still needs an owner contract.
- Patch targets stay confined to the project root and resolved through symlinks. Temporary
  files are created exclusively (`create_new`).
- The lab balancer listens on loopback only.

This review is not a replacement for an independent human security review.

## Limitations

- **No independent application benchmark.** P2.6 was validated only against the
  CodeTwin-authored Laravel lab, with hand-written ground truth. Downloading and running
  third-party code was not permitted in this environment, so an independently authored or
  licensed application is still required for that goal.
- **CI and Linux.** GitHub Actions did not start any job for this PR because of an account
  billing block. The Linux results come from a local WSL Ubuntu 26.04 run of the PHP-free
  suites. The Laravel lab suites ran on Windows only, because no PHP runtime was available
  under WSL.
- **Path analysis.**
  - It compares conditions as normalised text, with no symbolic reasoning.
  - Loops run zero or one time; `switch` is opaque.
  - Python is not supported by the path engine.
  - Guard recognition is lexical. `$this->authorize()` counted as a guard even where the
    controller lacked the trait that defines it; only the runtime run exposed that.
  - Interprocedural reasoning follows only edges already on the static trace.
- **Object model scope.** One owner per workflow object (the actor). Parent-child
  ownership chains and ownership reassignment are not modelled. API-version
  inconsistencies are covered only where both versions appear in the contract.
- **Concurrency.** Proving parallelism requires the target to attest execution windows.
  Without them, clean rounds stay inconclusive by design. The client-wait check cannot
  detect a window that is fabricated but consistent with that wait.
