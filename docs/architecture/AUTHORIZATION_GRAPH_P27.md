# P2.7 relationship authorization and extended path analysis

P2.7 builds on P2.6. It adds a relationship-based authorization model (organizations,
memberships, shared and inherited resources, delegation, time-limited access, explicit
denies and lifecycle changes), extends the path-sensitive source analysis to more
languages and control-flow shapes, and persists the executed-based coverage. It does **not**
introduce any new intentionally vulnerable application: it is validated against the existing
CodeTwin-owned Laravel/Next.js lab and in-process test services only.

## Relationship authorization (`web-security-testing/src/adversarial/access.rs`)

An assessment may carry an optional `access` policy. It is additive: a contract without one
serializes and digests exactly as before, so every P1–P2.6 contract is unchanged.

The policy declares:

- **Organizations** and **memberships** (identity → organization, with a role and an
  optional expiry).
- **Resources** with one or more **owners**, an optional **parent**, a **tenant**, an
  optional owning **organization**, and a **visibility** (`private`, `organization`,
  `tenant`, `public`).
- **Grants** to an identity or an organization: a set of actions, optionally **inherited**
  by descendant resources, optionally **time-limited** (`expires_ms`), optionally
  **delegated** by another identity.
- **Explicit denies** (identity or organization), optionally inherited.
- **Operations** (method + path template + action) that make a resource's permission
  testable over HTTP.
- **Lifecycle changes**: a state-changing step plus its effect — `revoke`, `transfer`,
  `add_owner`, `remove_owner`, `set_role`, `remove_membership`, `share`.
- A **reset** step that restores the seeded synthetic state.

### Effective permission

For each (identity, resource, action) the engine computes a decision deterministically, in
a fixed precedence, recording the relationship chain that decided it:

```
Identity → Membership → Role → Resource → Ownership/Sharing → Action → Effective permission
```

1. Unauthenticated callers (`anonymous`, `expired_session`) reach only `public` resources,
   and only to `read`.
2. An **owner** holds `owner_actions` (every action when the list is empty). Several owners
   are **co-owners**; tenant membership alone is never ownership.
3. An **explicit deny** on the resource, or an inherited deny on an ancestor, overrides every
   non-owner allow.
4. **Administrator** roles hold `tenant_admin_actions` in their own tenant and
   `global_admin_actions` everywhere. Admin rights are kept distinct from ownership.
5. **Grants**: direct, organization-wide (through a live membership, scoped by the member's
   role when `role_actions` defines it), or inherited from an ancestor. A **delegated** grant
   never exceeds the delegator's own effective permission (re-evaluated without that grant).
6. **Visibility**: organization visibility confers `role_actions[role]` to members; tenant
   visibility confers `read` to the tenant; public visibility confers `read` to everyone.
7. Otherwise the action is denied.

Anything the policy cannot decide from the declared facts — an expiry inside the approval
window, a delegation chain beyond the bound — is **`unknown`**, and its cases are reported
inconclusive. Decisions are never guessed.

### Execution and evidence

`access_plan` emits the permission matrix, the relationship graph
(identity/membership/role/resource/grant/deny/action nodes and their edges), one case per
distinct `(decision, relation, role, tenant-side)` class of each (operation, resource), and
before/after **lifecycle probes** for each declared change. The plan is deterministic and
re-derived at execution to bind it to the approved contract digest.

`execute_access` first **attests** each resource's declared relationships through its state
oracle; cases on a resource whose oracle disagrees stay inconclusive. A case is judged over
HTTP:

- `allow` expected and 2xx → **passed**; `deny` expected and 401/403 (or 404 when the oracle
  attests the resource exists), with no oracle state change → **passed**.
- `deny` expected but allowed, or the oracle state changed on a refused mutation → **failed**
  (`object_authorization` or `unauthorized_state_change`).
- A 5xx, an un-attested 404, or an `unknown` expectation → **inconclusive**. A server error is
  never authorization evidence.

Lifecycle changes run only with an approved reset: the engine resets, confirms the
pre-change expectation, applies the change (and re-attests the effect), then re-probes. A
revocation/transfer/role/membership change that leaves access working is a finding
(`revocation_not_enforced`, `ownership_transfer_not_enforced`, …). A **failed reset aborts the
run** so no later case runs on altered state; a pre-cancelled run sends nothing at all.

### Coverage (executed-based)

`access_coverage` reports, per **identity, role, tenant-side, relation, resource, action and
lifecycle effect**: planned / tested / passed / failed / inconclusive / skipped / unsupported.
A case counts as **tested only when a request produced a verdict** — a planned-but-unexecuted
or inconclusive case never inflates coverage — and every undecided case is listed with its
reason. The `relation` dimension covers ownership (`owner`, `co_owner`), delegation
(`delegate`), sharing (`direct_share`, `organization_share`, `inherited_share`), explicit
deny, tenant/other-tenant and admin-without-action; the `lifecycle` dimension covers
revocation, transfer and membership change.

Each run (plan, report-with-coverage, or error) is persisted in `adversarial_access_runs`
(migration 0063) and shown in the desktop **Relationship authorization** view, which rejects
contradictory backend data (a pass without an HTTP response, inflated coverage, a finding not
citing a failed case, an edge to an undeclared node) instead of rendering it.

## Extended path-sensitive analysis (`codetwin-core/src/security_trace/paths.rs`)

P2.6 analysed C-like `if`/loop/try bodies and kept `switch` opaque. P2.7 adds, all bounded and
deterministic:

- **C-like `switch`/`case`** with fall-through and `break` (Go arms do not fall through).
- **`match`** expressions: PHP 8 and Rust (`pattern => arm`), and Python `match`/`case`.
- **Go and Rust** conditions and loop heads without parentheses (`if x {`); Rust lifetimes
  are treated as code, not string literals; `loop`, `panic!`/`bail!` as exits.
- **Python**: indentation-structured `if`/`elif`/`else`, `for`/`while`/`else`,
  `try`/`except`/`else`/`finally`, `with`, `match`/`case`, nested `def`/`class`, and
  triple-quoted strings. FastAPI and Django handlers parse.
- **Boolean abstraction**: a condition is a disjunction of conjunctions of atoms
  (`||`/`or`, `&&`/`and`). Entering a branch is guarded only by kinds every disjunct
  guarantees, so `if (admin || flag)` does **not** establish authorization while
  `if (admin && owner)` does; a denial exit guards the fall-through with kinds any failing
  disjunct would have caught; owner-or-admin alternatives satisfy authorization as a class.
- **Early success return**: a positive `return` after a check no longer guards the
  fall-through (it protected only the early path); only a refusal (`throw`, `abort`, a
  401/403 `return`, `Err(Forbidden)`) guards it.
- **Predicate helpers**: a helper whose every return value is a check lends that check to
  the conditions that call it.

Unparsed shapes stay **`unsupported`** and opaque regions (an unrecognised `switch` body,
Kotlin `when`, the path-budget ceiling) stay **`ambiguous`**. Neither ever becomes
`statically_protected` or a confirmed verdict. The acceptance case holds: a cashback branch
that credits a wallet without the settlement check that guards the other branch is reported
`potentially_unprotected` with the deciding input hint, and a log-only `if (paid) { Log }` is
reported non-controlling, not a guard.

## Validation

- Windows: the full Rust workspace (971 tests), the P2.7 access engine (9 unit + 8
  end-to-end against an in-process compliant document service), the extended path analysis
  (37 tests), store/migration round-trips, the desktop Vitest suite (138), `tsc`, the
  production frontend build, Clippy `-D warnings`, and the P2.6 Laravel lab (ownership ground
  truth and path verdicts) on the prepared lab.
- WSL Ubuntu: the `codetwin-core` and `web-security-testing` suites (cross-platform LF/CRLF,
  path handling, migrations, authorization, source analysis, cancellation, evidence).
- **Not executed**: an independent third-party application benchmark (explicitly deferred).
- **CI**: GitHub-hosted runners are blocked by an account billing restriction; no hosted job
  ran. Workflows are left intact.

See the full run log and exact commands in `docs/testing/P27_LOCAL_TEST_REPORT.md`.
