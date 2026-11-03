# P2.5 Laravel / Next.js security lab

An isolated, **deliberately vulnerable** commerce and SaaS application used to validate
CodeTwin against a real framework stack. Synthetic data only. Never deploy it, and never
expose it beyond `127.0.0.1`.

| Part | Stack |
|---|---|
| `backend/` | Laravel 12 (routing, middleware groups and aliases, policies, container bindings, Eloquent and the query builder, migrations, transactions), SQLite, PHPUnit suite |
| `frontend/` | Next.js 15 App Router: a `middleware.ts`, a catch-all route handler proxying `/api/*` to Laravel, a session route handler, and client pages (orders, workspaces, a back office shown only to admins) |
| `variants/fixed/backend/` | Corrected files that overlay the vulnerable ones |
| `contract.json` | The owner contract CodeTwin executes: synthetic identities, object-backed authorization policies, and commerce/subscription/quota workflows with invariants |

Prepare once with `node scripts/p25-lab/prepare.mjs` (PHP 8.2+ with `pdo_sqlite`, Composer,
Node 22+). The Rust harness (`crates/web-security-testing/tests/p25/`) copies the backend
per test, links the shared `vendor/` tree, migrates and seeds a fresh SQLite database and
serves it with `php -S` on a free loopback port.

## Deliberate defects (vulnerable variant)

Every defect carries a `Deliberate defect` comment in the source.

| Area | Defect | Fixed variant |
|---|---|---|
| Orders | `GET /api/orders/{reference}` has no ownership or tenant check (horizontal and cross-tenant reads) | `Gate::authorize('view')` |
| Orders | `PATCH /api/orders/{reference}/note` checks the tenant only (same-tenant writes) | `Gate::authorize('update')` |
| Cashback | Credits without a settled payment and with no prior-credit guard; an unrelated `if (paid) { Log::info }` looks like a guard | Transactional settlement and idempotency guards |
| Refunds | `POST /api/admin/refunds/{reference}/approve` registered outside the admin role group, with no tenant check | Moved under `role:admin` plus a tenant check |
| Back office | `GET /api/legacy/admin/users` has no role check | `role:admin` |
| Subscription | CSV exports bypass the Pro entitlement (only PDF is gated) | Entitlement required for every export |
| Quota | Legacy `POST /api/v1/.../usage` skips the v2 quota service | Uses `QuotaService` |

Correctly enforced controls, which must stay green, are the expired-session rejection, the
admin revenue report, the v2 quota, refund prerequisites and payment state.

## Test-only instrumentation

Two pieces are enabled only when `APP_ENV=lab`:

- **State oracle** (`/api/lab/state/...`): reports synthetic case state for invariant checks.
- **Runtime tracing middleware** (`RecordRuntimeTrace`): appends one JSON line per request to `storage/framework/codetwin-runtime-trace.jsonl`. Each line holds the matched route, the resolved middleware, and, for each SQL statement, its placeholder text and application call stack. It never records headers, bodies, bindings or credentials.
