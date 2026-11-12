# P2.7 local test evidence report

Reproducible record of the local verification run for the P2.7 milestone
(relationship authorization, extended path-sensitive analysis, persistence and desktop
integration). This is a **local** report: no GitHub-hosted CI ran (see below).

## Scope statement

- **Independent third-party benchmark: NOT EXECUTED.** It is explicitly deferred. No
  third-party application was cloned, installed, modified or assessed as part of this run.
- **GitHub-hosted CI: BLOCKED BY ACCOUNT BILLING RESTRICTION.** No hosted job ran on this
  branch. The workflow files are left intact.
- This is not a claim of production readiness or of independent external validation.

## Branch and commits

- Branch: `p27-advanced-security-validation`, base `59e2ab5` (merge of P2.6 #382).
- `59bf266` feat(p2.7): relationship authorization engine with lifecycle verification
- `82aba62` feat(p2.7): persist access runs, Tauri commands and desktop relationship view
- `12217d1` feat(p2.7): path-sensitive switch/match, Go/Rust/Python and boolean guard abstraction
- plus a docs/coverage-test commit carrying this report.

## Toolchains

| | OS | rustc | cargo | node | php | composer |
|---|---|---|---|---|---|---|
| Windows | Windows 11 Pro 26300 | 1.97.1 | 1.97.1 | v24.16.0 | 8.2.12 | 2.10.0 |
| WSL | Ubuntu, Linux 6.18 WSL2 | 1.99.0 | 1.99.0 | v22.22.1 | not installed | — |

## Commands and results — Windows

| Command | Result |
|---|---|
| `cargo test --workspace --no-fail-fast -j 2` | **971 passed, 0 failed, 19 ignored** |
| `cargo test -p web-security-testing --test p26_ownership_lab -- --ignored --test-threads=1` (prepared lab) | **3 passed** (object-level ground truth on vulnerable + fixed, path-sensitive verdicts, cross-identity) |
| `cargo clippy -p codetwin-core -p web-security-testing -p codetwin-desktop --all-targets -- -D warnings` | clean |
| `cargo fmt --check` (touched crates) | clean |
| `npm run typecheck` (`tsc -b`) | clean |
| `npm --workspace @codetwin/desktop run test` (Vitest) | **138 passed** (incl. 6 new P2.7 relationship-authorization tests) |
| `npm run build` (Vite production build) | success (pre-existing chunk-size advisory only) |

The 19 ignored workspace tests are integration suites that need the live Laravel/Next.js lab
(`node scripts/p25-lab/prepare.mjs`), a real Chromium, or live network (OSV). The P2.6
ownership lab was prepared and run explicitly (row 2).

### P2.7-specific suites (subset of the 971)

- `adversarial::access` unit tests — 9 (permission precedence: co-owners, organization
  role-scoped grants, inheritance vs explicit deny, expired share, delegation cap, admin
  bounds, anonymous, undecidable expiry, invalid-policy rejection, executed-based coverage).
- `p27_access_policy` end-to-end — 8 (against an in-process document service enforcing the
  documented rules: the required shared-resource scenarios, over-permissive contract
  reporting, unattested/oracle-down/server-error → inconclusive, failed-reset abort,
  cancellation and stale/edited-contract refusal, malformed-policy rejection, digest
  stability without an access policy).
- `security_trace::paths` — 37 (switch fall-through/break, PHP & Rust match, Go/Rust
  unparenthesised conditions, FastAPI/Django, Python match/case, boolean AND/OR, predicate
  helpers, early-return non-guard, nested loops, unresolved shapes; the cashback acceptance
  case; P2.6 verdicts unchanged).
- `adversarial_store` — access-run persistence incl. executed-based coverage round-trip;
  migration 0063 up/down covered by the db migration tests.

## Commands and results — WSL Ubuntu

| Command | Result |
|---|---|
| `CARGO_TARGET_DIR=$HOME/ct-p27-target cargo test -p codetwin-core -p web-security-testing --no-fail-fast -j 2` | **626 passed, 0 failed, 18 ignored** |

This exercises cross-platform behaviour on Linux: LF line endings, path handling, SQLite
migrations (incl. 0063), the relationship-authorization engine and its in-process HTTP
end-to-end tests, source/path analysis, cancellation and evidence persistence. A separate
Linux target directory was used so the Windows and Linux builds never share artifacts.

## Unavailable dependencies / not executed

- **PHP is not installed in WSL**, so the Laravel lab suites (`p25_*`, `p26_*`) and PHPUnit
  did not run on Linux. They ran on Windows (PHP 8.2.12). This matches the P2.5/P2.6 note.
- **Browser acceptance tests** (ignored) were not run in this pass; they need a real Chromium
  session and are unchanged by P2.7.
- **Independent third-party benchmark** — deferred, not executed (see scope statement).
- **GitHub-hosted CI** — blocked by billing; not executed.

## Known limitations

- Path analysis is lexical and bounded (loops run zero or one time; unrecognised shapes stay
  `unsupported`/`ambiguous`, never `statically_protected`). Kotlin `when` is not modelled.
- The relationship engine decides from the declared policy; anything undecidable (expiry in
  the approval window, delegation beyond the depth bound) is reported inconclusive.
- `cargo test --workspace` at full parallelism exhausted the Windows paging file while
  linking many test binaries (`os error 1455`); `-j 2` is the reliable setting on this host.
- No independent external validation; results are from CodeTwin-owned fixtures and
  in-process test services only.
