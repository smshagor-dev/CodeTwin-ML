# GitHub Actions runner-allocation blocker — 2026-11-13

The stacked CodeTwin-ML web-security PRs have not received trustworthy CI execution. The most recent checked example is [CI run 43363089298](https://github.com/smshagor-dev/CodeTwin-ML/actions/runs/43363089298) on the private repository (PR #407):

- Event: `pull_request`; workflow conclusion `failure`; elapsed approximately 5 seconds.
- The Ubuntu `rust`, `python`, `frontend` and Windows `windows-qa` jobs all failed **without any steps running**.
- GitHub job payloads reported `runner_id: 0`, empty `runner_name` and `steps: []`.
- Workflow timing API reported **0 ms** billable Ubuntu and Windows execution. No compiler, Python smoke test, npm build, or Windows test output exists.
- This is evidence of **job startup / runner allocation failure**, not evidence that the Rust/TS code compiles or fails compilation. GitHub's user-visible job annotations or account-side billing status are not available through these repository contents.

## Operator action (not fixable from Rust source changes)

1. Open the [failed GitHub Actions run](https://github.com/smshagor-dev/CodeTwin-ML/actions/runs/43363089298) and the four failed jobs. Read the runner scheduling/annotation banner shown by GitHub.
2. Check repository **Settings → Actions → General** for Actions enabled, allowed workflows/actions and appropriate runner policy.
3. Because this repository is **private**, check organization/account **Billing & licensing → Actions** usage, payment and spending-limit alerts. Confirm that hosted Ubuntu and Windows runners are permitted for the account. Do **not** assume billing is the cause until GitHub provides an explicit reason.
4. After restoring runner allocation, rerun the failed jobs, keeping the pinned head SHA. Inspect actual step logs and fix any real Rust/Python/frontend failures they reveal.

## Local validation when a development machine is accessible

From a fresh checkout of the **stacked head branch** with Rust 1.82+, Python with SQLite JSON1, Node 22+ and Windows Tauri prerequisites:

```sh
python scripts/check_web_discovery_migrations.py
python scripts/benchmark_web_discovery_claims.py --rows 100000 --samples 25
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo test -p codetwin-core passive_finding_references_must_redact_lease_query_values -- --nocapture
cargo test -p codetwin-desktop real_loopback_passive_finding_and_evidence_redact_query_values -- --nocapture
cargo test -p codetwin-desktop passive_metadata_allowlist_excludes_unknown_sensitive_fields -- --nocapture
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm ci
npm run typecheck
npm run test
npm run build
```

Those commands have **not** been executed on this PR in the current environment. The current container has Node and Python SQLite, but no accessible `cargo`/`rustc`, and a direct GitHub git clone fails DNS resolution. No real Windows/Chromium physical test has been completed here. Do not merge a stacked draft based on this document alone.
